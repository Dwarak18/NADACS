import hashlib
import json
import math
import os
import sqlite3
from collections import Counter, OrderedDict, deque
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from statistics import median
from threading import Lock
from typing import Any

import numpy as np
import requests
from fastapi import FastAPI, HTTPException
from pydantic import AwareDatetime, BaseModel, Field, field_validator, model_validator
from sklearn.ensemble import IsolationForest


DECISION_ENGINE_URL = os.getenv("DECISION_ENGINE_URL", "http://localhost:8080")
AUDIT_LOG_URL = os.getenv("AUDIT_LOG_URL", "http://localhost:8010")

app = FastAPI(title="NADACS Detection Engine", version="0.1.0")

source_history: OrderedDict[tuple[str, str], deque[tuple[float, int]]] = OrderedDict()
segment_rates: OrderedDict[str, deque[float]] = OrderedDict()
state_lock = Lock()
state = sqlite3.connect(os.getenv("STATE_PATH", ":memory:"), check_same_thread=False)
state.execute("PRAGMA journal_mode = WAL")
state.execute("CREATE TABLE IF NOT EXISTS results (flow_id TEXT PRIMARY KEY, body TEXT NOT NULL)")
baseline_path = Path(os.environ["BASELINE_PATH"]) if "BASELINE_PATH" in os.environ else None


class Flow(BaseModel):
    agent_id: str = Field(min_length=1, max_length=80)
    segment: str = Field(pattern=r"^[a-zA-Z0-9_.-]{1,80}$")
    src_ip: str
    dst_ip: str
    src_port: int = Field(ge=0, le=65535)
    dst_port: int = Field(ge=0, le=65535)
    protocol: str = Field(min_length=1, max_length=16)
    bytes: int = Field(ge=0, le=2**63 - 1)
    packets: int = Field(ge=0, le=2**63 - 1)
    duration_ms: int = Field(ge=0, le=2**63 - 1)
    start_time: AwareDatetime
    end_time: AwareDatetime
    tcp_flags: list[str] = Field(default_factory=list, max_length=12)
    metadata: dict[str, Any] = Field(default_factory=dict)
    flow_id: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def validate_ip(cls, value):
        if "%" in value:
            raise ValueError("Use an IP address without a zone identifier")
        return str(ip_address(value))

    @model_validator(mode="after")
    def validate_times(self):
        if self.end_time < self.start_time:
            raise ValueError("end_time must be at or after start_time")
        return self


def stable_flow_id(flow: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(flow, sort_keys=True, default=str).encode()).hexdigest()


def feature_vector(flow: dict[str, Any]) -> list[float]:
    duration = max(flow["duration_ms"], 1)
    packets = max(flow["packets"], 1)
    return [
        math.log1p(flow["bytes"]),
        math.log1p(packets),
        flow["bytes"] / packets,
        packets / duration,
        flow["dst_port"] / 65535,
        1.0 if "SYN" in flow.get("tcp_flags", []) and "ACK" not in flow.get("tcp_flags", []) else 0.0,
        1.0 if flow.get("metadata", {}).get("encrypted") else 0.0,
    ]


def port_entropy(ports: list[int]) -> float:
    if not ports:
        return 0.0
    counts = Counter(ports)
    total = len(ports)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def fit_model(vectors):
    return IsolationForest(contamination=0.05, random_state=42).fit(np.array(vectors))


def demo_baseline():
    rng = np.random.default_rng(42)
    vectors = []
    for _ in range(160):
        packets = int(rng.integers(8, 180))
        port = int(rng.choice([53, 80, 123, 443, 5432, 8080]))
        vectors.append(feature_vector({
            "bytes": packets * int(rng.integers(90, 1500)),
            "packets": packets,
            "duration_ms": int(rng.integers(150, 6000)),
            "dst_port": port,
            "metadata": {"encrypted": port == 443},
        }))
    return vectors


if baseline_path and baseline_path.exists():
    model = fit_model(json.loads(baseline_path.read_text(encoding="utf-8")))
    model_source = "operator_baseline"
else:
    model = fit_model(demo_baseline())
    model_source = "synthetic_baseline"


def window_for(cache, key, max_keys, window_size):
    window = cache.setdefault(key, deque(maxlen=window_size))
    cache.move_to_end(key)
    if len(cache) > max_keys:
        cache.popitem(last=False)
    return window


def heuristic_score(flow: dict[str, Any]) -> tuple[float, list[str], list[str]]:
    labels: list[str] = []
    reasons: list[str] = []
    score = 0.0

    source = (flow["segment"], flow["src_ip"])
    history = window_for(source_history, source, 4096, 100)
    timestamp = datetime.fromisoformat(flow["end_time"]).timestamp()
    history.append((timestamp, flow["dst_port"]))
    latest = max(entry[0] for entry in history)
    ports = [port for time, port in history if latest - time <= 30]
    entropy = port_entropy(ports)

    syn_only = "SYN" in flow.get("tcp_flags", []) and "ACK" not in flow.get("tcp_flags", [])
    packet_rate = flow["packets"] / max(flow["duration_ms"], 1)
    bytes_per_packet = flow["bytes"] / max(flow["packets"], 1)

    if len(ports) >= 8 and entropy >= 2.5:
        score += 0.35
        labels.append("port_scan")
        reasons.append("High destination port entropy for source")

    if syn_only and flow["packets"] <= 8:
        score += 0.25
        labels.append("syn_probe")
        reasons.append("SYN-heavy short flow")

    if syn_only and len(ports) >= 12 and len(set(ports)) >= 10:
        score += 0.25
        labels.append("high_connection_rate")
        reasons.append("At least 12 flows across at least 10 ports within 30 seconds")

    rates = window_for(segment_rates, flow["segment"], 128, 128)
    limit = max(0.4, median(rates) * 6) if len(rates) >= 10 else 0.4
    if packet_rate > limit and flow["packets"] > 80:
        score += 0.25
        labels.append("traffic_spike")
        reasons.append("Packet rate exceeds the segment threshold")

    if bytes_per_packet < 90 and flow["packets"] > 40:
        score += 0.15
        labels.append("low_payload_scan")
        reasons.append("Many small packets with low payload density")

    if not labels:
        rates.append(packet_rate)
    return min(score, 1.0), sorted(set(labels)), reasons


def ml_score(flow: dict[str, Any]) -> float:
    vector = np.array([feature_vector(flow)])
    raw = model.decision_function(vector)[0]
    return float(max(0.0, min(0.75, -raw * 5)))


@app.get("/health")
def health():
    with state_lock:
        count = state.execute("SELECT COUNT(*) FROM results").fetchone()[0]
        return {"status": "ok", "model_ready": True, "model_source": model_source, "scored_flows": count}


@app.post("/model/train")
def train_model(flows: list[Flow]):
    global model, model_source
    if not 10 <= len(flows) <= 10000:
        raise HTTPException(status_code=422, detail="Provide 10 to 10,000 known-normal flows")
    vectors = [feature_vector(flow.model_dump()) for flow in flows]
    trained = fit_model(vectors)
    with state_lock:
        if baseline_path:
            temporary = baseline_path.with_suffix(".tmp")
            temporary.write_text(json.dumps(vectors), encoding="utf-8")
            temporary.replace(baseline_path)
        model = trained
        model_source = "operator_baseline"
    return {"status": "trained", "samples": len(vectors)}


def score_flow(flow: Flow, flow_dict: dict[str, Any]):
    heuristic, labels, reasons = heuristic_score(flow_dict)
    anomaly = max(heuristic, ml_score(flow_dict))
    confidence = min(0.99, 0.45 + anomaly * 0.55)
    if anomaly > heuristic and anomaly >= 0.28:
        labels.append("ml_anomaly")
        reasons.append("Isolation Forest marked flow as anomalous")

    return {
        "flow_id": flow_dict["flow_id"],
        "agent_id": flow.agent_id,
        "segment": flow.segment,
        "src_ip": flow.src_ip,
        "dst_ip": flow.dst_ip,
        "anomaly_score": round(anomaly, 4),
        "confidence": round(confidence, 4),
        "labels": labels,
        "reasons": reasons or ["Flow observed within current baseline"],
        "flow": flow_dict,
        "detected_at": datetime.now(timezone.utc).isoformat(),
    }



@app.post("/flows")
def ingest_flow(flow: Flow):
    flow_dict = flow.model_dump(mode="json")
    flow_id = flow.flow_id or stable_flow_id(flow_dict)
    flow_dict["flow_id"] = flow_id
    with state_lock:
        row = state.execute("SELECT body FROM results WHERE flow_id = ?", (flow_id,)).fetchone()
        if row is None:
            result = score_flow(flow, flow_dict)
            with state:
                state.execute("INSERT INTO results VALUES (?, ?)", (flow_id, json.dumps(result)))
        else:
            result = json.loads(row[0])
            if result["flow"] != flow_dict:
                raise HTTPException(status_code=409, detail="Flow ID already belongs to another record")
    try:
        requests.post(f"{AUDIT_LOG_URL}/events", json={
            "event_type": "detection_created",
            "event_key": f"detection_created:{flow_id}",
            "payload": result,
        }, timeout=3).raise_for_status()
        requests.post(f"{DECISION_ENGINE_URL}/detections", json=result, timeout=15).raise_for_status()
    except requests.RequestException as exc:
        raise HTTPException(status_code=503, detail="Delivery unavailable. Retry the same flow ID.") from exc
    return result

