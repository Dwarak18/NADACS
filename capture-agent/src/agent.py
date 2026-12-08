import argparse
import hashlib
import ipaddress
import json
import os
import random
import sqlite3
import sys
import time
from collections import OrderedDict, deque
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Event, Thread

import requests

from capture import FlowCollector, listen, read_pcap

DETECTION_ENGINE_URL = os.getenv("DETECTION_ENGINE_URL", "http://localhost:8000")


def synthetic_flow(agent_id, segment, attack=False, sequence=0):
    src_ip = "192.0.2.20" if attack else f"10.0.{random.randint(0, 3)}.{random.randint(2, 250)}"
    dst_ip = f"10.0.{random.randint(0, 3)}.{random.randint(2, 250)}"
    if attack:
        dst_port = 10000 + sequence % 50000
        packets = random.randint(1, 7)
        duration_ms = random.randint(20, 250)
        byte_count = packets * random.randint(60, 128)
        flags = ["SYN"]
    else:
        dst_port = random.choice([53, 80, 123, 443, 5432, 8080])
        packets = random.randint(8, 180)
        duration_ms = random.randint(150, 6000)
        byte_count = packets * random.randint(80, 1500)
        flags = ["SYN", "ACK"] if dst_port in [80, 443, 8080] else []

    end = datetime.now(timezone.utc)
    return {
        "agent_id": agent_id,
        "segment": segment,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": random.randint(20000, 65000),
        "dst_port": dst_port,
        "protocol": "TCP",
        "bytes": byte_count,
        "packets": packets,
        "duration_ms": duration_ms,
        "start_time": (end - timedelta(milliseconds=duration_ms)).isoformat(),
        "end_time": end.isoformat(),
        "tcp_flags": flags,
        "metadata": {
            "encrypted": dst_port == 443,
            "private_src": ipaddress.ip_address(src_ip).is_private,
        },
    }


class DeliveryQueue:
    def __init__(self, path):
        self.path = path
        self.stop = Event()
        self.wake = Event()
        self.local_sources = OrderedDict()
        self.worker = Thread(target=self.deliver)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("PRAGMA journal_mode = WAL")
            db.execute("""
                CREATE TABLE IF NOT EXISTS pending (
                    id INTEGER PRIMARY KEY,
                    flow_id TEXT NOT NULL UNIQUE,
                    body TEXT NOT NULL,
                    rejected INTEGER NOT NULL DEFAULT 0
                )
            """)

    def enqueue(self, flow):
        flow_id = hashlib.sha256(json.dumps(flow, sort_keys=True).encode()).hexdigest()
        flow["flow_id"] = flow_id
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT OR IGNORE INTO pending (flow_id, body) VALUES (?, ?)",
                       (flow_id, json.dumps(flow)))
        self.local_check(flow)
        self.wake.set()

    def local_check(self, flow):
        if "SYN" not in flow["tcp_flags"] or "ACK" in flow["tcp_flags"] or flow["packets"] > 8:
            return
        source = (flow["segment"], flow["src_ip"])
        window = self.local_sources.setdefault(source, deque(maxlen=100))
        self.local_sources.move_to_end(source)
        if len(self.local_sources) > 4096:
            self.local_sources.popitem(last=False)
        timestamp = datetime.fromisoformat(flow["end_time"]).timestamp()
        previous = {port for seen, port in window if 0 <= timestamp - seen <= 30}
        window.append((timestamp, flow["dst_port"]))
        if len(previous) == 9 and flow["dst_port"] not in previous:
            print(json.dumps({"local_alert": "short_syn_flow_burst", "segment": source[0],
                              "src_ip": source[1], "flow_id": flow["flow_id"]}), file=sys.stderr)

    def deliver(self):
        with closing(sqlite3.connect(self.path)) as db, requests.Session() as session:
            while True:
                row = db.execute(
                    "SELECT id, flow_id, body FROM pending WHERE rejected = 0 ORDER BY id LIMIT 1"
                ).fetchone()
                if row is None:
                    if self.stop.is_set():
                        return
                    self.wake.wait(1)
                    self.wake.clear()
                    continue
                row_id, flow_id, body = row
                try:
                    response = session.post(f"{DETECTION_ENGINE_URL}/flows", data=body,
                                            headers={"content-type": "application/json"}, timeout=22)
                    if response.status_code in (400, 409, 422):
                        with db:
                            db.execute("UPDATE pending SET rejected = 1 WHERE id = ?", (row_id,))
                        print(f"Flow {flow_id} rejected with HTTP {response.status_code}; retained for inspection.",
                              file=sys.stderr)
                        continue
                    response.raise_for_status()
                    result = response.json()
                except (requests.RequestException, ValueError) as exc:
                    print(f"Delivery deferred: {exc}", file=sys.stderr)
                    if self.stop.wait(3):
                        return
                    continue
                with db:
                    db.execute("DELETE FROM pending WHERE id = ?", (row_id,))
                print(json.dumps({"submitted": flow_id, "detection": result}), flush=True)

    def finish(self):
        self.stop.set()
        self.wake.set()
        self.worker.join()
        with closing(sqlite3.connect(self.path)) as db:
            pending, rejected = db.execute(
                "SELECT COUNT(*) - COALESCE(SUM(rejected), 0), COALESCE(SUM(rejected), 0) FROM pending"
            ).fetchone()
        print(f"Pending delivery: {pending}; rejected: {rejected}; queue: {self.path}", file=sys.stderr)
        return 1 if pending or rejected else 0


def main():
    parser = argparse.ArgumentParser(description="NADACS capture agent")
    parser.add_argument("--mode", choices=["synthetic", "pcap", "live", "flush"], default="synthetic")
    parser.add_argument("--pcap", type=Path)
    parser.add_argument("--interface")
    parser.add_argument("--spool", default=os.getenv("SPOOL_PATH", "nadacs-spool.db"))
    parser.add_argument("--count", type=int, default=10)
    parser.add_argument("--interval", type=float, default=0.2)
    parser.add_argument("--attack-ratio", type=float, default=0.25)
    parser.add_argument("--agent-id", default=os.getenv("AGENT_ID", "seg-a-agent-01"))
    parser.add_argument("--segment", default=os.getenv("SEGMENT", "lab-segment-a"))
    args = parser.parse_args()

    if args.mode == "pcap" and not args.pcap:
        parser.error("--mode pcap requires --pcap")
    if args.mode == "live" and not args.interface:
        parser.error("--mode live requires --interface")
    if args.count < 0 or not 0 <= args.interval < float("inf") or not 0 <= args.attack_ratio <= 1:
        parser.error("Use nonnegative count and interval and an attack ratio between 0 and 1")
    queue = DeliveryQueue(args.spool)
    collector = FlowCollector(args.agent_id, args.segment, queue.enqueue)
    queue.worker.start()
    try:
        if args.mode == "synthetic":
            for sequence in range(args.count):
                queue.enqueue(synthetic_flow(args.agent_id, args.segment, random.random() < args.attack_ratio, sequence))
                time.sleep(args.interval)
        elif args.mode == "pcap":
            read_pcap(args.pcap, collector)
        elif args.mode == "live":
            listen(args.interface, collector)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            collector.finish()
        finally:
            status = queue.finish()
    return status


if __name__ == "__main__":
    sys.exit(main())

