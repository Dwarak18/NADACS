"""Exercise the running NADACS stack using flow records only."""

import argparse
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from urllib.request import Request, urlopen
from uuid import uuid4


def request(url, body=None):
    options = {} if body is None else {
        "data": json.dumps(body).encode(),
        "headers": {"content-type": "application/json"},
    }
    with urlopen(Request(url, **options), timeout=25) as response:
        return json.load(response)


def run(detection_url, dashboard_url):
    api = f"{dashboard_url}/api"
    segment = f"smoke-{uuid4().hex[:12]}"
    now = datetime.now(timezone.utc)

    def flow(dst_port, short=False):
        duration = 20 if short else 3500
        return {
            "agent_id": "smoke-test",
            "segment": segment,
            "src_ip": "192.0.2.20" if short else "192.0.2.21",
            "dst_ip": "198.51.100.30",
            "src_port": 49152,
            "dst_port": dst_port,
            "protocol": "TCP",
            "bytes": 60 if short else 48000,
            "packets": 1 if short else 80,
            "duration_ms": duration,
            "start_time": (now - timedelta(milliseconds=duration)).isoformat(),
            "end_time": now.isoformat(),
            "tcp_flags": ["SYN"] if short else ["SYN", "ACK"],
            "metadata": {"encrypted": dst_port == 443, "test_metric": 1e20},
        }

    assert request(f"{detection_url}/health")["model_ready"]
    normal = request(f"{detection_url}/flows", flow(443))
    specimens = [flow(port, short=True) for port in range(16000, 16012)]
    with ThreadPoolExecutor(max_workers=6) as executor:
        results = list(executor.map(lambda item: request(f"{detection_url}/flows", item), specimens))
    by_id = {decision["flow_id"]: decision for decision in request(f"{api}/decisions")}
    assert by_id[normal["flow_id"]]["action"] == "observe", by_id[normal["flow_id"]]
    contained = [result for result in results if by_id[result["flow_id"]]["action"] == "contain"]
    reviews = [result for result in results if by_id[result["flow_id"]]["action"] == "review"]
    assert contained and reviews, by_id
    assert by_id[contained[0]["flow_id"]]["enforcement"]["status"] == "simulated"

    review = by_id[reviews[0]["flow_id"]]
    approval_url = f"{api}/decisions/{review['decision_id']}/approve"
    with ThreadPoolExecutor(max_workers=2) as executor:
        approvals = list(executor.map(lambda _: request(approval_url, {}), range(2)))
    assert approvals[0]["enforcement"]["action_id"] == approvals[1]["enforcement"]["action_id"]
    assert approvals[0]["enforcement"]["status"] == "simulated"
    retry_body = specimens[results.index(contained[0])]
    assert request(f"{detection_url}/flows", retry_body) == contained[0]

    decisions = request(f"{api}/decisions")
    assert sum(decision["flow_id"] == contained[0]["flow_id"] for decision in decisions) == 1
    actions = request(f"{api}/actions")
    assert sum(action["decision_id"] == review["decision_id"] for action in actions) == 1
    events = request(f"{api}/audit/events?limit=500")
    assert sum(event["event_type"] == "detection_created" and
               event["payload"]["flow_id"] == contained[0]["flow_id"] for event in events) == 1
    assert sum(event["event_type"] == "decision_approved" and
               event["payload"]["decision_id"] == review["decision_id"] for event in events) == 1
    verification = request(f"{api}/audit/verify")
    assert verification["valid"], verification
    print(f"Passed observe, review, automatic containment, concurrent approval, replay and audit verification "
          f"({verification['events']} events)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--detection-url", default="http://127.0.0.1:8000")
    parser.add_argument("--dashboard-url", default="http://127.0.0.1:5173")
    args = parser.parse_args()
    run(args.detection_url, args.dashboard_url)
