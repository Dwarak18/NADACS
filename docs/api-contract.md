# NADACS API contract

The Compose deployment publishes detection on `http://127.0.0.1:8000` and the dashboard on `http://127.0.0.1:5173` by default. Decision, enforcement and audit have internal service addresses. The dashboard proxies selected endpoints under `/api`.

## Detection

| Method and path | Behavior |
| --- | --- |
| `GET /health` | Returns model status, baseline source and number of scored flows. |
| `POST /flows` | Scores a flow, records its audit event and forwards it to the decision engine. |
| `POST /model/train` | Fits a replacement Isolation Forest from an array of 10–10,000 known-normal flow records. |

Example `POST /flows` request:

```json
{
  "agent_id": "mirror-a",
  "segment": "lab-a",
  "src_ip": "192.0.2.10",
  "dst_ip": "198.51.100.8",
  "src_port": 54012,
  "dst_port": 443,
  "protocol": "TCP",
  "bytes": 128000,
  "packets": 92,
  "duration_ms": 1200,
  "start_time": "2026-07-09T13:30:00.000Z",
  "end_time": "2026-07-09T13:30:01.200Z",
  "tcp_flags": ["SYN", "ACK"],
  "metadata": {
    "encrypted": true,
    "mean_inter_arrival_ms": 13.19
  }
}
```

The optional `flow_id` is a lowercase SHA-256 digest. The detector derives it from the normalized record when omitted. The response contains `flow_id`, `agent_id`, `segment`, `src_ip`, `dst_ip`, `flow`, `anomaly_score`, `confidence`, `labels`, `reasons` and `detected_at`. A repeat submission returns the original detection. Reusing an ID with a different flow returns HTTP 409. Retry the same record after HTTP 503.

## Decision and simulated enforcement

| Method and service path | Dashboard path | Behavior |
| --- | --- | --- |
| `POST /detections` | Internal | Accepts a detection result and creates or looks up its decision by flow ID. |
| `GET /detections` | `/api/detections` | Lists up to 100 recent detections. |
| `GET /decisions` | `/api/decisions` | Lists up to 100 decisions, with outstanding reviews first. |
| `POST /decisions/{id}/approve` | `/api/decisions/{id}/approve` | Accepts a JSON body such as `{}` and approves a review. Successful retries return the same decision and action. |
| `POST /actions` | Internal | Accepts a containment decision and creates or retrieves the simulated action by decision ID. |
| `GET /actions` | `/api/actions` | Lists up to 100 recent simulation results. |

A decision includes its ID, flow ID, action, confidence, labels, target, reason and creation time. Approved decisions include `approved_at`. A containment result includes the action ID, decision ID, mode, `simulated` status, preview command and creation time. An unavailable dependency can return HTTP 503 after a local write. Retrying is safe.

## Audit

| Method and service path | Dashboard path | Behavior |
| --- | --- | --- |
| `POST /events` | Internal | Appends an event with `event_type`, a JSON-object `payload` and optional `event_key` for idempotent retries. |
| `GET /events?limit=100` | `/api/audit/events` | Returns 1–500 latest events with payload, timestamp and chain hashes. |
| `GET /verify` | `/api/audit/verify` | Returns `{ "valid": true, "events": 42 }` or `{ "valid": false, "failed_at": 19 }`. |

PostgreSQL stores the chain in `audit_events`. The `audit_event_keys` table maps retry keys to original event IDs. The local development fallback uses the same schema in SQLite.
