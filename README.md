# NADACS

NADACS is a lab platform for distributed network anomaly detection and simulated containment. Agents submit network flow metadata to a hybrid detector. The decision engine applies response policy, the audit service records each stage, and the dashboard shows the activity and pending analyst reviews.

```text
Synthetic flow records / local PCAP / mirrored interface
  -> capture agent and durable delivery queue
  -> detection engine (statistical rules + Isolation Forest)
  -> decision engine (observe / review / contain)
  -> simulated enforcement

Detection, decision and enforcement -> PostgreSQL audit chain
Dashboard -> recent flows, flagged sources, reviews, actions and audit events
```

## Run the lab

Start Docker Desktop, then run from the repository root:

```powershell
docker compose up --build -d --wait
docker compose run --rm --build capture-agent --mode synthetic --count 12 --attack-ratio 0
docker compose run --rm capture-agent --mode synthetic --count 13 --attack-ratio 1 --interval 0.05
```

Open [the dashboard](http://localhost:5173). The first agent run seeds normal flows. The second submits synthetic telemetry that exercises the review and automatic containment paths. Approve a pending item in the decision queue to see its simulated action and audit entries.

Copy `.env.example` to `.env` to override ports, PostgreSQL setup, policy and simulation mode. Published ports are bound to loopback. PostgreSQL initializes credentials when it first creates its data volume. Use `docker compose down` to stop the stack and preserve its data.

## Capture modes

Run the agent locally for a PCAP or a mirrored interface that you are authorized to monitor:

```powershell
cd capture-agent
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe src/agent.py --mode pcap --pcap sample.pcap --agent-id mirror-a --segment lab-a
.\.venv\Scripts\python.exe src/agent.py --mode live --interface "<interface>" --agent-id mirror-a --segment lab-a
.\.venv\Scripts\python.exe src/agent.py --mode flush
```

Live capture requires OS packet-capture support and access to the selected interface. On Windows, Scapy uses Npcap for live capture. Set `DETECTION_ENGINE_URL` if you use a different detector address. Give each agent its own `--spool` path and segment identifier. For a multi-host lab, make the detector reachable over a trusted network using a deployment-specific ingress configuration.

The collector aggregates directional IP flows and sends addresses, ports, timing, sizes and flags. Port 443 serves as an encryption hint. The agent writes extracted flow records to a local SQLite queue, keeps collecting during a delivery outage, and emits a local short-SYN burst alert. It retries transient failures and retains rejected records for inspection. Run `--mode flush` with the same spool to resume delivery from a stopped agent.

## Detection and policy

The detector combines rolling packet rates, short SYN flows, connection rate, destination port entropy and packet sizes with Isolation Forest. The default model learns a seeded synthetic baseline. Post 10 to 10,000 known-normal flow records to `/model/train` to replace it. Compose persists the training vectors and scored results. Rolling windows rebuild as new flows arrive.

- **0.90 and above with a detection label** triggers automatic simulated containment.
- **0.60 and above without automatic containment** goes to analyst review.
- **Below 0.60** records an observation.

Set `REVIEW_ONLY_SOURCES` to a comma-separated list of known sources, such as backup servers, to require approval even at high confidence. The confidence value ranks alerts. Calibration against labeled network traffic is a separate measurement.

If detection cannot write its audit event or deliver its decision, the agent retains the flow and the detector returns HTTP 503. In the decision service, `fail-closed` requires a successful audit write before requesting containment. `fail-open` allows the simulation request after a decision-stage audit failure once a detection reached that stage. Enforcement persists the simulated action and returns success after recording it in the audit log. A failed approval can be retried. Both modes leave traffic unchanged.

## Verify

```powershell
python scripts/smoke_test.py
node --test decision-engine/src/policy.test.js enforcement/src/enforcer.test.js
python -m compileall -q capture-agent audit-log detection-engine
```

The smoke test uses synthetic flow records to exercise all three policy outcomes, automatic simulation, concurrent analyst approvals, flow retries and audit-chain verification. It adds test records to the running stack.

## Scope and roadmap

This is a single-instance deployment of each central service for a trusted lab. The dashboard's approval endpoint assumes trusted operators, and its threat map groups flagged sources by network segment. Containment produces OpenFlow-style or iptables command previews. The audit chain detects changes to linked records and requires an externally retained head for resistance to a privileged full rewrite or truncation.

Before moving beyond a lab, add authenticated agent and analyst identities, explicit retention and storage limits, and deployment monitoring. For a research evaluation, use labeled traffic and measure precision, recall, false positives and ingestion latency for rules alone, Isolation Forest alone and the combined detector.

- [API contract](docs/api-contract.md)
- [Threat model](docs/threat-model.md)
