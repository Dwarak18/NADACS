# Threat model

NADACS is intended for a trusted lab. Agents observe synthetic records, PCAPs or authorized interfaces. The central services accept flow records and decisions over HTTP. The dashboard and detector bind to loopback under the default Compose configuration.

| Risk | Control and remaining exposure |
| --- | --- |
| False positives during backups or updates | Local rate baselines and analyst review reduce unnecessary response. Configure known infrastructure as review-only. The synthetic model requires validation against the deployment's traffic. |
| Slow scans and encrypted traffic | The detector uses packet rates, timing, sizes, flags and destination port distributions. Activity beneath these thresholds can evade detection. |
| Agent loss or network partition | The agent stores unsent flows on disk, continues local SYN-burst detection and retries delivery. Losing the agent's disk or exhausting storage can still lose visibility. |
| Unauthorized approval or model training | The deployment limits exposure to loopback and the Compose network. The API assumes trusted operators and services. Shared or remote deployments require authentication and transport protection. |
| Duplicate events after timeout or retry | The detector, decision engine, enforcement service and audit log use stable IDs. Audit writes serialize chain updates. |
| Audit tampering | Chain verification checks every link and hash. A privileged database administrator can rewrite the chain or truncate its tail. Comparison against a separately stored chain head would detect that scenario. |
| Accidental network isolation | The enforcement service validates inputs and persists simulation previews. It has no switch or firewall client. |
