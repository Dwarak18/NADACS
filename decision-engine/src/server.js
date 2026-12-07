import { randomUUID } from "node:crypto";
import { isIP } from "node:net";
import { DatabaseSync } from "node:sqlite";
import express from "express";
import { decide, loadPolicyConfig } from "./policy.js";

const app = express();
const port = Number(process.env.PORT || 8080);
const enforcementUrl = process.env.ENFORCEMENT_URL || "http://localhost:8090";
const auditLogUrl = process.env.AUDIT_LOG_URL || "http://localhost:8010";
const config = loadPolicyConfig();
const db = new DatabaseSync(process.env.STATE_PATH || "decisions.db");
db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS responses (
    id INTEGER PRIMARY KEY,
    flow_id TEXT NOT NULL UNIQUE,
    decision_id TEXT NOT NULL UNIQUE,
    detection TEXT NOT NULL,
    decision TEXT NOT NULL
  )
`);
const byId = db.prepare("SELECT decision FROM responses WHERE decision_id = ?");
const byFlow = db.prepare("SELECT decision FROM responses WHERE flow_id = ?");
const saveDecision = db.prepare("UPDATE responses SET decision = ? WHERE decision_id = ?");
const operations = new Map();

app.use(express.json({ limit: "1mb" }));

async function postJson(url, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(3500)
  });
  if (!response.ok) {
    throw new Error(`Upstream returned HTTP ${response.status}`);
  }
  return response.json();
}

async function audit(eventType, decision, required = false) {
  try {
    await postJson(`${auditLogUrl}/events`, {
      event_type: eventType,
      event_key: `${eventType}:${decision.decision_id}`,
      payload: decision
    });
  } catch (error) {
    console.error(`Audit ${eventType} failed for ${decision.decision_id}: ${error.message}`);
    if (required || config.failureMode === "fail-closed") throw error;
  }
}

function persist(decision) {
  saveDecision.run(JSON.stringify(decision), decision.decision_id);
}

function runOnce(decisionId, operation) {
  if (!operations.has(decisionId)) {
    operations.set(decisionId, operation().finally(() => operations.delete(decisionId)));
  }
  return operations.get(decisionId);
}

function recent(column) {
  const order = column === "decision" ? "(json_extract(decision, '$.action') = 'review') DESC, id DESC" : "id DESC";
  return db.prepare(`SELECT ${column} FROM responses ORDER BY ${order} LIMIT 100`).all()
    .map((row) => JSON.parse(row[column]));
}

app.get("/health", (req, res) => {
  const { count } = db.prepare("SELECT COUNT(*) AS count FROM responses").get();
  res.json({ status: "ok", config, detections: count, decisions: count });
});
app.get("/detections", (req, res) => res.json(recent("detection")));
app.get("/decisions", (req, res) => res.json(recent("decision")));

app.post("/detections", async (req, res) => {
  const detection = req.body;
  if (!detection || !/^[a-f0-9]{64}$/.test(detection.flow_id) ||
      !Number.isFinite(detection.confidence) || detection.confidence < 0 || detection.confidence > 1 ||
      !Array.isArray(detection.labels) || !detection.labels.every((label) => typeof label === "string") ||
      typeof detection.src_ip !== "string" || !isIP(detection.src_ip) ||
      typeof detection.segment !== "string" || !/^[\w.-]{1,80}$/.test(detection.segment)) {
    return res.status(400).json({ error: "Invalid detection" });
  }
  const existing = byFlow.get(detection.flow_id);
  const decision = existing ? JSON.parse(existing.decision) : {
    decision_id: randomUUID(),
    flow_id: detection.flow_id,
    confidence: detection.confidence,
    labels: detection.labels,
    ...decide(detection, config),
    created_at: new Date().toISOString()
  };
  if (!existing) {
    db.prepare("INSERT INTO responses (flow_id, decision_id, detection, decision) VALUES (?, ?, ?, ?)")
      .run(decision.flow_id, decision.decision_id, JSON.stringify(detection), JSON.stringify(decision));
  }

  try {
    const result = await runOnce(decision.decision_id, async () => {
      await audit("decision_created", decision);
      if (decision.action === "contain" && !decision.approved_at && decision.enforcement?.status !== "simulated") {
        try {
          decision.enforcement = await postJson(`${enforcementUrl}/actions`, decision);
          persist(decision);
        } catch (error) {
          decision.enforcement = { status: "failed", error: error.message };
          persist(decision);
          await audit("enforcement_failed", decision);
          throw error;
        }
      }
      return decision;
    });
    return res.status(existing ? 200 : 201).json(result);
  } catch {
    return res.status(503).json({ error: "Decision recorded. A dependency is unavailable. Retry the flow." });
  }
});

app.post("/decisions/:decisionId/approve", async (req, res) => {
  if (!req.is("application/json")) {
    return res.status(415).json({ error: "Send a JSON request" });
  }
  const row = byId.get(req.params.decisionId);
  if (!row) return res.status(404).json({ error: "Decision not found" });
  const decision = JSON.parse(row.decision);
  if (decision.action !== "review" && !decision.approved_at) {
    return res.status(409).json({ error: "Only review decisions can be approved" });
  }

  try {
    // A detection replay and an approval may overlap. Wait for any replay, then
    // read the persisted decision again before starting the approval.
    await operations.get(decision.decision_id)?.catch(() => {});
    const result = await runOnce(decision.decision_id, async () => {
      const current = JSON.parse(byId.get(decision.decision_id).decision);
      if (current.approved_at) return current;
      await audit("decision_created", current);
      const approval = {
        ...current,
        action: "contain",
        reason: "Analyst approved containment",
        approved_at: new Date().toISOString()
      };
      await audit("decision_approval_requested", approval);
      approval.enforcement = await postJson(`${enforcementUrl}/actions`, approval);
      await audit("decision_approved", approval, true);
      persist(approval);
      return approval;
    });
    return res.json(result);
  } catch {
    return res.status(503).json({ error: "Approval could not be confirmed. Retry when services are available." });
  }
});

app.listen(port, () => console.log(`Decision engine listening on ${port}`));
