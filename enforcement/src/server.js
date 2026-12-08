import { randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import express from "express";
import { buildCommand } from "./enforcer.js";

const app = express();
const port = Number(process.env.PORT || 8090);
const mode = process.env.ENFORCEMENT_MODE || "simulated-openflow";
const auditLogUrl = process.env.AUDIT_LOG_URL || "http://localhost:8010";
const db = new DatabaseSync(process.env.STATE_PATH || "enforcement.db");
db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY,
    decision_id TEXT NOT NULL UNIQUE,
    result TEXT NOT NULL
  )
`);
const lookup = db.prepare("SELECT result FROM actions WHERE decision_id = ?");
buildCommand({ target: { ip: "127.0.0.1" } }, mode);

app.use(express.json({ limit: "1mb" }));

app.get("/health", (req, res) => {
  const { count } = db.prepare("SELECT COUNT(*) AS count FROM actions").get();
  res.json({ status: "ok", mode, actions: count });
});

app.get("/actions", (req, res) => {
  res.json(db.prepare("SELECT result FROM actions ORDER BY id DESC LIMIT 100").all()
    .map((row) => JSON.parse(row.result)));
});

app.post("/actions", async (req, res) => {
  const decision = req.body;
  if (!decision || decision.action !== "contain" || typeof decision.decision_id !== "string" ||
      !/^[a-f0-9-]{36}$/.test(decision.decision_id)) {
    return res.status(400).json({ error: "A containment decision with a valid decision ID is required" });
  }
  let command;
  try {
    command = buildCommand(decision, mode);
  } catch (error) {
    return res.status(400).json({ error: error.message });
  }
  const existing = lookup.get(decision.decision_id);
  const result = existing ? JSON.parse(existing.result) : {
    action_id: randomUUID(),
    decision_id: decision.decision_id,
    status: "simulated",
    mode,
    command,
    created_at: new Date().toISOString()
  };
  if (!existing) {
    db.prepare("INSERT INTO actions (decision_id, result) VALUES (?, ?)")
      .run(decision.decision_id, JSON.stringify(result));
  }

  try {
    const response = await fetch(`${auditLogUrl}/events`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        event_type: "enforcement_action_created",
        event_key: `enforcement_action_created:${result.action_id}`,
        payload: result
      }),
      signal: AbortSignal.timeout(2500)
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
  } catch (error) {
    console.error(`Audit failed for action ${result.action_id}: ${error.message}`);
    return res.status(503).json({ error: "Simulation recorded. Audit is unavailable. Retry the decision." });
  }

  return res.status(existing ? 200 : 201).json(result);
});

app.listen(port, () => console.log(`Enforcement service listening on ${port}`));
