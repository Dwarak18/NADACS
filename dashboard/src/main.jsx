import React, { useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import { Activity, AlertTriangle, FileCheck2, ShieldCheck } from "lucide-react";
import "./styles.css";

async function fetchJson(url, options) {
  const response = await fetch(url, { signal: AbortSignal.timeout(20000), ...options });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.error || `${url} returned ${response.status}`);
  }
  return response.json();
}

function StatusCard({ icon: Icon, label, value, detail }) {
  return (
    <section className="status-card">
      <Icon size={22} />
      <div>
        <p>{label}</p>
        <strong className="tabular-nums">{value}</strong>
        <span>{detail}</span>
      </div>
    </section>
  );
}

function DecisionRow({ decision, onApprove, approving }) {
  return (
    <tr>
      <td>
        <span className={`pill ${decision.action}`}>
          {decision.enforcement?.status === "failed" ? "Failed" : decision.action}
        </span>
      </td>
      <td>{decision.target?.ip || "unknown"}</td>
      <td>{decision.labels?.join(", ") || "none"}</td>
      <td>{Math.round(Number(decision.confidence || 0) * 100)}%</td>
      <td>{decision.reason}</td>
      <td>
        {decision.action === "review" ? (
          <button disabled={Boolean(approving)} onClick={() => onApprove(decision.decision_id)}>
            {approving === decision.decision_id ? "Approving…" : "Approve"}
          </button>
        ) : (
          <span className="muted">-</span>
        )}
      </td>
    </tr>
  );
}

function FlowViews({ detections }) {
  const sources = new Map();
  for (const detection of detections) {
    if (!detection.labels?.length) continue;
    const key = JSON.stringify([detection.segment, detection.src_ip]);
    const source = sources.get(key) || { detection, count: 0 };
    source.count += 1;
    sources.set(key, source);
  }
  const threats = [...sources.values()].sort((a, b) => b.count - a.count);
  return (
    <>
      <section className="panel">
        <div className="panel-heading">
          <h2>Threat Map</h2>
          <span>Recent flagged flows by segment and source</span>
        </div>
        <ul className="list">
          {threats.map(({ detection, count }) => (
            <li key={detection.flow_id} className="threat-row">
              <span>{detection.segment} / {detection.src_ip}</span>
              <meter aria-label="Flagged flows" value={count} max={Math.max(1, detections.length)} />
              <strong>{count}</strong>
            </li>
          ))}
          {!threats.length && <li className="empty">No flagged sources in the current window.</li>}
        </ul>
      </section>
      <section className="panel">
        <div className="panel-heading">
          <h2>Recent Flows</h2>
          <span>{detections.length} flows</span>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Time</th><th>Agent / segment</th><th>Route</th><th>Protocol</th><th>Traffic</th><th>Signals</th></tr>
            </thead>
            <tbody>
              {detections.map(({ flow_id, flow, labels, reasons }) => (
                <tr key={flow_id}>
                  <td>{new Date(flow.end_time).toLocaleTimeString()}</td>
                  <td>{flow.agent_id}<br />{flow.segment}</td>
                  <td>{flow.src_ip} → {flow.dst_ip}<br />Destination port {flow.dst_port}</td>
                  <td>{flow.protocol}</td>
                  <td>{flow.bytes.toLocaleString()} B / {flow.packets.toLocaleString()} packets</td>
                  <td title={reasons.join("; ")}>{labels.join(", ") || "None"}</td>
                </tr>
              ))}
              {!detections.length && <tr><td colSpan="6" className="empty">No flows received yet.</td></tr>}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}

function App() {
  const [detections, setDetections] = useState([]);
  const [decisions, setDecisions] = useState([]);
  const [actions, setActions] = useState([]);
  const [events, setEvents] = useState([]);
  const [verify, setVerify] = useState(null);
  const [error, setError] = useState("");
  const [approvalError, setApprovalError] = useState("");
  const [approving, setApproving] = useState("");

  async function load() {
    try {
      const sources = [
        ["/api/detections", setDetections],
        ["/api/decisions", setDecisions],
        ["/api/actions", setActions],
        ["/api/audit/events", setEvents],
        ["/api/audit/verify", setVerify]
      ];
      const results = await Promise.allSettled(sources.map(async ([url, update]) => update(await fetchJson(url))));
      if (results.at(-1).status === "rejected") setVerify(null);
      setError(results.filter((result) => result.status === "rejected").map((result) => result.reason.message).join(". "));
    } catch (err) {
      setError(err.message);
    }
  }

  async function approve(decisionId) {
    setApproving(decisionId);
    setApprovalError("");
    try {
      const decision = await fetchJson(`/api/decisions/${decisionId}/approve`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}"
      });
      setDecisions((current) => current.map((item) => item.decision_id === decisionId ? decision : item));
      await load();
    } catch (err) {
      setApprovalError(err.message);
    } finally {
      setApproving("");
    }
  }

  useEffect(() => {
    load();
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, []);

  const summary = useMemo(() => {
    return {
      contain: decisions.filter((item) => item.enforcement?.status === "simulated").length,
      review: decisions.filter((item) => item.action === "review").length,
      observe: decisions.filter((item) => item.action === "observe").length
    };
  }, [decisions]);

  return (
    <main>
      <header>
        <div>
          <h1>NADACS</h1>
          <p>Distributed anomaly detection and auto-containment console</p>
        </div>
        <button onClick={load}>Refresh</button>
      </header>

      {error && <div className="error" role="status">Some panels could not refresh. {error}</div>}
      {approvalError && <div className="error" role="alert">{approvalError}</div>}

      <section className="status-grid">
        <StatusCard icon={AlertTriangle} label="Review Queue" value={summary.review} detail="Human approval required" />
        <StatusCard icon={ShieldCheck} label="Contained" value={summary.contain} detail="Simulated enforcement actions" />
        <StatusCard icon={Activity} label="Observed" value={summary.observe} detail="Below response threshold" />
        <StatusCard icon={FileCheck2} label="Audit Chain" value={verify ? (verify.valid ? "Valid" : "Invalid") : "Unavailable"}
          detail={verify?.failed_at ? `Failed at event ${verify.failed_at}` : `${verify?.events ?? "—"} events`} />
      </section>

      <section className="panel">
        <div className="panel-heading">
          <h2>Decision Queue</h2>
          <span>{decisions.length} recent decisions</span>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Action</th>
                <th>Source</th>
                <th>Labels</th>
                <th>Confidence</th>
                <th>Reason</th>
                <th>Review</th>
              </tr>
            </thead>
            <tbody>
              {[...decisions].sort((a, b) => Number(b.action === "review") - Number(a.action === "review")).map((decision) => (
                <DecisionRow key={decision.decision_id} decision={decision} onApprove={approve} approving={approving} />
              ))}
              {!decisions.length ? (
                <tr>
                  <td colSpan="6" className="empty">No detections received yet.</td>
                </tr>
              ) : null}
            </tbody>
          </table>
        </div>
      </section>

      <FlowViews detections={detections} />

      <section className="two-column">
        <div className="panel">
          <div className="panel-heading">
            <h2>Enforcement</h2>
            <span>{actions.length} actions</span>
          </div>
          <ul className="list">
            {actions.map((action) => (
              <li key={action.action_id}>
                <strong>{action.status}</strong>
                <code>{action.command}</code>
              </li>
            ))}
            {!actions.length ? <li className="empty">No containment actions yet.</li> : null}
          </ul>
        </div>

        <div className="panel">
          <div className="panel-heading">
            <h2>Audit Events</h2>
            <span>{events.length} latest</span>
          </div>
          <ul className="list">
            {events.map((event) => (
              <li key={event.id}>
                <details>
                  <summary>{event.event_type} <small>{new Date(event.created_at).toLocaleString()}</small></summary>
                  <code>{event.event_hash}</code>
                  <pre>{JSON.stringify(event.payload, null, 2)}</pre>
                </details>
              </li>
            ))}
            {!events.length ? <li className="empty">Audit log is empty.</li> : null}
          </ul>
        </div>
      </section>
    </main>
  );
}

createRoot(document.getElementById("root")).render(<App />);

