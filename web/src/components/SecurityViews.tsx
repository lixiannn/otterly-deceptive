import { useEffect, useState } from "react";
import { api, ApiError } from "../api";
import type { ManagementAudit, TelemetryAlert, TelemetryAudit } from "../types";

interface Props {
  notify: (message: string, tone?: "error" | "success") => void;
}

function formattedTime(value: string) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function severityBadge(severity: string) {
  return <span className={`badge severity-${severity.toLowerCase()}`}>{severity}</span>;
}

export function SecurityViews({ notify }: Props) {
  const [view, setView] = useState<"alerts" | "audit" | "management">("alerts");
  const [sources, setSources] = useState<string[]>([]);
  const [source, setSource] = useState("");
  const [severity, setSeverity] = useState("");
  const [evidenceSource, setEvidenceSource] = useState("");
  const [decision, setDecision] = useState("");
  const [stage, setStage] = useState("");
  const [alerts, setAlerts] = useState<TelemetryAlert[]>([]);
  const [audits, setAudits] = useState<TelemetryAudit[]>([]);
  const [management, setManagement] = useState<ManagementAudit[]>([]);
  const [skipped, setSkipped] = useState(0);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    api.telemetrySources().then(setSources).catch((error: ApiError) => notify(error.message, "error"));
  }, [notify]);

  useEffect(() => {
    let active = true;
    const load = async () => {
      setLoading(true);
      try {
        if (view === "alerts") {
          const query = new URLSearchParams({ limit: "100" });
          if (source) query.set("source", source);
          if (severity) query.set("severity", severity);
          if (evidenceSource) query.set("evidence_source", evidenceSource);
          const result = await api.alerts(query);
          if (active) { setAlerts(result.items); setSkipped(result.skipped_lines); }
        } else if (view === "audit") {
          const query = new URLSearchParams({ limit: "100" });
          if (source) query.set("source", source);
          if (decision) query.set("decision", decision);
          if (stage) query.set("stage", stage);
          const result = await api.audit(query);
          if (active) { setAudits(result.items); setSkipped(result.skipped_lines); }
        } else {
          const result = await api.managementAudit();
          if (active) { setManagement(result); setSkipped(0); }
        }
      } catch (error) {
        if (active) notify((error as ApiError).message, "error");
      } finally {
        if (active) setLoading(false);
      }
    };
    void load();
    const timer = window.setInterval(load, 5000);
    return () => { active = false; window.clearInterval(timer); };
  }, [view, source, severity, evidenceSource, decision, stage, notify]);

  return (
    <section className="card">
      <div className="card-heading">
        <div><h2>Security and audit</h2><p>Read-only views of runtime telemetry and management activity. No alert is acknowledged or suppressed here.</p></div>
        <button className="button secondary" onClick={() => window.location.reload()}>Refresh</button>
      </div>
      <div className="tabs secondary-tabs" role="tablist">
        <button className={view === "alerts" ? "active" : ""} onClick={() => setView("alerts")}>Security alerts</button>
        <button className={view === "audit" ? "active" : ""} onClick={() => setView("audit")}>Deployment audit</button>
        <button className={view === "management" ? "active" : ""} onClick={() => setView("management")}>Management activity</button>
      </div>

      {view !== "management" && (
        <div className="filters">
          <label className="field"><span>Deployment source</span><select value={source} onChange={(event) => setSource(event.target.value)}><option value="">All sources</option>{sources.map((item) => <option key={item}>{item}</option>)}</select></label>
          {view === "alerts" ? (
            <>
              <label className="field"><span>Severity</span><select value={severity} onChange={(event) => setSeverity(event.target.value)}><option value="">All severities</option>{["low", "medium", "high", "critical"].map((item) => <option key={item}>{item}</option>)}</select></label>
              <label className="field"><span>Evidence source</span><select value={evidenceSource} onChange={(event) => setEvidenceSource(event.target.value)}><option value="">Any evidence</option>{["session", "canary", "ip"].map((item) => <option key={item}>{item}</option>)}</select></label>
            </>
          ) : (
            <>
              <label className="field"><span>Decision</span><select value={decision} onChange={(event) => setDecision(event.target.value)}><option value="">All decisions</option>{["origin", "discovery", "shadow", "shadow_rejected", "shadow_error"].map((item) => <option key={item}>{item}</option>)}</select></label>
              <label className="field"><span>Evidence stage</span><select value={stage} onChange={(event) => setStage(event.target.value)}><option value="">All stages</option>{["exposure", "interaction", "confirmed"].map((item) => <option key={item}>{item}</option>)}</select></label>
            </>
          )}
        </div>
      )}

      {skipped > 0 && <div className="notice warning">{skipped} malformed telemetry line(s) were skipped.</div>}
      {loading && <p className="muted">Loading telemetry…</p>}

      {view === "alerts" && (
        <div className="event-list">
          {!loading && alerts.length === 0 && <p className="empty">No matching alerts in the mounted telemetry sources.</p>}
          {alerts.map((alert) => (
            <article className="event-card" key={`${alert.source}-${alert.id}`}>
              <div className="event-heading">{severityBadge(alert.severity)}<strong>{alert.operation_id || "Unmatched operation"}</strong><span>{formattedTime(alert.timestamp)}</span></div>
              <div className="metadata"><span>Source: {alert.source}</span><span>Behavior: {alert.behavior_confidence}</span><span>Attribution: {alert.attribution_confidence}</span></div>
              <div className="badges">{alert.evidence.map((item) => <span className="badge neutral" key={item.source}>{item.source} · {item.exposures} exposures · {item.interactions} interactions · {item.confirmed} confirmed</span>)}</div>
              <p>{alert.reasons.join("; ")}</p>
            </article>
          ))}
        </div>
      )}

      {view === "audit" && (
        <div className="table-scroll">
          <table>
            <thead><tr><th>Time</th><th>Source</th><th>Method</th><th>Route</th><th>Stage</th><th>Decision</th><th>Operation</th><th>Credential</th></tr></thead>
            <tbody>{audits.map((event, index) => <tr key={`${event.request_id}-${index}`}><td>{formattedTime(event.timestamp)}</td><td>{event.source}</td><td><span className="method">{event.method}</span></td><td><code>{event.route}</code></td><td><span className="badge neutral">{event.evidence_stage || "—"}</span></td><td><span className="badge neutral">{event.decision}</span></td><td>{event.operation_id || "—"}</td><td>{event.credential_purpose || (event.canary_ids?.length ? "verified" : "—")}</td></tr>)}</tbody>
          </table>
          {!loading && audits.length === 0 && <p className="empty">No matching deployment audit events.</p>}
        </div>
      )}

      {view === "management" && (
        <div className="table-scroll">
          <table>
            <thead><tr><th>Time</th><th>Action</th><th>Outcome</th><th>Workspace</th><th>Bundle</th><th>Detail</th></tr></thead>
            <tbody>{management.map((event, index) => <tr key={`${event.timestamp}-${index}`}><td>{formattedTime(event.timestamp)}</td><td>{event.action}</td><td><span className={`badge ${event.outcome === "success" ? "success" : "danger"}`}>{event.outcome}</span></td><td>{event.workspace_id || "—"}</td><td>{event.bundle_id || "—"}</td><td>{event.detail || "—"}</td></tr>)}</tbody>
          </table>
          {!loading && management.length === 0 && <p className="empty">No management actions have been recorded.</p>}
        </div>
      )}
    </section>
  );
}
