import { useEffect, useRef, useState } from "react";
import { api, ApiError } from "../api";
import { Button, EmptyState, PageHeader, Status } from "../components/ui";
import { useStore } from "../state";
import type { ManagementAudit, TelemetryAlert, TelemetryAudit } from "../types";

type ActivityTab = "alerts" | "audit" | "management";
type ActivityItem = TelemetryAlert | TelemetryAudit | ManagementAudit;
type ActivityItemsByTab = {
  alerts: TelemetryAlert[];
  audit: TelemetryAudit[];
  management: ManagementAudit[];
};

function time(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? value : date.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function severityTone(severity: string): "danger" | "warning" | "info" | "neutral" {
  if (severity === "critical" || severity === "high") return "danger";
  if (severity === "medium") return "warning";
  if (severity === "low") return "info";
  return "neutral";
}

function itemKey(item: ActivityItem): string {
  if ("severity" in item) return `${item.source}-${item.id}-${item.timestamp}`;
  if ("request_id" in item) return `${item.source}-${item.request_id}-${item.timestamp}`;
  return `${item.timestamp}-${item.action}-${item.bundle_id || ""}`;
}

function detailTitle(item: ActivityItem): string {
  if ("severity" in item) return item.operation_id || "Unmatched operation";
  if ("request_id" in item) return `${item.method} ${item.route}`;
  return item.action;
}

export function ActivityView() {
  const store = useStore();
  const [tab, setTab] = useState<ActivityTab>("alerts");
  const [sources, setSources] = useState<string[]>([]);
  const [source, setSource] = useState("");
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("");
  const [evidence, setEvidence] = useState("");
  const [decision, setDecision] = useState("");
  const [stage, setStage] = useState("");
  const [itemsByTab, setItemsByTab] = useState<ActivityItemsByTab>({ alerts: [], audit: [], management: [] });
  const [selected, setSelected] = useState<ActivityItem | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [skipped, setSkipped] = useState(0);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const requestSequence = useRef(0);
  const controller = useRef<AbortController | null>(null);

  useEffect(() => { void api.telemetrySources().then(setSources).catch(() => setSources([])); }, [store.refreshEpoch]);

  const load = async (quiet = false) => {
    const sequence = ++requestSequence.current;
    const requestedTab = tab;
    controller.current?.abort();
    const nextController = new AbortController();
    controller.current = nextController;
    if (!quiet) setLoading(true);
    const params = new URLSearchParams({ limit: "200" });
    if (query.trim()) params.set("q", query.trim());
    if (source) params.set("source", source);
    try {
      if (requestedTab === "alerts") {
        if (severity) params.set("severity", severity);
        if (evidence) params.set("evidence_source", evidence);
        const result = await api.alerts(params, nextController.signal);
        if (sequence !== requestSequence.current) return;
        setItemsByTab((current) => ({ ...current, alerts: result.items })); setSkipped(result.skipped_lines);
      } else if (requestedTab === "audit") {
        if (decision) params.set("decision", decision);
        if (stage) params.set("stage", stage);
        const result = await api.audit(params, nextController.signal);
        if (sequence !== requestSequence.current) return;
        setItemsByTab((current) => ({ ...current, audit: result.items })); setSkipped(result.skipped_lines);
      } else {
        const result = await api.managementAudit(params, nextController.signal);
        if (sequence !== requestSequence.current) return;
        setItemsByTab((current) => ({ ...current, management: result })); setSkipped(0);
      }
      setError("");
      setLastUpdated(new Date());
    } catch (cause) {
      if (nextController.signal.aborted) return;
      if (sequence === requestSequence.current) setError(cause instanceof ApiError ? cause.message : "Unable to refresh security activity.");
    } finally {
      if (sequence === requestSequence.current) setLoading(false);
    }
  };

  useEffect(() => {
    setSelected(null);
    void load();
  }, [tab, source, severity, evidence, decision, stage]);

  useEffect(() => {
    if (store.refreshEpoch > 0) void load(true);
  }, [store.refreshEpoch]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible" && !loading) void load(true);
    }, 15000);
    return () => window.clearInterval(timer);
  }, [tab, source, severity, evidence, decision, stage, query, loading]);

  const submitSearch = () => { void load(); };
  const heading = tab === "alerts" ? "Security alerts" : tab === "audit" ? "Request audit" : "Management activity";
  const items: ActivityItem[] = tab === "alerts" ? itemsByTab.alerts : tab === "audit" ? itemsByTab.audit : itemsByTab.management;
  const selectTab = (next: ActivityTab) => {
    if (next === tab) return;
    requestSequence.current += 1;
    controller.current?.abort();
    controller.current = null;
    setSelected(null);
    setError("");
    setSkipped(0);
    setLoading(true);
    setItemsByTab((current) => next === "alerts" ? { ...current, alerts: [] } : next === "audit" ? { ...current, audit: [] } : { ...current, management: [] });
    setTab(next);
  };

  return (
    <div className="page-stack activity-page">
      <PageHeader eyebrow="Telemetry" title="Security Activity" description="Read-only investigation views. Sources are recorded telemetry mounts; their presence does not report deployment health." actions={<Button onClick={() => { void load(); }}><span aria-hidden="true">↻</span> Refresh</Button>} />
      <div className="activity-tabs" role="tablist" aria-label="Activity type">
        {([["alerts", "Security alerts"], ["audit", "Request audit"], ["management", "Management activity"]] as const).map(([id, label]) => <button key={id} role="tab" aria-selected={tab === id} className={tab === id ? "active" : ""} onClick={() => selectTab(id)}>{label}</button>)}
      </div>
      <section className="panel activity-panel">
        <div className="panel-toolbar activity-toolbar">
          <form className="search-box" onSubmit={(event) => { event.preventDefault(); submitSearch(); }}><span className="sr-only">Search activity</span><span aria-hidden="true">⌕</span><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder={`Search ${heading.toLowerCase()}`} /><button type="submit">Search</button></form>
          {tab !== "management" && <select aria-label="Deployment source" value={source} onChange={(event) => setSource(event.target.value)}><option value="">All deployment sources</option>{sources.map((item) => <option key={item}>{item}</option>)}</select>}
          {tab === "alerts" && <><select aria-label="Severity" value={severity} onChange={(event) => setSeverity(event.target.value)}><option value="">All severities</option>{["low", "medium", "high", "critical"].map((item) => <option key={item}>{item}</option>)}</select><select aria-label="Evidence type" value={evidence} onChange={(event) => setEvidence(event.target.value)}><option value="">All evidence types</option>{["session", "canary", "ip"].map((item) => <option key={item}>{item}</option>)}</select></>}
          {tab === "audit" && <><select aria-label="Decision" value={decision} onChange={(event) => setDecision(event.target.value)}><option value="">All decisions</option>{["origin", "discovery", "shadow", "shadow_rejected", "shadow_error"].map((item) => <option key={item}>{item}</option>)}</select><select aria-label="Evidence stage" value={stage} onChange={(event) => setStage(event.target.value)}><option value="">All evidence stages</option>{["exposure", "interaction", "confirmed"].map((item) => <option key={item}>{item}</option>)}</select></>}
          <span className="muted activity-updated">{lastUpdated ? `Updated ${lastUpdated.toLocaleTimeString()}` : "Not refreshed"}</span>
        </div>
        {skipped > 0 && <div className="inline-alert warning">{skipped} malformed telemetry line{skipped === 1 ? " was" : "s were"} skipped.</div>}
        {error && <div className="inline-alert error" role="alert"><span>{error}</span><Button onClick={() => { void load(); }}>Retry</Button></div>}
        <div className={`activity-layout ${selected ? "with-detail" : ""}`}>
          <div className="table-wrap activity-table">
            {loading && items.length === 0 ? <div className="state-panel" role="status"><span className="spinner" />Loading {heading.toLowerCase()}…</div> : items.length === 0 ? <EmptyState title={`No matching ${heading.toLowerCase()}`}>No records were returned. An empty result does not imply that no runtime is deployed.</EmptyState> : (
              <table>
                <thead>
                  {tab === "alerts" && <tr><th>Time</th><th>Source</th><th>Severity</th><th>Operation</th><th>Evidence</th><th>Attribution</th></tr>}
                  {tab === "audit" && <tr><th>Time</th><th>Source</th><th>Method</th><th>Route</th><th>Stage</th><th>Decision</th><th>Operation</th></tr>}
                  {tab === "management" && <tr><th>Time</th><th>Action</th><th>Outcome</th><th>Workspace</th><th>Bundle</th></tr>}
                </thead>
                <tbody>{items.map((item) => {
                  const active = selected && itemKey(selected) === itemKey(item);
                  if (tab === "alerts") {
                    const alert = item as TelemetryAlert;
                    return <tr key={itemKey(alert)} className={active ? "selected" : ""} onClick={() => setSelected(alert)}><td>{time(alert.timestamp)}</td><td>{alert.source}</td><td><Status tone={severityTone(alert.severity)}>{alert.severity}</Status></td><td>{alert.operation_id || "Unmatched"}</td><td>{alert.evidence.map((entry) => entry.source).join(", ") || "None"}</td><td>{alert.attribution_confidence}</td></tr>;
                  }
                  if (tab === "audit") {
                    const event = item as TelemetryAudit;
                    return <tr key={itemKey(event)} className={active ? "selected" : ""} onClick={() => setSelected(event)}><td>{time(event.timestamp)}</td><td>{event.source}</td><td><span className={`method method-${event.method.toLowerCase()}`}>{event.method}</span></td><td><code>{event.route}</code></td><td>{event.evidence_stage || "—"}</td><td>{event.decision}</td><td>{event.operation_id || "—"}</td></tr>;
                  }
                  const event = item as ManagementAudit;
                  return <tr key={itemKey(event)} className={active ? "selected" : ""} onClick={() => setSelected(event)}><td>{time(event.timestamp)}</td><td>{event.action}</td><td><Status tone={event.outcome === "success" ? "success" : "danger"}>{event.outcome}</Status></td><td>{event.workspace_id || "—"}</td><td>{event.bundle_id || "—"}</td></tr>;
                })}</tbody>
              </table>
            )}
          </div>
          {selected && (
            <aside className="activity-detail" aria-label="Activity details">
              <header><div><span className="eyebrow">{heading}</span><h2>{detailTitle(selected)}</h2></div><button className="icon-button" aria-label="Close details" onClick={() => setSelected(null)}>×</button></header>
              {"severity" in selected && <><div className="detail-kv"><span>Recorded source</span><strong>{selected.source}</strong></div><div className="detail-kv"><span>Severity</span><Status tone={severityTone(selected.severity)}>{selected.severity}</Status></div>{selected.evidence.map((entry) => <div className="evidence-row" key={entry.source}><strong>{entry.source}</strong><span>{entry.exposures} exposures · {entry.interactions} interactions · {entry.confirmed} confirmed</span></div>)}{selected.reasons.length > 0 && <div className="reason-list"><h3>Alert reasons</h3><ul>{selected.reasons.map((reason) => <li key={reason}>{reason}</li>)}</ul></div>}</>}
              <details className="details-panel" open><summary>Event metadata</summary><pre className="code-block">{JSON.stringify(selected, null, 2)}</pre></details>
            </aside>
          )}
        </div>
      </section>
    </div>
  );
}
