import { useEffect, useState } from "react";
import { api, ApiError } from "../api";
import { Button, ErrorState, Field, JsonField, LoadingState, PageHeader } from "../components/ui";
import { draftKey, useStore } from "../state";
import type { Json } from "../types";
import {
  clone,
  dashboardSourceFromName,
  dashboardTelemetryPaths,
  defaultServiceConfig,
  normalizePlannerConfig,
  plannerConfigOrDefault,
  TELEMETRY_VOLUME_ROOT,
  updateAt,
  validDashboardSource,
  valueAt,
} from "../utils";

const sections = [
  ["mode", "Operating mode"],
  ["telemetry", "Dashboard telemetry"],
  ["evidence", "Evidence correlation"],
  ["thresholds", "Alert thresholds"],
  ["webhook", "Webhook integrations"],
  ["containment", "Containment"],
  ["runtime", "Advanced runtime"],
  ["model", "Model generation"],
] as const;

function Toggle({ label, hint, checked, onChange }: { label: string; hint?: string; checked: boolean; onChange: (value: boolean) => void }) {
  return <label className="toggle-row"><span><strong>{label}</strong>{hint && <small>{hint}</small>}</span><input type="checkbox" checked={checked} onChange={(event) => onChange(event.target.checked)} /><i aria-hidden="true" /></label>;
}

function pathValue(config: Json, path: string): unknown {
  return valueAt(config, path.split("."));
}

function setPath(config: Json, path: string, value: unknown): Json {
  return updateAt(config, path.split("."), value);
}

export function SettingsView({ workspaceId }: { workspaceId: string }) {
  const store = useStore();
  const workspace = store.workspaces[workspaceId];
  const [section, setSection] = useState<(typeof sections)[number][0]>("mode");
  const [service, setService] = useState<Json>(() => clone(workspace?.service_config ?? defaultServiceConfig()));
  const [planner, setPlanner] = useState<Json>(() => clone(plannerConfigOrDefault(workspace?.planner_config)));
  const [jsonValid, setJsonValid] = useState(true);
  const [plannerJsonValid, setPlannerJsonValid] = useState(true);
  const [busy, setBusy] = useState("");
  const serviceKey = draftKey("service", workspaceId);
  const plannerKey = draftKey("planner", workspaceId);

  useEffect(() => { void store.loadWorkspace(workspaceId, true); }, [workspaceId, store.loadWorkspace]);
  useEffect(() => {
    if (!workspace) return;
    const serviceDraft = store.drafts[serviceKey]?.value as Json | undefined;
    const plannerDraft = store.drafts[plannerKey]?.value as Json | undefined;
    setService(clone(serviceDraft ?? workspace.service_config ?? defaultServiceConfig()));
    setPlanner(clone(plannerDraft ?? plannerConfigOrDefault(workspace.planner_config)));
  }, [workspace?.id, workspace?.revision]);

  useEffect(() => {
    setJsonValid(true);
    setPlannerJsonValid(true);
  }, [section]);

  if (!workspace) return store.workspaceErrors[workspaceId] ? <ErrorState message={store.workspaceErrors[workspaceId]} retry={() => { void store.loadWorkspace(workspaceId, true); }} /> : <LoadingState label="Loading settings…" />;

  const advertisedOperations = [
    ...(workspace.spec?.operations ?? []),
    ...(workspace.plan?.operations.filter((operation) => operation.kind === "decoy") ?? []),
  ];
  const advertisedPaths = Array.from(new Set(advertisedOperations.flatMap((operation) => {
    const path = operation.path.replace(/\/$/, "") || "/";
    const methods = operation.method.toUpperCase();
    if ((methods === "GET" || methods === "HEAD") && (path === "/index.php" || path.endsWith("/index.php"))) {
      return [operation.path, path.slice(0, -"index.php".length) || "/"];
    }
    return [operation.path];
  }))).sort((left, right) => left.localeCompare(right));
  const advertisedOperationCount = advertisedOperations.length;

  const applyService = (next: Json) => {
    setService(next);
    store.setDraft(serviceKey, clone(next), workspace.revision);
  };
  const changeService = (path: string, value: unknown) => applyService(setPath(service, path, value));
  const changePlanner = (key: string, value: unknown) => {
    const next = { ...planner, [key]: value };
    setPlanner(next);
    store.setDraft(plannerKey, clone(next), workspace.revision);
  };
  const value = (path: string) => pathValue(service, path);
  const text = (path: string) => String(value(path) ?? "");
  const number = (path: string, fallback = 0) => Number(value(path) ?? fallback);
  const boolean = (path: string, fallback = false) => {
    const current = value(path);
    return current === undefined ? fallback : Boolean(current);
  };
  const dashboardSource = text("telemetry.dashboard_source");
  const dashboardSourceValid = dashboardSource === "" || validDashboardSource(dashboardSource);
  const setDashboardTelemetry = (enabled: boolean) => {
    if (!enabled) {
      let next = setPath(service, "telemetry.dashboard_source", "");
      next = setPath(next, "telemetry.audit_path", `${TELEMETRY_VOLUME_ROOT}/audit.jsonl`);
      next = setPath(next, "telemetry.alert_path", `${TELEMETRY_VOLUME_ROOT}/alerts.jsonl`);
      applyService(next);
      return;
    }
    const source = validDashboardSource(dashboardSource) ? dashboardSource : dashboardSourceFromName(workspace.name);
    const paths = dashboardTelemetryPaths(source);
    let next = setPath(service, "telemetry.dashboard_source", source);
    next = setPath(next, "telemetry.audit_path", paths.audit_path);
    next = setPath(next, "telemetry.alert_path", paths.alert_path);
    applyService(next);
  };
  const changeDashboardSource = (nextSource: string) => {
    let next = setPath(service, "telemetry.dashboard_source", nextSource);
    if (nextSource === "") {
      next = setPath(next, "telemetry.audit_path", `${TELEMETRY_VOLUME_ROOT}/audit.jsonl`);
      next = setPath(next, "telemetry.alert_path", `${TELEMETRY_VOLUME_ROOT}/alerts.jsonl`);
    } else if (validDashboardSource(nextSource)) {
      const paths = dashboardTelemetryPaths(nextSource);
      next = setPath(next, "telemetry.audit_path", paths.audit_path);
      next = setPath(next, "telemetry.alert_path", paths.alert_path);
    }
    applyService(next);
  };

  const save = async () => {
    setBusy("save");
    try {
      let updated = workspace;
      if (section === "model") {
        if (!plannerJsonValid) throw new Error("Fix invalid JSON before saving.");
        const next = await api.savePlannerConfig(workspace.id, updated.revision, normalizePlannerConfig(planner));
        updated = next;
        store.updateWorkspace(updated);
        store.clearDraft(plannerKey);
      } else {
        if (!jsonValid) throw new Error("Fix invalid JSON before saving.");
        const next = await api.saveServiceConfig(workspace.id, updated.revision, service);
        updated = next;
        store.updateWorkspace(updated);
        store.clearDraft(serviceKey);
      }
      void store.refreshSummaries();
      store.notify(section === "model" ? "Model configuration saved." : "Service configuration validated and saved.", "success");
    } catch (error) { store.notify(error instanceof ApiError ? error.message : error instanceof Error ? error.message : "Unable to save settings."); }
    finally { setBusy(""); }
  };

  const dirty = section === "model" ? Boolean(store.drafts[plannerKey]?.dirty) : Boolean(store.drafts[serviceKey]?.dirty);
  const serviceDirty = Boolean(store.drafts[serviceKey]?.dirty);
  const plannerDirty = Boolean(store.drafts[plannerKey]?.dirty);

  return (
    <div className="page-stack">
      <PageHeader eyebrow={workspace.name} title="Settings" description="Detection, containment, runtime, and model configuration for this application." actions={dirty && <span className="save-state">Unsaved changes</span>} />
      <div className="settings-layout">
        <nav className="settings-nav" aria-label="Settings sections">
          {sections.map(([id, label]) => <button key={id} className={section === id ? "active" : ""} onClick={() => setSection(id)}>{label}{id === "model" && plannerDirty ? <span className="dirty-dot" title="Unsaved changes" /> : id !== "model" && serviceDirty ? <span className="dirty-dot" title="Unsaved changes" /> : null}</button>)}
        </nav>
        <section className="panel settings-panel">
          <div className="settings-content">
            {section === "mode" && <>
              <header><h2>Operating mode</h2><p>Choose whether the runtime only observes or serves reviewed deception responses.</p></header>
              <Field label="Runtime mode" hint="Mode changes take effect only when a new approved bundle is deployed."><select value={text("mode")} onChange={(event) => changeService("mode", event.target.value)}><option value="observe">Observe only</option><option value="deceive">Serve reviewed deception responses</option></select></Field>
              <Field label="Genuine origin"><input value={text("origin")} onChange={(event) => changeService("origin", event.target.value)} placeholder="https://api.your-application.com" /></Field>
              <Toggle label="Preserve client Host header" hint="Forward the received Host header instead of replacing it with the origin host." checked={boolean("preserve_client_host")} onChange={(next) => changeService("preserve_client_host", next)} />
              <Toggle label="Enable OpenAPI discovery" hint="Publish the client-visible OpenAPI document and advertise it through standard Link headers on approved OpenAPI responses." checked={boolean("discovery.enabled")} onChange={(next) => changeService("discovery", { ...(value("discovery") as Json | undefined), enabled: next, path: next ? text("discovery.path") || "/openapi.json" : text("discovery.path") })} />
              {boolean("discovery.enabled") && <Field label="Discovery path" hint="Must not overlap a genuine or decoy operation."><input value={text("discovery.path")} onChange={(event) => changeService("discovery.path", event.target.value)} placeholder="/openapi.json" /></Field>}
              {boolean("discovery.enabled") && advertisedOperationCount > 0 && <div className="inline-alert neutral"><strong>Automatic advertisement</strong><span>{`Discovery is advertised on ${advertisedOperationCount} approved OpenAPI operation${advertisedOperationCount === 1 ? "" : "s"} across ${advertisedPaths.length} path${advertisedPaths.length === 1 ? "" : "s"}, including directory aliases for index.php where present.`}</span><details><summary>Show advertised response paths</summary><ul>{advertisedPaths.map((path) => <li key={path}><code>{path}</code></li>)}</ul></details></div>}
            </>}
            {section === "telemetry" && <>
              <header><h2>Dashboard telemetry</h2><p>Write runtime audit and alert logs into the shared telemetry volume so they appear in the management dashboard.</p></header>
              <Toggle label="Send runtime telemetry to dashboard" hint="Use the shared otterly-telemetry Docker volume and expose this runtime as a named source in Security Activity." checked={Boolean(dashboardSource)} onChange={setDashboardTelemetry} />
              {dashboardSource && <>
                <Field label="Dashboard telemetry source" hint="A single directory name such as dvwa. It appears in the Security Activity source selector."><input value={dashboardSource} pattern="[A-Za-z0-9][A-Za-z0-9._-]*" onChange={(event) => changeDashboardSource(event.target.value)} /></Field>
                {!dashboardSourceValid && <div className="inline-alert error" role="alert">Use one directory name containing letters, digits, dots, underscores, or hyphens.</div>}
                <div className="form-grid two">
                  <Field label="Audit log path"><input readOnly value={text("telemetry.audit_path")} /></Field>
                  <Field label="Alert log path"><input readOnly value={text("telemetry.alert_path")} /></Field>
                </div>
                <p className="muted">Start the dashboard with <code>make management-up</code>. The runtime deployment must mount the same <code>otterly-telemetry</code> volume at <code>/var/log/otterly</code>.</p>
              </>}
            </>}
            {section === "evidence" && <>
              <header><h2>Evidence correlation</h2><p>Control which weak signals are correlated within the evidence window. These signals do not assign a maliciousness score.</p></header>
              <div className="form-grid two"><Field label="Correlation window"><input value={text("evidence.window")} onChange={(event) => changeService("evidence.window", event.target.value)} /></Field><Field label="Duplicate suppression window"><input value={text("evidence.dedupe_window")} onChange={(event) => changeService("evidence.dedupe_window", event.target.value)} /></Field></div>
              {([["session", "Session activity", "Correlate behavior within a signed client session."], ["canary", "Canary replay", "Correlate use of issued synthetic credentials."], ["ip", "Client address", "Correlate activity by observed client IP address."]] as const).map(([id, label, hint]) => <Toggle key={id} label={label} hint={hint} checked={boolean(`evidence.${id}.enabled`, true)} onChange={(next) => changeService(`evidence.${id}.enabled`, next)} />)}
            </>}
            {section === "thresholds" && <>
              <header><h2>Alert thresholds</h2><p>Thresholds map observed interactions to low, medium, or high alert severity. A threshold must remain internally consistent.</p></header>
              <Field label="Alert cooldown"><input value={text("alerts.cooldown")} onChange={(event) => changeService("alerts.cooldown", event.target.value)} /></Field>
              <div className="threshold-table table-wrap"><table><thead><tr><th>Signal</th><th>Low total</th><th>Medium distinct</th><th>High distinct</th></tr></thead><tbody>{["session", "canary", "ip"].map((source) => <tr key={source}><td>{source.charAt(0).toUpperCase() + source.slice(1)}</td>{["low_total", "medium_distinct", "high_distinct"].map((field) => <td key={field}><input aria-label={`${source} ${field}`} type="number" min={1} value={number(`evidence.${source}.${field}`)} onChange={(event) => changeService(`evidence.${source}.${field}`, Number(event.target.value))} /></td>)}</tr>)}</tbody></table></div>
            </>}
            {section === "webhook" && <>
              <header><h2>Webhook integrations</h2><p>Deliver matching alerts to an external endpoint with retries and an environment-backed authentication header.</p></header>
              <Toggle label="Enable webhook delivery" checked={boolean("webhook.enabled")} onChange={(next) => changeService("webhook.enabled", next)} />
              <div className="form-grid two"><Field label="Endpoint URL"><input value={text("webhook.url")} onChange={(event) => changeService("webhook.url", event.target.value)} placeholder="https://alerts.your-application.com/webhook" /></Field><Field label="Minimum severity"><select value={text("webhook.min_severity")} onChange={(event) => changeService("webhook.min_severity", event.target.value)}>{["low", "medium", "high", "critical"].map((severity) => <option key={severity}>{severity}</option>)}</select></Field><Field label="Request timeout"><input value={text("webhook.timeout")} onChange={(event) => changeService("webhook.timeout", event.target.value)} /></Field><Field label="Maximum attempts"><input type="number" min={1} value={number("webhook.max_attempts")} onChange={(event) => changeService("webhook.max_attempts", Number(event.target.value))} /></Field><Field label="Authentication header"><input value={text("webhook.auth_header_name")} onChange={(event) => changeService("webhook.auth_header_name", event.target.value)} /></Field><Field label="Token environment variable" hint="The token value is read by the runtime and is not stored here."><input value={text("webhook.auth_header_env")} onChange={(event) => changeService("webhook.auth_header_env", event.target.value)} /></Field></div>
              <Toggle label="Include client address" hint="Adds the observed address to webhook payloads. Confirm this matches your data-handling policy." checked={boolean("webhook.include_client_address")} onChange={(next) => changeService("webhook.include_client_address", next)} />
            </>}
            {section === "containment" && <>
              <header><h2>Containment</h2><p>Containment controls how a correlated canary or high-severity session is handled. Persistent containment also requires an internal containment cookie.</p></header>
              <Toggle label="Persistent containment" checked={boolean("containment.persistent")} onChange={(next) => changeService("containment.persistent", next)} />
              <div className="form-grid two"><Field label="Containment lifetime"><input value={text("containment.ttl")} onChange={(event) => changeService("containment.ttl", event.target.value)} /></Field><Field label="Absolute lifetime"><input value={text("containment.absolute_ttl")} onChange={(event) => changeService("containment.absolute_ttl", event.target.value)} /></Field></div>
            </>}
            {section === "runtime" && <>
              <header><h2>Advanced runtime</h2><p>Listener, cookie, inspection, telemetry, and signing configuration. Defaults are suitable for a single proxy on a private network.</p></header>
              <details className="details-panel" open><summary>Listeners and inspection</summary><div className="form-grid two"><Field label="Proxy listen address"><input value={text("listen")} onChange={(event) => changeService("listen", event.target.value)} /></Field><Field label="Control listen address"><input value={text("control_listen")} onChange={(event) => changeService("control_listen", event.target.value)} /></Field><Field label="Session lifetime"><input value={text("session_ttl")} onChange={(event) => changeService("session_ttl", event.target.value)} /></Field><Field label="Maximum inspection bytes"><input type="number" value={number("inspection_limit_bytes")} onChange={(event) => changeService("inspection_limit_bytes", Number(event.target.value))} /></Field><Field label="Shadow records per policy"><input type="number" value={number("shadow_max_records")} onChange={(event) => changeService("shadow_max_records", Number(event.target.value))} /></Field><Field label="Minimum decoy coverage (%)" hint="Any integer from 0 to 100. Default: 25."><input type="number" min={0} max={100} value={number("decoy_coverage_percent", 25)} onChange={(event) => changeService("decoy_coverage_percent", Number(event.target.value))} /></Field><Field label="Maximum evidence sessions"><input type="number" value={number("evidence_max_sessions")} onChange={(event) => changeService("evidence_max_sessions", Number(event.target.value))} /></Field></div></details>
              <details className="details-panel"><summary>Signing and cookie environment</summary><div className="form-grid two"><Field label="Session key environment variable"><input value={text("session_key_env")} onChange={(event) => changeService("session_key_env", event.target.value)} /></Field><Field label="Canary key environment variable"><input value={text("canary_key_env")} onChange={(event) => changeService("canary_key_env", event.target.value)} /></Field></div></details>
              <details className="details-panel"><summary>Complete configuration JSON</summary><p>Unknown fields are preserved here for discovery, cookies, credentials, trusted proxies, and synthetic authentication.</p><JsonField label="Service configuration" value={service} onChange={(next) => { const config = next as Json; setService(config); store.setDraft(serviceKey, clone(config), workspace.revision); }} onValidityChange={setJsonValid} rows={18} /></details>
            </>}
            {section === "model" && <>
              <header><h2>Model generation</h2><p>Planning is build-time only. The runtime never calls the model, and credentials remain environment variables in the management service.</p></header>
              <div className="form-grid two"><Field label="API base URL"><input value={String(planner.base_url || "")} onChange={(event) => changePlanner("base_url", event.target.value)} /></Field><Field label="Model"><input value={String(planner.model || "")} onChange={(event) => changePlanner("model", event.target.value)} /></Field><Field label="API key environment variable"><input value={String(planner.api_key_env || "")} onChange={(event) => changePlanner("api_key_env", event.target.value)} /></Field><Field label="Decoy complexity"><select value={String(planner.complexity || "coherent")} onChange={(event) => changePlanner("complexity", event.target.value)}><option value="compact">Compact</option><option value="coherent">Coherent</option><option value="workflow">Workflow</option></select></Field><Field label="Response format"><select value={String(planner.response_format || "json_schema")} onChange={(event) => changePlanner("response_format", event.target.value)}><option value="json_schema">JSON schema</option><option value="json_object">JSON object</option><option value="none">None</option></select></Field><Field label="Maximum output tokens"><input type="number" value={Number(planner.max_output_tokens || 100000)} onChange={(event) => changePlanner("max_output_tokens", Number(event.target.value))} /></Field><Field label="Request timeout"><input value={String(planner.timeout || "10m")} onChange={(event) => changePlanner("timeout", event.target.value)} /></Field><Field label="Maximum retries"><input type="number" value={Number(planner.max_retries ?? 2)} onChange={(event) => changePlanner("max_retries", Number(event.target.value))} /></Field></div>
              <details className="details-panel"><summary>Provider headers and retry controls</summary><JsonField label="Header environment variables" value={planner.headers_env} onChange={(value) => changePlanner("headers_env", value)} onValidityChange={setPlannerJsonValid} /></details>
            </>}
          </div>
          <footer className="panel-footer"><span className="muted">{dirty ? "Changes are preserved while you navigate." : "No unsaved changes"}</span><Button tone="primary" disabled={!dirty || busy !== "" || (section === "model" ? !plannerJsonValid : !jsonValid) || (section === "telemetry" && !dashboardSourceValid)} onClick={() => { void save(); }}>{busy === "save" ? "Validating…" : "Validate and save"}</Button></footer>
        </section>
      </div>
    </div>
  );
}
