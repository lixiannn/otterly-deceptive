import { useEffect, useState } from "react";
import { api, ApiError } from "../api";
import type { Json, Workspace } from "../types";
import { defaultServiceConfig } from "../utils";

type Section = "runtime" | "detection";

interface Props {
  workspace: Workspace;
  section: Section;
  onSaved: (workspace: Workspace) => void;
  notify: (message: string, tone?: "error" | "success") => void;
}

function objectAt(root: Json, path: string[]): Json {
  let current: unknown = root;
  for (const key of path) {
    if (!current || typeof current !== "object") return {};
    current = (current as Json)[key];
  }
  return current && typeof current === "object" ? (current as Json) : {};
}

function updateAt(root: Json, path: string[], value: unknown): Json {
  const copy = JSON.parse(JSON.stringify(root)) as Json;
  let current = copy;
  for (const key of path.slice(0, -1)) {
    const next = current[key];
    if (!next || typeof next !== "object") current[key] = {};
    current = current[key] as Json;
  }
  current[path[path.length - 1]] = value;
  return copy;
}

function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {hint && <small>{hint}</small>}
    </label>
  );
}

export function ConfigEditor({ workspace, section, onSaved, notify }: Props) {
  const serverConfig = workspace.service_config || defaultServiceConfig();
  const serverKey = JSON.stringify(serverConfig);
  const [config, setConfig] = useState<Json>(serverConfig);
  const [advanced, setAdvanced] = useState(JSON.stringify(serverConfig, null, 2));
  const [advancedError, setAdvancedError] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setConfig(workspace.service_config || defaultServiceConfig());
    setAdvanced(JSON.stringify(workspace.service_config || defaultServiceConfig(), null, 2));
  }, [workspace.id, serverKey]);

  const value = (path: string[]) => objectAt(config, path.slice(0, -1))[path[path.length - 1]];
  const setValue = (path: string[], next: unknown) => {
    const updated = updateAt(config, path, next);
    setConfig(updated);
    setAdvanced(JSON.stringify(updated, null, 2));
  };
  const text = (path: string[]) => String(value(path) ?? "");
  const boolean = (path: string[]) => Boolean(value(path));
  const number = (path: string[], fallback = 0) => Number(value(path) ?? fallback);

  const applyAdvanced = () => {
    try {
      const parsed = JSON.parse(advanced) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("Configuration must be a JSON object");
      setConfig(parsed as Json);
      setAdvancedError("");
    } catch (error) {
      setAdvancedError(error instanceof Error ? error.message : "Invalid JSON");
    }
  };

  const save = async () => {
    let candidate = config;
    try {
      const parsed = JSON.parse(advanced) as Json;
      candidate = parsed;
      setConfig(parsed);
    } catch {
      setAdvancedError("Fix the advanced JSON before saving");
      return;
    }
    setSaving(true);
    try {
      const updated = await api.saveServiceConfig(workspace.id, workspace.revision, candidate);
      onSaved(updated);
      notify("Service configuration validated and saved.", "success");
    } catch (error) {
      const apiError = error as ApiError;
      const details = apiError.findings?.map((finding) => `${finding.path}: ${finding.message}`).join("; ");
      notify(details ? `${apiError.message}: ${details}` : apiError.message, "error");
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="card">
      <div className="card-heading">
        <div>
          <h2>{section === "runtime" ? "Runtime configuration" : "Detection and alert policy"}</h2>
          <p>{section === "runtime" ? "Deployment routing, listeners, and secret references." : "Shadow isolation, correlation thresholds, and webhook delivery."}</p>
        </div>
        <span className="revision">revision {workspace.revision}</span>
      </div>

      {section === "runtime" ? (
        <div className="form-grid">
          <Field label="Mode" hint="Observe records without serving shadow responses.">
            <select value={text(["mode"])} onChange={(event) => setValue(["mode"], event.target.value)}>
              <option value="observe">observe</option>
              <option value="deceive">deceive</option>
            </select>
          </Field>
          <Field label="Origin URL" hint="Absolute HTTP or HTTPS URL without credentials.">
            <input value={text(["origin"])} onChange={(event) => setValue(["origin"], event.target.value)} placeholder="http://application:3000" />
          </Field>
          <Field label="Proxy listener">
            <input value={text(["listen"])} onChange={(event) => setValue(["listen"], event.target.value)} />
          </Field>
          <Field label="Control listener" hint="Keep this private on the runtime network.">
            <input value={text(["control_listen"])} onChange={(event) => setValue(["control_listen"], event.target.value)} />
          </Field>
          <Field label="Session key environment">
            <input value={text(["session_key_env"])} onChange={(event) => setValue(["session_key_env"], event.target.value)} />
          </Field>
          <Field label="Canary key environment">
            <input value={text(["canary_key_env"])} onChange={(event) => setValue(["canary_key_env"], event.target.value)} />
          </Field>
          <Field label="Audit log path">
            <input value={text(["telemetry", "audit_path"])} onChange={(event) => setValue(["telemetry", "audit_path"], event.target.value)} />
          </Field>
          <Field label="Alert log path">
            <input value={text(["telemetry", "alert_path"])} onChange={(event) => setValue(["telemetry", "alert_path"], event.target.value)} />
          </Field>
        </div>
      ) : (
        <>
          <div className="form-grid compact">
            <Field label="Maximum shadow records" hint="Per isolated runtime instance.">
              <input type="number" value={number(["shadow_max_records"])} onChange={(event) => setValue(["shadow_max_records"], Number(event.target.value))} />
            </Field>
            <Field label="Evidence session capacity">
              <input type="number" value={number(["evidence_max_sessions"])} onChange={(event) => setValue(["evidence_max_sessions"], Number(event.target.value))} />
            </Field>
            <Field label="Minimum decoy coverage (%)" hint="Free-form value from 0 to 100. Default: 25.">
              <input type="number" min={0} max={100} step={1} value={number(["decoy_coverage_percent"], 25)} onChange={(event) => setValue(["decoy_coverage_percent"], Number(event.target.value))} />
            </Field>
            <Field label="Evidence window">
              <input value={text(["evidence", "window"])} onChange={(event) => setValue(["evidence", "window"], event.target.value)} />
            </Field>
            <Field label="Dedupe window">
              <input value={text(["evidence", "dedupe_window"])} onChange={(event) => setValue(["evidence", "dedupe_window"], event.target.value)} />
            </Field>
            <Field label="Alert cooldown">
              <input value={text(["alerts", "cooldown"])} onChange={(event) => setValue(["alerts", "cooldown"], event.target.value)} />
            </Field>
          </div>

          <h3>Correlation thresholds</h3>
          <div className="table-scroll">
            <table className="compact-table">
              <thead><tr><th>Source</th><th>Enabled</th><th>Low total</th><th>Medium distinct</th><th>High distinct</th></tr></thead>
              <tbody>
                {(["session", "canary", "ip"] as const).map((source) => (
                  <tr key={source}>
                    <td><strong>{source}</strong></td>
                    <td><input aria-label={`${source} enabled`} type="checkbox" checked={boolean(["evidence", source, "enabled"])} onChange={(event) => setValue(["evidence", source, "enabled"], event.target.checked)} /></td>
                    {(["low_total", "medium_distinct", "high_distinct"] as const).map((metric) => (
                      <td key={metric}><input aria-label={`${source} ${metric}`} type="number" value={number(["evidence", source, metric])} onChange={(event) => setValue(["evidence", source, metric], Number(event.target.value))} /></td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <h3>Alert webhook</h3>
          <div className="form-grid compact">
            <Field label="Delivery enabled">
              <input type="checkbox" checked={boolean(["webhook", "enabled"])} onChange={(event) => setValue(["webhook", "enabled"], event.target.checked)} />
            </Field>
            <Field label="Minimum severity">
              <select value={text(["webhook", "min_severity"])} onChange={(event) => setValue(["webhook", "min_severity"], event.target.value)}>
                {["low", "medium", "high", "critical"].map((severity) => <option key={severity}>{severity}</option>)}
              </select>
            </Field>
            <Field label="Webhook URL">
              <input value={text(["webhook", "url"])} onChange={(event) => setValue(["webhook", "url"], event.target.value)} placeholder="https://alerts.internal/events" />
            </Field>
            <Field label="Authentication header">
              <input value={text(["webhook", "auth_header_name"])} onChange={(event) => setValue(["webhook", "auth_header_name"], event.target.value)} />
            </Field>
            <Field label="Credential environment variable" hint="Only the variable name is stored.">
              <input value={text(["webhook", "auth_header_env"])} onChange={(event) => setValue(["webhook", "auth_header_env"], event.target.value)} />
            </Field>
            <Field label="Timeout">
              <input value={text(["webhook", "timeout"])} onChange={(event) => setValue(["webhook", "timeout"], event.target.value)} />
            </Field>
            <Field label="Maximum attempts">
              <input type="number" value={number(["webhook", "max_attempts"])} onChange={(event) => setValue(["webhook", "max_attempts"], Number(event.target.value))} />
            </Field>
            <Field label="Queue capacity">
              <input type="number" value={number(["webhook", "queue_capacity"])} onChange={(event) => setValue(["webhook", "queue_capacity"], Number(event.target.value))} />
            </Field>
            <Field label="Include client address in alert logs" hint="Disabled values remain redacted.">
              <input type="checkbox" checked={boolean(["webhook", "include_client_address"])} onChange={(event) => setValue(["webhook", "include_client_address"], event.target.checked)} />
            </Field>
          </div>
        </>
      )}

      <details className="advanced">
        <summary>Advanced JSON</summary>
        <p>Use this for containment, discovery, cookie, inspection, or synthetic-authentication fields not shown above. Secrets are accepted only as environment-variable names.</p>
        <textarea className="code-input" spellCheck={false} value={advanced} onChange={(event) => setAdvanced(event.target.value)} />
        {advancedError && <p className="inline-error">{advancedError}</p>}
        <button className="button secondary" type="button" onClick={applyAdvanced}>Apply JSON to form</button>
      </details>

      <div className="actions"><button className="button primary" disabled={saving} onClick={save}>{saving ? "Validating…" : "Validate and save policy"}</button></div>
    </section>
  );
}

const defaultPlanner = {
  provider: "openai-compatible",
  base_url: "https://api.openai.com/v1",
  model: "gpt-4.1",
  api_key_env: "OTTERLY_PLANNER_API_KEY",
  headers_env: {},
  response_format: "json_schema",
  max_output_tokens: 100000,
  timeout: "10m",
  max_retries: 2,
  complexity: "coherent",
};

export function PlannerEditor({ workspace, onSaved, notify }: Omit<Props, "section">) {
  const source = workspace.planner_config || defaultPlanner;
  const sourceKey = JSON.stringify(source);
  const [config, setConfig] = useState<Json>(source as Json);
  const [saving, setSaving] = useState(false);
  useEffect(() => { setConfig((workspace.planner_config || defaultPlanner) as Json); }, [workspace.id, sourceKey]);
  const update = (key: string, next: unknown) => setConfig({ ...config, [key]: next });

  const save = async () => {
    setSaving(true);
    try {
      const updated = await api.savePlannerConfig(workspace.id, workspace.revision, config);
      onSaved(updated);
      notify("BYO model configuration validated and saved.", "success");
    } catch (error) {
      notify((error as ApiError).message, "error");
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="card">
      <div className="card-heading"><div><h2>BYO model</h2><p>Planning runs only here. Credentials are resolved from the management container environment at generation time.</p></div></div>
      <div className="form-grid">
        <Field label="Provider"><input value={String(config.provider || "")} readOnly /></Field>
        <Field label="Compatible API base URL"><input value={String(config.base_url || "")} onChange={(event) => update("base_url", event.target.value)} /></Field>
        <Field label="Model"><input value={String(config.model || "")} onChange={(event) => update("model", event.target.value)} /></Field>
        <Field label="API key environment variable" hint="The key value is never submitted to this API."><input value={String(config.api_key_env || "")} onChange={(event) => update("api_key_env", event.target.value)} /></Field>
        <Field label="Decoy complexity"><select value={String(config.complexity || "coherent")} onChange={(event) => update("complexity", event.target.value)}><option value="compact">Compact</option><option value="coherent">Coherent</option><option value="workflow">Workflow</option></select></Field>
        <Field label="Response format"><select value={String(config.response_format || "json_schema")} onChange={(event) => update("response_format", event.target.value)}><option value="json_schema">JSON schema</option><option value="json_object">JSON object</option><option value="none">None</option></select></Field>
        <Field label="Maximum output tokens"><input type="number" value={Number(config.max_output_tokens || 100000)} onChange={(event) => update("max_output_tokens", Number(event.target.value))} /></Field>
        <Field label="Timeout"><input value={String(config.timeout || "10m")} onChange={(event) => update("timeout", event.target.value)} /></Field>
        <Field label="Maximum retries"><input type="number" value={Number(config.max_retries || 0)} onChange={(event) => update("max_retries", Number(event.target.value))} /></Field>
      </div>
      <details className="advanced"><summary>Provider headers</summary><textarea className="code-input small" value={JSON.stringify(config.headers_env || {}, null, 2)} onChange={(event) => { try { update("headers_env", JSON.parse(event.target.value)); } catch { /* keep typing */ } }} /></details>
      <div className="actions"><button className="button primary" disabled={saving} onClick={save}>{saving ? "Validating…" : "Validate and save model settings"}</button></div>
    </section>
  );
}
