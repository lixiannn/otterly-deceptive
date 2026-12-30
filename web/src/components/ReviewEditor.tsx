import { useState } from "react";
import { api, ApiError } from "../api";
import type { Json, Operation, Plan, ValidationReport, Workspace } from "../types";
import { normalizePlan, validationSummary } from "../utils";

interface Props {
  workspace: Workspace;
  onUpdated: (workspace: Workspace) => void;
  notify: (message: string, tone?: "error" | "success") => void;
}

function blankPlan(): Plan {
  return { version: "2", summary: "", complexity: "coherent", application: {}, resources: [], operations: [] };
}

function blankDecoy(): Operation {
  return {
    id: "new_decoy",
    kind: "decoy",
    method: "GET",
    path: "/new-decoy",
    action: "list",
    description: "Describe the proposed decoy for reviewers.",
    rationale: "Explain why this decoy belongs in the authorized deception surface.",
    public_operation_id: "listNewDecoy",
    public_summary: "List records",
  };
}

function validationFrom(workspace: Workspace): ValidationReport | undefined {
  return workspace.current_validation || workspace.validation?.report;
}

function severityClass(valid: boolean) {
  return valid ? "badge success" : "badge danger";
}

function OperationEditor({ operation, onChange }: { operation: Operation; onChange: (operation: Operation) => void }) {
  const update = (key: keyof Operation, value: unknown) => onChange({ ...operation, [key]: value });
  const [jsonErrors, setJsonErrors] = useState<Record<string, string>>({});
  const jsonFields: Array<{ key: "request_schema" | "response" | "parameters" | "list" | "workflow" | "lookup"; label: string }> = [
    { key: "request_schema", label: "Request schema" },
    { key: "response", label: "Response contract" },
    { key: "parameters", label: "Parameters" },
    { key: "list", label: "List policy" },
    { key: "workflow", label: "Workflow" },
    { key: "lookup", label: "Lookup policy" },
  ];

  const updateJSON = (key: keyof Operation, raw: string) => {
    if (!raw.trim()) {
      update(key, undefined);
      setJsonErrors((current) => ({ ...current, [key]: "" }));
      return;
    }
    try {
      const parsed = JSON.parse(raw) as unknown;
      update(key, parsed);
      setJsonErrors((current) => ({ ...current, [key]: "" }));
    } catch {
      setJsonErrors((current) => ({ ...current, [key]: "Invalid JSON; this field has not been applied." }));
    }
  };

  return (
    <div className="operation-editor">
      <div className="form-grid compact">
        <label className="field"><span>Operation ID</span><input value={operation.id} onChange={(event) => update("id", event.target.value)} /></label>
        <label className="field"><span>Kind</span><select value={operation.kind} onChange={(event) => update("kind", event.target.value)}><option>decoy</option><option>genuine_shadow</option></select></label>
        <label className="field"><span>Method</span><select value={operation.method} onChange={(event) => update("method", event.target.value)}>{["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((method) => <option key={method}>{method}</option>)}</select></label>
        <label className="field"><span>Path template</span><input value={operation.path} onChange={(event) => update("path", event.target.value)} /></label>
        <label className="field"><span>Action</span><select value={operation.action} onChange={(event) => update("action", event.target.value)}>{["fixed", "list", "get", "create", "update", "delete", "action", "lookup", "download"].map((action) => <option key={action}>{action}</option>)}</select></label>
        <label className="field"><span>Resource ID</span><input value={operation.resource || ""} onChange={(event) => update("resource", event.target.value || undefined)} /></label>
        <label className="field"><span>Public operation ID</span><input value={operation.public_operation_id || ""} onChange={(event) => update("public_operation_id", event.target.value)} /></label>
        <label className="field"><span>Public summary</span><input value={operation.public_summary || ""} onChange={(event) => update("public_summary", event.target.value)} /></label>
        <label className="field wide"><span>Reviewer description</span><textarea value={operation.description || ""} onChange={(event) => update("description", event.target.value)} /></label>
        <label className="field wide"><span>Rationale</span><textarea value={operation.rationale || ""} onChange={(event) => update("rationale", event.target.value)} /></label>
        <label className="field"><span>Credential field</span><input value={operation.credential_field || ""} onChange={(event) => update("credential_field", event.target.value || undefined)} /></label>
        <label className="field"><span>Credential scheme</span><input value={operation.credential_scheme || ""} onChange={(event) => update("credential_scheme", event.target.value || undefined)} /></label>
        <label className="field"><span>Credential purpose</span><select value={operation.credential_purpose || "lure"} onChange={(event) => update("credential_purpose", event.target.value)}><option value="lure">lure</option><option value="containment">containment</option></select></label>
      </div>
      <details className="advanced" open>
        <summary>Schemas, response, workflow, and policy behavior</summary>
        <div className="json-grid">
          {jsonFields.map(({ key, label }) => {
            const initial = operation[key] === undefined ? "" : JSON.stringify(operation[key], null, 2);
            return (
              <label className="field" key={key}>
                <span>{label}</span>
                <textarea className="code-input small" defaultValue={initial} onChange={(event) => updateJSON(key, event.target.value)} />
                {jsonErrors[key] && <small className="inline-error">{jsonErrors[key]}</small>}
              </label>
            );
          })}
        </div>
      </details>
    </div>
  );
}

export function ReviewEditor({ workspace, onUpdated, notify }: Props) {
  const initialPlan = normalizePlan(workspace.plan ?? blankPlan());
  const [plan, setPlan] = useState<Plan>(initialPlan);
  const [dirty, setDirty] = useState(false);
  const [selected, setSelected] = useState<number | null>(null);
  const [validation, setValidation] = useState<ValidationReport | undefined>(validationFrom(workspace));
  const [digest, setDigest] = useState(workspace.validation?.plan_sha256 || "");
  const [reviewer, setReviewer] = useState("");
  const [reviewed, setReviewed] = useState(false);
  const [qualityAcknowledged, setQualityAcknowledged] = useState(false);
  const [busy, setBusy] = useState("");
  const [jobStatus, setJobStatus] = useState("");
  const [resourcesText, setResourcesText] = useState(JSON.stringify(initialPlan.resources, null, 2));
  const [resourcesError, setResourcesError] = useState("");
  const [planSummary, setPlanSummary] = useState(initialPlan.summary);

  const changePlan = (next: Plan) => {
    setPlan(next);
    setDirty(true);
    setValidation(undefined);
    setDigest("");
    setReviewed(false);
  };

  const changeOperation = (next: Operation) => {
    if (selected === null) return;
    const operations = plan.operations.map((operation, index) => (index === selected ? next : operation));
    changePlan({ ...plan, operations });
  };

  const addDecoy = () => {
    const operations = [...plan.operations, blankDecoy()];
    changePlan({ ...plan, operations });
    setSelected(operations.length - 1);
  };

  const removeOperation = (index: number) => {
    const operation = plan.operations[index];
    if (!window.confirm(`Remove ${operation.method} ${operation.path}?`)) return;
    const operations = plan.operations.filter((_, candidate) => candidate !== index);
    changePlan({ ...plan, operations });
    setSelected(null);
  };

  const applyResources = () => {
    try {
      const resources = JSON.parse(resourcesText) as unknown;
      if (!Array.isArray(resources)) throw new Error("Resources must be a JSON array");
      changePlan({ ...plan, resources, summary: planSummary });
      setResourcesError("");
    } catch (error) {
      setResourcesError(error instanceof Error ? error.message : "Invalid resources JSON");
    }
  };

  const save = async () => {
    setBusy("save");
    try {
      const updated = await api.savePlan(workspace.id, workspace.revision, { ...plan, summary: planSummary });
      onUpdated(updated);
      setDirty(false);
      notify("Draft plan saved. Validation is required for this exact revision.", "success");
    } catch (error) {
      notify((error as ApiError).message, "error");
    } finally { setBusy(""); }
  };

  const validate = async () => {
    setBusy("validate");
    try {
      const report = await api.validate(workspace.id);
      setValidation(report);
      setDigest(report.plan_sha256);
      const updated = await api.workspace(workspace.id);
      onUpdated(updated);
      notify(report.valid ? (report.quality_valid === false ? "Validation passed with quality warnings for the saved draft." : "Validation passed for the saved draft.") : `Plan validation failed: ${validationSummary(report)}.`, report.valid ? "success" : "error");
    } catch (error) {
      notify((error as ApiError).message, "error");
    } finally { setBusy(""); }
  };

  const approve = async () => {
    if (!reviewed || !reviewer.trim() || !digest) return;
    setBusy("approve");
    try {
      const result = await api.approve(workspace.id, workspace.revision, reviewer.trim(), digest, qualityAcknowledged);
      onUpdated(result.workspace);
      setReviewed(false);
      notify("Approved immutable bundle created.", "success");
    } catch (error) {
      const apiError = error as ApiError;
      notify(apiError.findings?.map((finding) => `${finding.path}: ${finding.message}`).join("; ") || apiError.message, "error");
    } finally { setBusy(""); }
  };

  const generate = async () => {
    if (workspace.plan && !window.confirm("Generate a new draft? The saved draft will be replaced only when the job completes against this exact workspace revision.")) return;
    setBusy("generate");
    setJobStatus("Starting model job…");
    try {
      let job = await api.startGeneration(workspace.id, workspace.revision);
      setJobStatus(`${job.status}: ${job.id}`);
      while (job.status === "queued" || job.status === "running") {
        await new Promise((resolve) => window.setTimeout(resolve, 1000));
        job = await api.generationJob(workspace.id, job.id);
        setJobStatus(job.status === "running" ? "Model is generating a validated draft…" : job.status);
      }
      const applyGeneratedWorkspace = (updated: Workspace, fallbackDigest = "") => {
        onUpdated(updated);
        if (updated.plan) {
          setPlan(updated.plan);
          setResourcesText(JSON.stringify(updated.plan.resources || [], null, 2));
          setPlanSummary(updated.plan.summary || "");
          setValidation(validationFrom(updated));
          setDigest(updated.validation?.plan_sha256 || fallbackDigest);
          setDirty(false);
        }
      };
      if (job.status === "succeeded") {
        const updated = await api.workspace(workspace.id);
        applyGeneratedWorkspace(updated, job.plan_sha256 || "");
        notify(`Draft generated with ${job.model || "the configured model"}.`, "success");
      } else {
        if (job.plan_sha256) {
          await api.workspace(workspace.id)
            .then((updated) => applyGeneratedWorkspace(updated, job.plan_sha256 || ""))
            .catch(() => undefined);
        }
        const validationError = job.validation?.valid === false
          ? `Plan validation failed: ${validationSummary(job.validation)}.`
          : `Generation ended with status ${job.status}.`;
        notify(job.error || validationError, "error");
      }
      setJobStatus(job.status === "succeeded" ? `Complete: ${job.model || "model"} · ${job.usage?.total_tokens || 0} tokens` : `Stopped: ${job.status}`);
    } catch (error) {
      setJobStatus("Generation could not start");
      notify((error as ApiError).message, "error");
    } finally { setBusy(""); }
  };

  const genuine = workspace.spec?.operations || [];
  const canGenerate = Boolean(workspace.openapi && workspace.service_config && workspace.planner_config);
  const findings = validation?.findings || workspace.validation?.report.findings || [];
  const valid = validation ? validation.valid : Boolean(workspace.current_validation?.valid);
  const qualityWarnings = findings.filter((finding) => finding.severity === "quality");
  const hasQualityWarnings = validation?.quality_valid === false || qualityWarnings.length > 0;

  return (
    <div className="review-layout">
      <section className="card review-toolbar">
        <div>
          <h2>Plan review</h2>
          <p>Compare the documented contract with the proposed shadows and decoys. Changes are drafts until saved, validated, and explicitly approved.</p>
        </div>
        <div className="actions horizontal">
          <button className="button secondary" disabled={!canGenerate || dirty || busy !== ""} onClick={generate}>{busy === "generate" ? "Generating…" : "Generate draft"}</button>
          <button className="button secondary" disabled={!dirty || busy !== ""} onClick={save}>{busy === "save" ? "Saving…" : "Save draft"}</button>
          <button className="button primary" disabled={dirty || busy !== "" || !workspace.plan} onClick={validate}>{busy === "validate" ? "Validating…" : "Validate saved draft"}</button>
        </div>
      </section>
      {jobStatus && <div className="notice info">{jobStatus}</div>}
      {dirty && <div className="notice warning">Unsaved changes are present. Save before validating or approving.</div>}

      <div className="comparison-grid">
        <section className="card">
          <div className="card-heading"><div><h3>Genuine contract</h3><p>{workspace.spec?.title || "Upload an OpenAPI contract"} {workspace.spec?.version ? `· v${workspace.spec.version}` : ""}</p></div><span className="badge">{genuine.length} operations</span></div>
          <div className="operation-list">
            {genuine.length === 0 && <p className="empty">Upload an OpenAPI document to populate this column.</p>}
            {genuine.map((operation, index) => {
              const shadows = plan.operations.filter((candidate) => candidate.kind === "genuine_shadow" && candidate.method.toUpperCase() === operation.method.toUpperCase() && candidate.path === operation.path);
              const collisions = plan.operations.filter((candidate) => candidate.kind === "decoy" && candidate.method.toUpperCase() === operation.method.toUpperCase() && candidate.path === operation.path);
              return (
                <article className="operation-card readonly" key={`${operation.method}-${operation.path}-${index}`}>
                  <div><span className="method">{operation.method}</span><code>{operation.path}</code></div>
                  <p>{operation.description || operation.id}</p>
                  <div className="badges">{shadows.length > 0 ? <span className="badge success">genuine shadow</span> : <span className="badge neutral">origin only</span>}{collisions.length > 0 && <span className="badge danger">route collision</span>}</div>
                </article>
              );
            })}
          </div>
        </section>

        <section className="card">
          <div className="card-heading"><div><h3>Proposed deception surface</h3><p>{plan.operations.length} proposed operation(s)</p></div><button className="button secondary small" onClick={addDecoy}>Add decoy</button></div>
          <div className="operation-list">
            {plan.operations.length === 0 && <p className="empty">Generate a plan or add a decoy to begin review.</p>}
            {plan.operations.map((operation, index) => (
              <article className={`operation-card ${selected === index ? "selected" : ""}`} key={`${operation.id}-${index}`}>
                <div><span className="method">{operation.method}</span><code>{operation.path}</code></div>
                <p>{operation.public_summary || operation.description || operation.id}</p>
                <div className="badges"><span className={`badge ${operation.kind === "decoy" ? "accent" : "success"}`}>{operation.kind}</span><span className="badge neutral">{operation.action}</span></div>
                <div className="card-actions"><button className="link" onClick={() => setSelected(index)}>Edit</button><button className="link danger" onClick={() => removeOperation(index)}>Remove</button></div>
              </article>
            ))}
          </div>
          <details className="advanced">
            <summary>Plan summary and resources</summary>
            <label className="field"><span>Summary</span><textarea value={planSummary} onChange={(event) => { setPlanSummary(event.target.value); setDirty(true); }} /></label>
            <label className="field"><span>Resources JSON</span><textarea className="code-input" value={resourcesText} onChange={(event) => setResourcesText(event.target.value)} /></label>
            {resourcesError && <p className="inline-error">{resourcesError}</p>}
            <button className="button secondary" onClick={applyResources}>Apply resources</button>
          </details>
        </section>
      </div>

      {selected !== null && plan.operations[selected] && (
        <section className="card">
          <div className="card-heading"><div><h3>Edit operation</h3><p><code>{plan.operations[selected].id}</code></p></div><button className="link" onClick={() => setSelected(null)}>Close editor</button></div>
          <OperationEditor key={`${selected}-${plan.operations[selected].id}`} operation={plan.operations[selected]} onChange={changeOperation} />
        </section>
      )}

      <section className="card validation-card">
        <div className="card-heading"><div><h3>Validation and approval</h3><p>Approval is bound to the canonical SHA-256 digest and the exact saved configuration and OpenAPI contract.</p></div>{validation && <span className={severityClass(validation.valid)}>{validation.valid ? (hasQualityWarnings ? "valid with warnings" : "valid") : "changes required"}</span>}</div>
        {findings.length > 0 ? <ul className="findings">{findings.map((finding, index) => <li key={`${finding.path}-${index}`}><code>{finding.path}</code> {finding.message}</li>)}</ul> : (!dirty && valid && <div className="notice success">No blocking findings.</div>)}
        {digest && !dirty && <div className="digest"><span>Reviewed digest</span><code>{digest}</code></div>}
        {valid && !dirty && (
          <div className="approval-form">
            <label className="field"><span>Reviewer name</span><input value={reviewer} onChange={(event) => setReviewer(event.target.value)} placeholder="Named accountable reviewer" /></label>
            <label className="check"><input type="checkbox" checked={reviewed} onChange={(event) => setReviewed(event.target.checked)} /><span>I reviewed this exact plan and its validation findings.</span></label>
            {hasQualityWarnings && <label className="check"><input type="checkbox" checked={qualityAcknowledged} onChange={(event) => setQualityAcknowledged(event.target.checked)} /><span>I explicitly acknowledge the remaining quality warnings.</span></label>}
            <button className="button primary" disabled={busy !== "" || !reviewed || !reviewer.trim() || (hasQualityWarnings && !qualityAcknowledged)} onClick={approve}>{busy === "approve" ? "Approving…" : "Approve and create bundle"}</button>
          </div>
        )}
      </section>
    </div>
  );
}
