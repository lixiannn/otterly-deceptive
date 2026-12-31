import { useEffect, useMemo, useRef, useState } from "react";
import { api, ApiError } from "../api";
import { Button, EmptyState, ErrorState, Field, JsonField, LoadingState, Modal, PageHeader, Status } from "../components/ui";
import { draftKey, useStore } from "../state";
import type { Finding, Json, Operation, Plan, PreviewTrace, SpecOperation, ValidationReport, Workspace } from "../types";
import { canonicalPath, clone, emptyPlan, methodsOverlap, normalizePlan, stableID, strategyFor, validationSummary } from "../utils";

interface InventoryRow {
  key: string;
  kind: "genuine" | "shadow" | "decoy" | "orphan-shadow";
  method: string;
  path: string;
  label: string;
  operation: Operation | SpecOperation;
  planIndex?: number;
  specIndex?: number;
}

interface PortfolioGroup {
  key: string;
  anchor?: InventoryRow;
  rows: InventoryRow[];
}

function blankDecoy(): Operation {
  return {
    id: "new_decoy",
    kind: "decoy",
    method: "GET",
    path: "/new-decoy",
    action: "fixed",
    description: "Describe the client-facing decoy for reviewers.",
    rationale: "Explain why this decoy belongs in the authorized deception surface.",
    public_operation_id: "newDecoy",
    public_summary: "New resource",
  };
}

function shadowFor(operation: SpecOperation, id: string): Operation {
  return {
    id,
    kind: "genuine_shadow",
    method: operation.method,
    path: operation.path,
    action: operation.action,
    resource: operation.resource,
    description: operation.description,
    rationale: `Evaluate behavioral evidence on the genuine ${operation.method} ${operation.path} operation.`,
    public_operation_id: operation.public_operation_id,
    public_summary: operation.public_summary,
  };
}

function buildRows(workspace: Workspace, plan: Plan, ids: string[]): InventoryRow[] {
  const used = new Set<number>();
  const rows: InventoryRow[] = [];
  (workspace.spec?.operations ?? []).forEach((operation, index) => {
    const shadowIndex = plan.operations.findIndex((candidate, candidateIndex) => !used.has(candidateIndex)
      && candidate.kind === "genuine_shadow"
      && methodsOverlap(candidate.method, operation.method)
      && canonicalPath(candidate.path) === canonicalPath(operation.path));
    if (shadowIndex >= 0) used.add(shadowIndex);
    rows.push({
      key: `spec-${index}`,
      kind: shadowIndex >= 0 ? "shadow" : "genuine",
      method: operation.method,
      path: operation.path,
      label: operation.kind || "genuine",
      operation,
      specIndex: index,
      planIndex: shadowIndex >= 0 ? shadowIndex : undefined,
    });
  });
  plan.operations.forEach((operation, index) => {
    if (used.has(index)) return;
    if (operation.kind === "decoy") {
      rows.push({ key: `plan-${ids[index]}`, kind: "decoy", method: operation.method, path: operation.path, label: "decoy", operation, planIndex: index });
    } else {
      rows.push({ key: `plan-${ids[index]}`, kind: "orphan-shadow", method: operation.method, path: operation.path, label: "genuine_shadow", operation, planIndex: index });
    }
  });
  return rows;
}

function findingsFor(report: ValidationReport | undefined, planIndex?: number): Finding[] {
  if (!report || planIndex === undefined) return [];
  const prefix = `operations[${planIndex}]`;
  return (report.findings ?? []).filter((finding) => finding.path === prefix || finding.path.startsWith(`${prefix}.`));
}

function JsonPreview({ value }: { value: unknown }) {
  return value === undefined ? <p className="muted">Not defined.</p> : <pre className="code-block">{JSON.stringify(value, null, 2)}</pre>;
}

function OperationEditor({ operation, readOnly = false, invalid, onChange, onInvalidChange }: {
  operation: Operation | SpecOperation;
  readOnly?: boolean;
  invalid?: boolean;
  onChange?: (operation: Operation | SpecOperation) => void;
  onInvalidChange?: (invalid: boolean) => void;
}) {
  const [jsonInvalid, setJsonInvalid] = useState<Record<string, boolean>>({});
  const hasInvalidJson = Object.values(jsonInvalid).some(Boolean);
  const update = (key: string, value: unknown) => {
    if (readOnly) return;
    onChange?.({ ...operation, [key]: value } as Operation);
  };
  useEffect(() => { onInvalidChange?.(hasInvalidJson); }, [hasInvalidJson, onInvalidChange]);
  return (
    <div className="inspector-form">
      {invalid && <div className="inline-alert error">This operation has blocking validation findings.</div>}
      <div className="form-grid two">
        <Field label="Operation ID"><input disabled={readOnly} value={operation.id} onChange={(event) => update("id", event.target.value)} /></Field>
        <Field label="Classification"><select disabled={readOnly || operation.kind === "genuine"} value={operation.kind} onChange={(event) => update("kind", event.target.value)}><option value="genuine">Genuine</option><option value="decoy">Decoy</option><option value="genuine_shadow">Genuine with shadow</option></select></Field>
        <Field label="Method"><select disabled={readOnly} value={operation.method} onChange={(event) => update("method", event.target.value)}>{["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((method) => <option key={method}>{method}</option>)}</select></Field>
        <Field label="Path template"><input disabled={readOnly} value={operation.path} onChange={(event) => update("path", event.target.value)} /></Field>
        <Field label="Response strategy"><select disabled={readOnly} value={operation.action} onChange={(event) => update("action", event.target.value)}>{["fixed", "list", "get", "create", "update", "delete", "action", "lookup", "download"].map((action) => <option key={action}>{action}</option>)}</select></Field>
        <Field label="Resource"><input disabled={readOnly} value={operation.resource || ""} onChange={(event) => update("resource", event.target.value || undefined)} /></Field>
      </div>
      <Field label="Client-facing operation ID"><input disabled={readOnly} value={operation.public_operation_id || ""} onChange={(event) => update("public_operation_id", event.target.value)} /></Field>
      <Field label="Client-facing summary"><input disabled={readOnly} value={operation.public_summary || ""} onChange={(event) => update("public_summary", event.target.value)} /></Field>
      <Field label="Description"><textarea rows={3} disabled={readOnly} value={operation.description || ""} onChange={(event) => update("description", event.target.value)} /></Field>
      <Field label="Generation rationale"><textarea rows={3} disabled={readOnly} value={operation.rationale || ""} onChange={(event) => update("rationale", event.target.value)} /></Field>
      <div className="form-grid two">
        <Field label="Credential field"><input disabled={readOnly} value={operation.credential_field || ""} onChange={(event) => update("credential_field", event.target.value || undefined)} /></Field>
        <Field label="Credential purpose"><select disabled={readOnly} value={operation.credential_purpose || "lure"} onChange={(event) => update("credential_purpose", event.target.value)}><option value="lure">lure</option><option value="containment">containment</option></select></Field>
      </div>
      {readOnly ? (
        <details className="details-panel">
          <summary>Schemas and synthetic response</summary>
          <div className="inspector-section"><h3>Request schema</h3><JsonPreview value={operation.request_schema} /></div>
          <div className="inspector-section"><h3>Response contract</h3><JsonPreview value={operation.response} /></div>
          <div className="inspector-section"><h3>Synthetic response preview</h3><JsonPreview value={operation.response?.fixture} /></div>
        </details>
      ) : (
        <details className="details-panel">
          <summary>Schemas and synthetic response</summary>
          <JsonField label="Request schema" value={operation.request_schema} onChange={(value) => update("request_schema", value)} onValidityChange={(valid) => setJsonInvalid((current) => ({ ...current, request: !valid }))} />
          <JsonField label="Response contract" value={operation.response} onChange={(value) => update("response", value)} onValidityChange={(valid) => setJsonInvalid((current) => ({ ...current, response: !valid }))} />
          <JsonField label="Parameters" value={operation.parameters} onChange={(value) => update("parameters", value)} onValidityChange={(valid) => setJsonInvalid((current) => ({ ...current, parameters: !valid }))} />
          <JsonField label="List policy" value={operation.list} onChange={(value) => update("list", value)} onValidityChange={(valid) => setJsonInvalid((current) => ({ ...current, list: !valid }))} />
          <JsonField label="Workflow" value={operation.workflow} onChange={(value) => update("workflow", value)} onValidityChange={(valid) => setJsonInvalid((current) => ({ ...current, workflow: !valid }))} />
          <JsonField label="Lookup policy" value={operation.lookup} onChange={(value) => update("lookup", value)} onValidityChange={(valid) => setJsonInvalid((current) => ({ ...current, lookup: !valid }))} />
        </details>
      )}
      {hasInvalidJson && <span className="field-error" role="alert">Fix invalid JSON before saving the plan.</span>}
    </div>
  );
}

function RuntimePreview({ workspaceId, operation, dirty }: { workspaceId: string; operation: Operation; dirty: boolean }) {
  const [trace, setTrace] = useState<PreviewTrace | null>(null);
  const [inputText, setInputText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const run = async () => {
    setError("");
    let input: Record<string, unknown> = {};
    if (inputText.trim()) {
      try {
        const parsed = JSON.parse(inputText);
        if (!parsed || Array.isArray(parsed) || typeof parsed !== "object") throw new Error("object required");
        input = parsed;
      } catch { setError("Preview input must be a JSON object."); return; }
    }
    setBusy(true);
    try { setTrace(await api.previewOperation(workspaceId, operation.id, input)); }
    catch (caught) {
      if (caught instanceof ApiError) {
        const details = caught.findings?.slice(0, 3).map((finding) => `${finding.path}: ${finding.message}`).join(" · ");
        setError(details ? `${caught.message} — ${details}` : caught.message);
      } else setError("Unable to run the isolated preview.");
    }
    finally { setBusy(false); }
  };
  return (
    <div className="inspector-section runtime-preview">
      <div className="section-heading"><div><h3>Live sandbox preview</h3><p>Runs the saved runtime in isolated memory. No origin, deployment, telemetry, or audit state is touched.</p></div><Button tone="primary" disabled={dirty || busy} onClick={() => { void run(); }}>{busy ? "Running…" : "Run preview"}</Button></div>
      {dirty && <div className="inline-alert warning">Save the plan before previewing unsaved edits.</div>}
      <details className="details-panel"><summary>Override request input</summary><textarea className="code-input small" value={inputText} onChange={(event) => setInputText(event.target.value)} placeholder={'Leave empty for inferred values. Optional fields: path_parameters, query, headers, body.'} spellCheck={false} /></details>
      {error && <div className="inline-alert error" role="alert">{error}</div>}
      {trace && !trace.available && <div className="inline-alert neutral"><strong>Preview unavailable</strong><span>{trace.reason}</span></div>}
      {trace?.available && <div className="preview-timeline">{(trace.steps ?? []).map((step, index) => (
        <article className="preview-step" key={`${step.label}-${index}`}>
          <header><span>{index + 1}</span><div><strong>{step.label}</strong><code>{step.method} {step.path}</code></div><Status tone={step.status < 400 ? "success" : "danger"}>{step.status}</Status></header>
          {step.note && <p>{step.note}</p>}
          {step.headers && Object.keys(step.headers).length > 0 && <div className="preview-headers">{Object.entries(step.headers).map(([name, value]) => <code key={name}>{name}: {value}</code>)}</div>}
          {step.body !== undefined && <pre className="code-block">{JSON.stringify(step.body, null, 2)}</pre>}
        </article>
      ))}</div>}
    </div>
  );
}

function ContractSnapshot({ title, operation }: { title: string; operation: Operation | SpecOperation }) {
  return (
    <article className="contract-snapshot"><span className="eyebrow">{title}</span><h4><code>{operation.method} {operation.path}</code></h4><dl><dt>ID</dt><dd><code>{operation.id}</code></dd><dt>Action</dt><dd>{operation.action}</dd><dt>Resource</dt><dd>{operation.resource || "None"}</dd><dt>Security</dt><dd>{operation.security?.length ? operation.security.join(", ") : "None"}</dd><dt>Parameters</dt><dd>{(operation.parameters as unknown[] | undefined)?.length ?? 0}</dd></dl><details><summary>Request and response contracts</summary><pre className="code-block">{JSON.stringify({ request_schema: operation.request_schema, response: operation.response, list: operation.list, workflow: operation.workflow }, null, 2)}</pre></details></article>
  );
}

export function PlanWorkspace({ workspaceId }: { workspaceId: string }) {
  const store = useStore();
  const workspace = store.workspaces[workspaceId];
  const [plan, setPlan] = useState<Plan>(() => normalizePlan(clone(workspace?.plan ?? emptyPlan())));
  const [selected, setSelected] = useState<string>("");
  const [query, setQuery] = useState("");
  const [kindFilter, setKindFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [viewMode, setViewMode] = useState<"grouped" | "flat">("grouped");
  const [busy, setBusy] = useState("");
  const [operationJsonInvalid, setOperationJsonInvalid] = useState(false);
  const [resourcesJsonValid, setResourcesJsonValid] = useState(true);
  const [approvalOpen, setApprovalOpen] = useState(false);
  const [reviewer, setReviewer] = useState("");
  const [acknowledged, setAcknowledged] = useState(false);
  const ids = useRef<string[]>([]);
  const loadedRevision = useRef<number>(-1);

  useEffect(() => { void store.loadWorkspace(workspaceId, true); void store.hydrateJobs(workspaceId); }, [workspaceId, store.loadWorkspace, store.hydrateJobs]);

  useEffect(() => {
    if (!workspace || loadedRevision.current === workspace.revision) return;
    const savedDraft = store.drafts[draftKey("plan", workspaceId)]?.value as Plan | undefined;
    const next = normalizePlan(clone(savedDraft ?? workspace.plan ?? emptyPlan()));
    setPlan(next);
    ids.current = next.operations.map(() => stableID());
    loadedRevision.current = workspace.revision;
  }, [workspace, workspaceId, store.drafts]);

  const draft = store.drafts[draftKey("plan", workspaceId)];
  const dirty = Boolean(draft?.dirty);
  const rows = useMemo(() => workspace ? buildRows(workspace, plan, ids.current) : [], [workspace, plan]);
  const report = workspace?.current_validation;
  const state = store.summaries.find((item) => item.id === workspaceId)?.plan_state ?? (workspace?.plan ? "draft" : "none");
  const validationStale = dirty || Boolean(workspace?.plan && !report);
  const canApprove = !dirty && report?.valid === true && Boolean(workspace?.validation?.plan_sha256);
  const jsonBlocked = operationJsonInvalid || !resourcesJsonValid;

  useEffect(() => { setOperationJsonInvalid(false); }, [selected]);

  const updatePlan = (next: Plan) => {
    const normalized = normalizePlan(next);
    setPlan(normalized);
    if (workspace) store.setDraft(draftKey("plan", workspaceId), clone(normalized), workspace.revision);
  };
  const updateOperation = (row: InventoryRow, operation: Operation | SpecOperation) => {
    if (row.planIndex === undefined) return;
    const operations = [...plan.operations];
    operations[row.planIndex] = operation as Operation;
    updatePlan({ ...plan, operations });
  };
  const removeOperation = (row: InventoryRow) => {
    if (row.planIndex === undefined) return;
    const operations = plan.operations.filter((_, index) => index !== row.planIndex);
    ids.current.splice(row.planIndex, 1);
    updatePlan({ ...plan, operations });
    if (selected === row.key) setSelected("");
  };
  const addDecoy = () => {
    const operation = blankDecoy();
    operation.id = `decoy_${plan.operations.length + 1}`;
    ids.current.push(stableID());
    updatePlan({ ...plan, operations: [...plan.operations, operation] });
  };
  const addShadow = (row: InventoryRow) => {
    if (!row.operation || row.specIndex === undefined) return;
    const operation = shadowFor(row.operation as SpecOperation, `${row.operation.id}_shadow`);
    const index = plan.operations.length;
    ids.current.push(stableID());
    updatePlan({ ...plan, operations: [...plan.operations, operation] });
    setSelected(`plan-${ids.current[index]}`);
  };

  const save = async () => {
    if (!workspace) return;
    setBusy("save");
    try {
      const updated = await api.savePlan(workspace.id, workspace.revision, plan);
      store.updateWorkspace(updated);
      store.clearDraft(draftKey("plan", workspaceId));
      void store.refreshSummaries();
      setSelected("");
    } catch (error) {
      store.notify(error instanceof ApiError ? error.message : "Unable to save the plan.");
    } finally { setBusy(""); }
  };
  const validate = async () => {
    if (!workspace) return;
    setBusy("validate");
    try {
      const response = await api.validate(workspace.id);
      await store.loadWorkspace(workspace.id, true);
      void store.refreshSummaries();
      store.notify(
        response.valid ? "Plan passed deterministic validation." : `Plan validation failed: ${validationSummary(response)}.`,
        response.valid ? "success" : "error",
      );
    } catch (error) { store.notify(error instanceof ApiError ? error.message : "Validation failed."); }
    finally { setBusy(""); }
  };
  const generate = async () => {
    if (!workspace) return;
    setBusy("generate");
    try { await store.startGeneration(workspace.id, workspace.revision); store.notify("Plan generation started. You can continue working elsewhere.", "success"); }
    catch (error) { store.notify(error instanceof ApiError ? error.message : "Unable to start generation."); }
    finally { setBusy(""); }
  };
  const repair = async (jobId: string) => {
    if (!workspace) return;
    setBusy("repair");
    try { await store.repairGeneration(workspace.id, jobId, workspace.revision); store.notify("Plan repair started. The preserved draft remains available while it runs.", "success"); }
    catch (error) { store.notify(error instanceof ApiError ? error.message : "Unable to start repair."); }
    finally { setBusy(""); }
  };
  const approve = async () => {
    if (!workspace || !workspace.validation?.plan_sha256) return;
    setBusy("approve");
    try {
      const response = await api.approve(workspace.id, workspace.revision, reviewer.trim(), workspace.validation.plan_sha256);
      store.updateWorkspace(response.workspace);
      void store.refreshSummaries();
      setApprovalOpen(false);
      setReviewer("");
      setAcknowledged(false);
      store.notify("Plan approved and immutable bundle created.", "success");
    } catch (error) { store.notify(error instanceof ApiError ? error.message : "Approval failed."); }
    finally { setBusy(""); }
  };

  if (!workspace) return store.workspaceErrors[workspaceId] ? <ErrorState message={store.workspaceErrors[workspaceId]} retry={() => { void store.loadWorkspace(workspaceId, true); }} /> : <LoadingState label="Loading plan workspace…" />;

  const selectedRow = rows.find((row) => row.key === selected);
  const selectedOperation = selectedRow?.planIndex !== undefined ? plan.operations[selectedRow.planIndex] : undefined;
  const anchorRow = selectedOperation?.kind === "decoy" ? rows.find((row) => row.specIndex !== undefined && row.operation.id === selectedOperation.anchor_operation_id) : undefined;
  const filteredRows = rows.filter((row) => {
    const text = `${row.method} ${row.path} ${row.label} ${(row.operation as Operation).id}`.toLowerCase();
    if (query.trim() && !text.includes(query.trim().toLowerCase())) return false;
    if (kindFilter === "shadow" && row.kind !== "shadow" && row.kind !== "orphan-shadow") return false;
    if (kindFilter !== "all" && kindFilter !== "shadow" && row.kind !== kindFilter) return false;
    if (statusFilter === "invalid" && findingsFor(report, row.planIndex).length === 0) return false;
    if (statusFilter === "valid" && findingsFor(report, row.planIndex).length > 0) return false;
    return true;
  });
  const plannedDecoys = plan.operations.filter((operation) => operation.kind === "decoy");
  const routeFamilies = new Set(plannedDecoys.map((operation) => canonicalPath(operation.path).split("/").filter(Boolean)[0] ?? "")).size;
  const methodCount = new Set(plannedDecoys.map((operation) => operation.method.toUpperCase())).size;
  const groups: PortfolioGroup[] = [];
  for (const row of rows) {
    if (row.kind !== "genuine" && row.kind !== "shadow") continue;
    const anchorID = row.operation.id;
    const matchingAnchor = filteredRows.some((candidate) => candidate.key === row.key);
    const matchingDecoys = filteredRows.filter((candidate) => candidate.kind === "decoy" && (candidate.operation as Operation).anchor_operation_id === anchorID);
    if (matchingAnchor || matchingDecoys.length > 0) groups.push({ key: row.key, anchor: row, rows: matchingDecoys });
  }
  for (const row of filteredRows) {
    if (row.kind !== "decoy") continue;
    const anchorID = (row.operation as Operation).anchor_operation_id;
    if (!anchorID || !groups.some((group) => group.anchor?.operation.id === anchorID)) groups.push({ key: `unanchored-${row.key}`, rows: [row] });
  }
  for (const row of filteredRows) {
    if (row.kind === "orphan-shadow") groups.push({ key: `orphan-${row.key}`, rows: [row] });
  }
  const jobs = store.jobsByWorkspace[workspaceId] ?? [];
  const latestJob = jobs[0];
  const latestJobInvalid = latestJob?.validation?.valid === false;
  const latestJobMatchesCurrentPlan = Boolean(latestJob?.plan_sha256) && latestJob.plan_sha256 === workspace.validation?.plan_sha256;
  const latestJobResolvedByValidation = report?.valid === true && Boolean(latestJob?.plan_sha256) && Boolean(workspace.validation?.plan_sha256);
  const latestJobHasDraft = latestJob?.status === "failed" && latestJobMatchesCurrentPlan && !latestJobResolvedByValidation;
  const latestJobIsRepair = latestJob?.kind === "repair";
  const showLatestJobAlert = Boolean(latestJob && !latestJobResolvedByValidation && (["queued", "running", "failed", "interrupted"].includes(latestJob.status) || (latestJob.status === "succeeded" && latestJobInvalid)));
  const latestJobAlertTone = latestJob?.status === "failed" || latestJob?.status === "interrupted" || latestJobInvalid ? "error" : "info";
  const latestJobAlertTitle = latestJobHasDraft
    ? latestJobIsRepair ? "Repaired draft needs fixes" : "Generated draft needs fixes"
    : latestJob?.status === "succeeded"
      ? latestJobIsRepair ? "Repaired plan is invalid" : "Generated plan is invalid"
      : `${latestJobIsRepair ? "Repair" : "Generation"} ${latestJob?.status}`;
  const latestJobAlertMessage = latestJob
    ? latestJobHasDraft
      ? `${latestJob.error || (latestJobIsRepair ? "Repaired draft did not pass validation." : "Generation did not pass validation.")} Repair asks the configured model to fix these findings while preserving the rest of the plan; you can also edit manually or regenerate.`
      : latestJob.error || (latestJob.status === "succeeded" ? `Plan validation failed: ${validationSummary(latestJob.validation)}.` : latestJob.status === "failed" || latestJob.status === "interrupted" ? `${latestJobIsRepair ? "Repair" : "Generation"} stopped without an error message.` : latestJobIsRepair ? "Plan repair continues while you use other pages." : "Plan generation continues while you use other pages.")
    : "";
  const latestJobFindings = latestJob?.validation?.findings ?? [];
  const showWorkspaceValidationAlert = report?.valid === false && !latestJobInvalid;
  const operationRow = (row: InventoryRow) => {
    const findings = findingsFor(report, row.planIndex);
    const stale = findings.length > 0 && validationStale;
    const operation = row.operation as Operation;
    return (
      <tr key={row.key} className={selected === row.key ? "selected" : ""} onClick={() => setSelected(row.key)}>
        <td><span className={`method method-${row.method.toLowerCase()}`}>{row.method}</span></td>
        <td><button className="route-button" onClick={() => setSelected(row.key)}><code>{row.path}</code><small>{operation.public_summary || operation.id}</small></button></td>
        <td>{row.kind === "decoy" ? "Decoy" : row.kind === "genuine" ? "Genuine" : row.kind === "shadow" ? "Genuine with shadow" : "Unanchored shadow"}</td>
        <td>{strategyFor(operation, row.kind === "genuine")}</td>
        <td>{findings.length ? <><Status tone={stale ? "warning" : "danger"}>{stale ? "Stale finding" : `${findings.length} finding${findings.length === 1 ? "" : "s"}`}</Status><small className="inline-finding">{findings[0].message}</small></> : report?.valid ? <Status tone="success">Valid</Status> : <span className="muted">Not validated</span>}</td>
        <td className="row-actions"><button className="text-button" onClick={(event) => { event.stopPropagation(); setSelected(row.key); }}>Inspect</button></td>
      </tr>
    );
  };

  return (
    <div className="page-stack plan-page">
      <PageHeader eyebrow="Deception plan" title={workspace.name} description={`${workspace.openapi?.title || "OpenAPI not uploaded"} · revision ${workspace.revision}`} actions={<Status tone={state === "approved" ? "success" : state === "validated" ? "info" : state === "invalid" ? "danger" : "neutral"}>{state === "none" ? "No plan" : state[0].toUpperCase() + state.slice(1)}</Status>} />
      <div className="action-bar" role="toolbar" aria-label="Plan actions">
        <div className="action-group"><Button onClick={() => { void generate(); }} disabled={busy !== "" || dirty}>Generate</Button><Button onClick={addDecoy} disabled={dirty}>Add decoy</Button></div>
        <div className="action-group"><span className="save-state">{jsonBlocked ? "Invalid JSON" : dirty ? "Unsaved changes" : validationStale ? "Validation stale" : report?.valid === false ? "Invalid plan" : report?.valid ? "Validated" : "Saved"}</span><Button tone="primary" onClick={() => { void save(); }} disabled={!dirty || jsonBlocked || busy !== ""}>{busy === "save" ? "Saving…" : "Save plan"}</Button><Button onClick={() => { void validate(); }} disabled={dirty || jsonBlocked || !workspace.plan || busy !== ""}>{busy === "validate" ? "Validating…" : "Validate"}</Button><Button tone="primary" onClick={() => setApprovalOpen(true)} disabled={!canApprove || busy !== ""}>Approve…</Button></div>
      </div>
      {showLatestJobAlert && latestJob && <div className={`inline-alert ${latestJobAlertTone}`} role="status"><strong>{latestJobAlertTitle}</strong><div className="inline-alert-body"><span>{latestJobAlertMessage}</span>{latestJobFindings.length > 0 && <details><summary>Review all {latestJobFindings.length} generation findings</summary><ul className="findings">{latestJobFindings.map((finding, index) => <li key={`${finding.path}-${index}`}>{finding.path && <><code>{finding.path}</code> </>}{finding.message}</li>)}</ul></details>}</div>{latestJobHasDraft && <Button onClick={() => { void repair(latestJob.id); }} disabled={busy !== "" || dirty} title={dirty ? "Save or discard plan edits before repairing the preserved draft" : "Ask the configured model to repair this draft"}>{busy === "repair" ? "Repairing…" : "Repair"}</Button>}</div>}
      {showWorkspaceValidationAlert && <div className="inline-alert error" role="alert"><strong>Plan validation failed</strong><span>{validationSummary(report)}</span></div>}
      {dirty && workspace.plan && <div className="inline-alert warning"><strong>Your draft is preserved across pages.</strong><span>Save before validation, generation, or approval. Closing or reloading the browser will ask for confirmation.</span></div>}
      <div className={`plan-layout ${selectedRow ? "with-inspector" : ""}`}>
        <section className="panel plan-inventory" aria-label="Operation inventory">
          <div className="panel-toolbar plan-filters">
            <label className="search-box"><span className="sr-only">Search operations</span><span aria-hidden="true">⌕</span><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search method, path, or operation ID" /></label>
            <select aria-label="Classification filter" value={kindFilter} onChange={(event) => setKindFilter(event.target.value)}><option value="all">All classifications</option><option value="genuine">Genuine</option><option value="shadow">Genuine with shadow</option><option value="decoy">Decoy</option></select>
            <select aria-label="Validation filter" value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}><option value="all">All findings</option><option value="invalid">With findings</option><option value="valid">No findings</option></select>
            <select aria-label="Inventory view" value={viewMode} onChange={(event) => setViewMode(event.target.value as "grouped" | "flat")}><option value="grouped">Grouped by reference</option><option value="flat">Flat table</option></select>
            <span className="muted">{filteredRows.length} operations</span>
          </div>
          <div className="coverage-strip" aria-label="Portfolio summary"><span aria-label="Feature operations"><strong>{plannedDecoys.length}</strong> feature operations</span><span aria-label="Resource count"><strong>{plan.resources.length}</strong> resources</span><span aria-label="Route family count"><strong>{routeFamilies}</strong> route families</span><span aria-label="HTTP method count"><strong>{methodCount}</strong> HTTP methods</span></div>
          {rows.length === 0 ? <EmptyState title="No operations yet" action={<Button onClick={addDecoy}>Add a decoy</Button>}>Upload and normalize an OpenAPI contract, or add a decoy manually.</EmptyState> : filteredRows.length === 0 ? <EmptyState title="No matching operations">Adjust the search or filters.</EmptyState> : viewMode === "flat" ? (
            <div className="table-wrap operation-table">
              <table>
                <thead><tr><th>Method</th><th>Endpoint</th><th>Classification</th><th>Response strategy</th><th>Validation</th><th><span className="sr-only">Actions</span></th></tr></thead>
                <tbody>{filteredRows.map(operationRow)}</tbody>
              </table>
            </div>
          ) : (
            <div className="portfolio-groups">
              {groups.map((group) => (
                <section className="portfolio-group" key={group.key}>
                  <header><span>{group.anchor ? "Reference operation" : "Independent extension"}</span><strong>{group.rows.length} decoy{group.rows.length === 1 ? "" : "s"}</strong></header>
                  <div className="table-wrap operation-table"><table><tbody>{group.anchor && operationRow(group.anchor)}{group.rows.map(operationRow)}</tbody></table></div>
                </section>
              ))}
            </div>
          )}
          <details className="details-panel plan-details"><summary>Plan summary and resources</summary><div className="form-grid two"><Field label="Summary"><textarea rows={3} value={plan.summary} onChange={(event) => updatePlan({ ...plan, summary: event.target.value })} /></Field><JsonField label="Resources" value={plan.resources} onChange={(resources) => updatePlan({ ...plan, resources: Array.isArray(resources) ? resources : [] })} onValidityChange={setResourcesJsonValid} /></div><div className="muted small">{plan.resources.length} resource definition{plan.resources.length === 1 ? "" : "s"}</div></details>
        </section>
        {selectedRow && (
          <aside className="inspector" aria-label="Operation details">
            <header className="inspector-header"><div><span className="eyebrow">Operation</span><h2>{selectedRow.method} {selectedRow.path}</h2></div><button className="icon-button" aria-label="Close inspector" onClick={() => setSelected("")}>×</button></header>
            <div className="inspector-body">
              {selectedRow.planIndex === undefined && selectedRow.specIndex !== undefined ? (
                <>
                  <div className="inspector-callout"><strong>Genuine contract operation</strong><p>This operation comes from OpenAPI and cannot be removed. Add a shadow implementation to evaluate evidence on this route.</p><Button tone="primary" onClick={() => addShadow(selectedRow)}>Add shadow implementation</Button></div>
                  <OperationEditor key={selectedRow.key} operation={selectedRow.operation} readOnly />
                </>
              ) : selectedRow.planIndex !== undefined ? (
                <>
                  {selectedOperation?.kind === "decoy" && anchorRow && <div className="inspector-section"><h3>Sibling comparison</h3><div className="contract-compare"><ContractSnapshot title="Genuine anchor" operation={anchorRow.operation} /><ContractSnapshot title="Proposed decoy" operation={selectedOperation} /></div></div>}
                  <OperationEditor key={selectedRow.key} operation={plan.operations[selectedRow.planIndex]} invalid={findingsFor(report, selectedRow.planIndex).length > 0} onChange={(operation) => updateOperation(selectedRow, operation)} onInvalidChange={setOperationJsonInvalid} />
                  {selectedOperation?.kind === "decoy" && <RuntimePreview workspaceId={workspaceId} operation={selectedOperation} dirty={dirty} />}
                  <div className="inspector-section"><h3>Validation findings</h3>{findingsFor(report, selectedRow.planIndex).map((finding, index) => <div className="finding" key={`${finding.path}-${index}`}><code>{finding.path}</code><span>{finding.message}</span>{validationStale && <Status tone="warning">Historical until revalidated</Status>}</div>)}{findingsFor(report, selectedRow.planIndex).length === 0 && <p className="muted">No finding was recorded for this operation.</p>}</div>
                  <div className="inspector-section"><h3>Synthetic response preview</h3>{plan.operations[selectedRow.planIndex].response?.fixture !== undefined ? <pre className="code-block">{JSON.stringify(plan.operations[selectedRow.planIndex].response?.fixture, null, 2)}</pre> : <div className="inline-alert neutral">No fixed response fixture is defined. Resource, collection, workflow, job, lookup, or export behavior is defined by the operation contract.</div>}</div>
                  <div className="inspector-section"><h3>Associated resource</h3>{plan.operations[selectedRow.planIndex].resource ? <code>{plan.operations[selectedRow.planIndex].resource}</code> : <span className="muted">No resource association.</span>}</div>
                  <div className="inspector-danger"><Button tone="danger" onClick={() => removeOperation(selectedRow)}>Remove operation</Button></div>
                </>
              ) : null}
            </div>
          </aside>
        )}
      </div>
      {approvalOpen && (
        <Modal title="Approve exact plan revision" onClose={() => setApprovalOpen(false)}>
          <div className="approval-dialog">
            <div className="inline-alert warning">Approval binds the reviewer, plan, OpenAPI contract, and runtime configuration to the digest below. It creates an exportable bundle but does not deploy a runtime.</div>
            <div className="digest-block"><span>Validated plan SHA-256</span><code>{workspace.validation?.plan_sha256}</code></div>
            <Field label="Named reviewer"><input autoFocus value={reviewer} maxLength={128} onChange={(event) => setReviewer(event.target.value)} placeholder="Accountable reviewer" /></Field>
            <label className="checkbox-row"><input type="checkbox" checked={acknowledged} onChange={(event) => setAcknowledged(event.target.checked)} /><span>I reviewed this exact plan and its validation findings.</span></label>
            <div className="form-actions"><Button onClick={() => setApprovalOpen(false)}>Cancel</Button><Button tone="primary" disabled={busy !== "" || !reviewer.trim() || !acknowledged} onClick={() => { void approve(); }}>{busy === "approve" ? "Approving…" : "Approve and create bundle"}</Button></div>
          </div>
        </Modal>
      )}
    </div>
  );
}
