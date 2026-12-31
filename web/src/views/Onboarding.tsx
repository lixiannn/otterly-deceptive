import { useEffect, useMemo, useState } from "react";
import { api, ApiError } from "../api";
import { Button, ErrorState, Field, LoadingState, PageHeader } from "../components/ui";
import { useRouter } from "../router";
import { draftKey, useStore } from "../state";
import { dashboardSourceFromName, dashboardTelemetryPaths, defaultPlannerConfig, defaultServiceConfig, normalizePlannerConfig, plannerConfigOrDefault } from "../utils";

const steps = ["Application details", "OpenAPI contract", "Model configuration", "Generate plan"];

function errorMessage(error: unknown): string {
  return error instanceof ApiError ? error.message : error instanceof Error ? error.message : "The request failed.";
}

export function OnboardingView() {
  const router = useRouter();
  const store = useStore();
  const params = useMemo(() => new URLSearchParams(router.search), [router.search]);
  const workspaceId = params.get("workspace") || "";
  const step = Math.max(1, Math.min(4, Number(params.get("step") || 1)));
  const workspace = workspaceId ? store.workspaces[workspaceId] : undefined;
  const { name, origin } = store.onboardingDraft;
  const workspaceOrigin = workspace && typeof workspace.service_config?.origin === "string" ? workspace.service_config.origin : "";
  const [workspaceOriginEdit, setWorkspaceOriginEdit] = useState<{ id: string; value: string } | null>(null);
  const applicationName = workspace ? workspace.name : name;
  const applicationOrigin = workspace ? (workspaceOriginEdit?.id === workspace.id ? workspaceOriginEdit.value : workspaceOrigin) : origin;
  const [busy, setBusy] = useState(false);
  const [localError, setLocalError] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const plannerDraft = workspace ? store.drafts[draftKey("planner", workspace.id)]?.value as Record<string, unknown> | undefined : undefined;
  const [planner, setPlanner] = useState<Record<string, unknown>>(defaultPlannerConfig());

  useEffect(() => {
    if (workspaceId) void store.loadWorkspace(workspaceId, true);
  }, [workspaceId, store.loadWorkspace]);

  useEffect(() => {
    if (plannerDraft) setPlanner(plannerDraft);
    else if (workspace) setPlanner(plannerConfigOrDefault(workspace.planner_config));
  }, [workspace?.planner_config, plannerDraft]);

  const go = (nextStep: number, id = workspaceId) => {
    setLocalError("");
    const query = new URLSearchParams({ step: String(nextStep) });
    if (id) query.set("workspace", id);
    router.navigate(`/applications/new?${query}`);
  };

  const create = async () => {
    if (!name.trim()) return;
    setBusy(true);
    setLocalError("");
    try {
      let created = await api.createWorkspace(name.trim());
      const defaults = defaultServiceConfig();
      const source = dashboardSourceFromName(name);
      const config = {
        ...defaults,
        origin: origin.trim(),
        telemetry: { ...(defaults.telemetry as Record<string, unknown>), dashboard_source: source, ...dashboardTelemetryPaths(source) },
      };
      created = await api.saveServiceConfig(created.id, created.revision, config);
      store.updateWorkspace(created);
      store.clearOnboardingDraft();
      void store.refreshSummaries();
      go(2, created.id);
    } catch (error) {
      setLocalError(errorMessage(error));
    } finally { setBusy(false); }
  };

  const upload = async () => {
    if (!workspace || !file) return;
    setBusy(true);
    setLocalError("");
    try {
      const updated = await api.uploadOpenAPI(workspace.id, workspace.revision, file);
      store.updateWorkspace(updated);
      setFile(null);
      go(3);
    } catch (error) { setLocalError(errorMessage(error)); }
    finally { setBusy(false); }
  };

  const continueFromDetails = async () => {
    if (!workspace) {
      await create();
      return;
    }
    setBusy(true);
    setLocalError("");
    try {
      const nextOrigin = applicationOrigin.trim();
      const currentConfig = workspace.service_config || defaultServiceConfig();
      if (nextOrigin !== String(currentConfig.origin || "")) {
        const updated = await api.saveServiceConfig(workspace.id, workspace.revision, { ...currentConfig, origin: nextOrigin });
        store.updateWorkspace(updated);
      }
      store.clearOnboardingDraft();
      go(2);
    } catch (error) {
      setLocalError(errorMessage(error));
    } finally { setBusy(false); }
  };

  const savePlanner = async () => {
    if (!workspace) return;
    setBusy(true);
    setLocalError("");
    try {
      const updated = await api.savePlannerConfig(workspace.id, workspace.revision, normalizePlannerConfig(planner));
      store.updateWorkspace(updated);
      store.clearDraft(draftKey("planner", workspace.id));
      go(4);
    } catch (error) { setLocalError(errorMessage(error)); }
    finally { setBusy(false); }
  };

  const generate = async () => {
    if (!workspace) return;
    setBusy(true);
    setLocalError("");
    try {
      await store.startGeneration(workspace.id, workspace.revision);
      router.navigate(`/applications/${encodeURIComponent(workspace.id)}/plans`);
    } catch (error) { setLocalError(errorMessage(error)); }
    finally { setBusy(false); }
  };

  return (
    <div className="page-stack onboarding-page">
      <PageHeader eyebrow="New application" title="Build a reviewed deception plan" description="Upload the contract and model connection, then generate a plan for explicit review." />
      <ol className="stepper" aria-label="Onboarding progress">
        {steps.map((label, index) => <li key={label} className={index + 1 === step ? "active" : index + 1 < step ? "complete" : ""}><span>{index + 1}</span><strong>{label}</strong></li>)}
      </ol>
      <section className="panel onboarding-panel">
        {step === 1 && (
          <div className="form-section">
            <div><h2>Application details</h2><p>Origins must be absolute HTTP or HTTPS URLs. Runtime listener and containment settings remain at their reviewed defaults until configured in Settings.</p></div>
            <div className="form-grid two">
              <Field label="Application name"><input autoFocus value={applicationName} maxLength={80} readOnly={Boolean(workspace)} onChange={(event) => store.setOnboardingDraft({ name: event.target.value })} placeholder="Customer orders API" /></Field>
              <Field label="Origin URL" hint="The genuine upstream that the runtime proxy forwards to."><input value={applicationOrigin} onChange={(event) => { if (workspace) setWorkspaceOriginEdit({ id: workspace.id, value: event.target.value }); else store.setOnboardingDraft({ origin: event.target.value }); }} placeholder="https://api.your-application.com" /></Field>
            </div>
            {localError && <div className="inline-alert error" role="alert">{localError}</div>}
            <div className="form-actions"><Button tone="primary" disabled={busy || !applicationName.trim() || !applicationOrigin.trim() || applicationOrigin === "https://"} onClick={() => { void continueFromDetails(); }}>{busy ? "Saving…" : workspace ? "Continue" : "Create and continue"}</Button></div>
          </div>
        )}
        {step === 2 && (workspace ? (
          <div className="form-section">
            <div><h2>OpenAPI contract</h2><p>The contract defines the genuine operation surface. Uploading a replacement invalidates validation for the current draft.</p></div>
            {workspace.openapi && <div className="summary-strip"><span><small>Current contract</small><strong>{workspace.openapi.title}</strong></span><span><small>Operations</small><strong>{workspace.openapi.operation_count}</strong></span><span><small>Version</small><strong>{workspace.openapi.version}</strong></span></div>}
            <label className="file-input"><input type="file" accept=".yaml,.yml,.json,application/json,application/yaml" onChange={(event) => setFile(event.target.files?.[0] ?? null)} /><span>{file ? file.name : workspace.openapi ? `Current contract: ${workspace.openapi.filename || workspace.openapi.title} — choose a replacement` : "Choose an OpenAPI JSON or YAML file"}</span></label>
            {localError && <div className="inline-alert error" role="alert">{localError}</div>}
            <div className="form-actions"><Button onClick={() => go(1)}>Back</Button><Button tone="primary" disabled={(!file && !workspace.openapi) || busy} onClick={() => { if (file) void upload(); else go(3); }}>{busy ? "Uploading…" : file ? "Upload and continue" : "Continue with current contract"}</Button></div>
          </div>
        ) : <LoadingState />)}
        {step === 3 && workspace && (
          <div className="form-section">
            <div><h2>Model configuration</h2><p>Planning uses an OpenAI-compatible endpoint. Only environment-variable names are stored; credential values never enter workspace data.</p></div>
            <div className="form-grid two">
              <Field label="API base URL"><input value={String(planner.base_url || "")} onChange={(event) => { const next = { ...planner, base_url: event.target.value }; setPlanner(next); store.setDraft(draftKey("planner", workspace.id), next, workspace.revision); }} /></Field>
              <Field label="Model"><input value={String(planner.model || "")} onChange={(event) => { const next = { ...planner, model: event.target.value }; setPlanner(next); store.setDraft(draftKey("planner", workspace.id), next, workspace.revision); }} /></Field>
              <Field label="API key environment variable" hint="Set this variable in the management service environment."><input value={String(planner.api_key_env || "")} onChange={(event) => { const next = { ...planner, api_key_env: event.target.value }; setPlanner(next); store.setDraft(draftKey("planner", workspace.id), next, workspace.revision); }} /></Field>
              <Field label="Response format"><select value={String(planner.response_format || "json_schema")} onChange={(event) => { const next = { ...planner, response_format: event.target.value }; setPlanner(next); store.setDraft(draftKey("planner", workspace.id), next, workspace.revision); }}><option value="json_schema">JSON schema</option><option value="json_object">JSON object</option><option value="none">None</option></select></Field>
            </div>
            {localError && <div className="inline-alert error" role="alert">{localError}</div>}
            <div className="form-actions"><Button onClick={() => go(2)}>Back</Button><Button tone="primary" disabled={busy || !planner.base_url || !planner.model || !planner.api_key_env} onClick={() => { void savePlanner(); }}>{busy ? "Saving…" : "Save and continue"}</Button></div>
          </div>
        )}
        {step === 4 && workspace && (
          <div className="form-section">
            <div><h2>Generate deception plan</h2><p>The model receives the saved contract and detection context. Generation does not save as an approved artifact; every result must pass deterministic validation and explicit review.</p></div>
            <div className="readiness-list"><div><span>OpenAPI contract</span><strong>{workspace.openapi?.operation_count ?? 0} operations ready</strong></div><div><span>Model endpoint</span><strong>{String((workspace.planner_config as Record<string, unknown> | undefined)?.model || "Not configured")}</strong></div><div><span>Approval</span><strong>Required after generation</strong></div></div>
            {localError && <div className="inline-alert error" role="alert">{localError}</div>}
            <div className="form-actions"><Button onClick={() => go(3)}>Back</Button><Button tone="primary" disabled={busy} onClick={() => { void generate(); }}>{busy ? "Starting generation…" : "Generate plan"}</Button></div>
          </div>
        )}
        {workspaceId && !workspace && store.workspaceErrors[workspaceId] && <ErrorState message={store.workspaceErrors[workspaceId]} retry={() => { void store.loadWorkspace(workspaceId, true); }} />}
      </section>
    </div>
  );
}
