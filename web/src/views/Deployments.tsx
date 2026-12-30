import { useEffect, useState } from "react";
import { api, ApiError } from "../api";
import { Button, EmptyState, ErrorState, LoadingState, Modal, PageHeader, Status } from "../components/ui";
import { Link } from "../router";
import { useStore } from "../state";
import type { BundleSummary, Workspace } from "../types";

function short(value: string): string {
  return value.length > 20 ? `${value.slice(0, 12)}…${value.slice(-6)}` : value;
}

function BundleDetails({ workspace, bundle }: { workspace: Workspace; bundle: BundleSummary }) {
  const store = useStore();
  const [open, setOpen] = useState(false);
  const [instructions, setInstructions] = useState("");
  const [loading, setLoading] = useState(false);
  const load = async () => {
    if (instructions) return;
    setLoading(true);
    try { setInstructions(await api.instructions(workspace.id, bundle.id)); }
    catch (error) { store.notify(error instanceof ApiError ? error.message : "Unable to load deployment instructions."); }
    finally { setLoading(false); }
  };
  const show = () => {
    setOpen(true);
    if (!instructions) void load();
  };
  return (
    <>
      <Button onClick={show}>Instructions</Button>
      {open && (
        <Modal title="Bundle deployment instructions" onClose={() => setOpen(false)}>
          <div className="bundle-dialog">
            <div className="detail-kv"><span>Bundle</span><code>{bundle.id}</code></div>
            <div className="detail-kv"><span>Approved plan version</span><strong>{bundle.plan_version || "—"}</strong></div>
            <div className="detail-kv"><span>Approved by</span><strong>{bundle.reviewed_by}</strong></div>
            <div className="detail-kv"><span>Approval time</span><strong>{new Date(bundle.approved_at).toLocaleString()}</strong></div>
            <div className="inline-alert neutral">The bundle is an exportable approval artifact. It is not deployed or active until a runtime operator installs it.</div>
            {loading ? <LoadingState label="Loading deployment instructions…" /> : instructions ? <pre className="code-block instructions-code">{instructions}</pre> : <ErrorState message="Deployment instructions are unavailable." retry={() => { void load(); }} />}
            {instructions && <div className="form-actions"><Button onClick={() => { void navigator.clipboard?.writeText(instructions); store.notify("Deployment instructions copied.", "success"); }}>Copy instructions</Button></div>}
            <details className="details-panel"><summary>Technical digests</summary><div className="digest-list"><div><span>Plan SHA-256</span><code>{bundle.plan_sha256}</code></div><div><span>Configuration SHA-256</span><code>{bundle.config_sha256}</code></div><div><span>Discovery SHA-256</span><code>{bundle.discovery_sha256}</code></div><div><span>OpenAPI SHA-256</span><code>{bundle.openapi_sha256}</code></div></div></details>
          </div>
        </Modal>
      )}
    </>
  );
}

export function DeploymentsView({ workspaceId }: { workspaceId: string }) {
  const store = useStore();
  const workspace = store.workspaces[workspaceId];
  useEffect(() => { void store.loadWorkspace(workspaceId, true); }, [workspaceId, store.loadWorkspace]);
  if (!workspace) return store.workspaceErrors[workspaceId] ? <ErrorState message={store.workspaceErrors[workspaceId]} retry={() => { void store.loadWorkspace(workspaceId, true); }} /> : <LoadingState label="Loading deployments…" />;
  const bundles = [...workspace.bundles].reverse();
  return (
    <div className="page-stack">
      <PageHeader eyebrow={workspace.name} title="Deployments" description="Immutable artifacts approved for independent runtime deployment." />
      <div className="separation-note"><div><strong>Plan approval</strong><span>Binds a reviewed plan and configuration.</span></div><span aria-hidden="true">→</span><div><strong>Bundle export</strong><span>Packages verified hashes and activation data.</span></div><span aria-hidden="true">→</span><div><strong>Runtime deployment</strong><span>Performed separately; status is not reported here.</span></div></div>
      <section className="panel">
        <div className="panel-heading"><div><h2>Approved bundles</h2><p>Downloading a bundle does not deploy or activate it.</p></div><Status tone="neutral">{bundles.length} approved</Status></div>
        {bundles.length === 0 ? <EmptyState title="No approved bundles" action={<Link className="button primary" to={`/applications/${workspace.id}/plans`}>Open deception plan</Link>}>Validate and explicitly approve the plan to create an immutable bundle.</EmptyState> : (
          <div className="table-wrap"><table><thead><tr><th>Bundle</th><th>Approved plan version</th><th>Approved by</th><th>Approval time</th><th>Actions</th></tr></thead><tbody>{bundles.map((bundle) => <tr key={bundle.id}><td><div className="bundle-primary"><code>{bundle.id}</code><span className="muted" title={bundle.plan_sha256}>{short(bundle.plan_sha256)}</span></div></td><td>{bundle.plan_version || "—"}</td><td>{bundle.reviewed_by}</td><td className="nowrap">{new Date(bundle.approved_at).toLocaleString()}</td><td><div className="bundle-actions"><a className="button primary" href={`/api/v1/workspaces/${workspace.id}/bundles/${bundle.id}/download`}>Download ZIP</a><BundleDetails workspace={workspace} bundle={bundle} /></div></td></tr>)}</tbody></table></div>
        )}
      </section>
    </div>
  );
}
