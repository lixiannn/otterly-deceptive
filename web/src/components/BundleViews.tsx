import { useState } from "react";
import { api, ApiError } from "../api";
import type { BundleSummary, Workspace } from "../types";

interface Props {
  workspace: Workspace;
  notify: (message: string, tone?: "error" | "success") => void;
}

function shortDigest(value: string) {
  return value.length > 16 ? `${value.slice(0, 12)}…${value.slice(-6)}` : value;
}

function BundleInstructions({ workspace, bundle, notify }: { workspace: Workspace; bundle: BundleSummary; notify: Props["notify"] }) {
  const [content, setContent] = useState("");
  const load = async () => {
    try {
      setContent(await api.instructions(workspace.id, bundle.id));
    } catch (error) {
      notify((error as ApiError).message, "error");
    }
  };
  return (
    <div className="instructions">
      <button className="button secondary small" onClick={load}>Show deployment instructions</button>
      {content && <><pre>{content}</pre><button className="button secondary small" onClick={() => navigator.clipboard?.writeText(content)}>Copy instructions</button></>}
    </div>
  );
}

export function BundleViews({ workspace, notify }: Props) {
  return (
    <section className="card">
      <div className="card-heading"><div><h2>Approved bundles</h2><p>Immutable, hash-bound artifacts for independent runtime deployment. Creating or exporting a bundle does not activate it.</p></div><span className="badge">{workspace.bundles.length} approved</span></div>
      {workspace.bundles.length === 0 && <div className="empty-state"><h3>No approved bundles yet</h3><p>Validate an exact draft revision, complete the explicit review acknowledgement, and approve it from the review workspace.</p></div>}
      <div className="bundle-list">
        {[...workspace.bundles].reverse().map((bundle) => (
          <article className="bundle-card" key={bundle.id}>
            <div className="card-heading"><div><h3>{bundle.id}</h3><p>Approved by {bundle.reviewed_by} · {new Date(bundle.approved_at).toLocaleString()}</p></div><a className="button primary" href={`/api/v1/workspaces/${workspace.id}/bundles/${bundle.id}/download`}>Download ZIP</a></div>
            <div className="digest-grid">
              <div><span>Plan</span><code title={bundle.plan_sha256}>{shortDigest(bundle.plan_sha256)}</code></div>
              <div><span>Config</span><code title={bundle.config_sha256}>{shortDigest(bundle.config_sha256)}</code></div>
              <div><span>Discovery</span><code title={bundle.discovery_sha256}>{shortDigest(bundle.discovery_sha256)}</code></div>
              <div><span>OpenAPI source</span><code title={bundle.openapi_sha256}>{shortDigest(bundle.openapi_sha256)}</code></div>
            </div>
            <BundleInstructions workspace={workspace} bundle={bundle} notify={notify} />
          </article>
        ))}
      </div>
    </section>
  );
}
