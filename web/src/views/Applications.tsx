import { useEffect, useMemo, useState } from "react";
import { Button, EmptyState, ErrorState, LoadingState, Modal, PageHeader, Status } from "../components/ui";
import { api, ApiError } from "../api";
import { Link, useRouter } from "../router";
import { useStore } from "../state";
import type { WorkspaceSummary } from "../types";
import { planStateLabels, planStateOf } from "../utils";

function toneForState(state: string): "neutral" | "info" | "success" | "warning" | "danger" {
  if (state === "approved") return "success";
  if (state === "validated") return "info";
  if (state === "invalid") return "danger";
  if (state === "draft") return "warning";
  return "neutral";
}

function formatTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? "Unknown" : date.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

function AppRows({ rows, onDelete }: { rows: WorkspaceSummary[]; onDelete: (application: WorkspaceSummary) => void }) {
  return (
    <div className="table-wrap inventory-table">
      <table>
        <thead><tr><th>Application</th><th>Origin</th><th className="numeric">Genuine</th><th className="numeric">Proposed decoys</th><th>Plan</th><th>Updated</th><th><span className="sr-only">Actions</span></th></tr></thead>
        <tbody>
          {rows.map((application) => {
            const state = planStateOf(application);
            return (
              <tr key={application.id}>
                <td><Link className="primary-cell" to={`/applications/${encodeURIComponent(application.id)}/plans`}><strong>{application.name}</strong><small>{application.title || "OpenAPI contract not uploaded"}</small></Link></td>
                <td><span className="truncate origin-cell" title={application.origin || "Not configured"}>{application.origin || "Not configured"}</span></td>
                <td className="numeric">{application.genuine_operation_count ?? "—"}</td>
                <td className="numeric">{application.proposed_decoy_count ?? "—"}</td>
                <td><Status tone={toneForState(state)}>{planStateLabels[state]}</Status></td>
                <td className="nowrap muted">{formatTime(application.updated_at)}</td>
                <td className="row-actions"><Link className="text-link" to={`/applications/${encodeURIComponent(application.id)}/settings`}>Configure</Link><button className="text-button danger-text" onClick={() => onDelete(application)}>Delete</button></td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function ApplicationsView() {
  const store = useStore();
  const router = useRouter();
  const [query, setQuery] = useState("");
  const [deleteTarget, setDeleteTarget] = useState<WorkspaceSummary | null>(null);
  const [deleting, setDeleting] = useState(false);
  useEffect(() => { if (!store.summariesLoading) void store.refreshSummaries(true); }, [store.refreshSummaries]);
  const rows = useMemo(() => {
    const wanted = query.trim().toLowerCase();
    if (!wanted) return store.summaries;
    return store.summaries.filter((item) => [item.name, item.title, item.origin, item.id].some((value) => value?.toLowerCase().includes(wanted)));
  }, [query, store.summaries]);

  const removeApplication = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api.deleteWorkspace(deleteTarget.id, deleteTarget.revision);
      await store.refreshSummaries();
      store.notify(`Deleted ${deleteTarget.name}.`, "success");
      setDeleteTarget(null);
    } catch (error) {
      store.notify(error instanceof ApiError ? error.message : "Unable to delete the application.");
    } finally { setDeleting(false); }
  };

  return (
    <div className="page-stack">
      <PageHeader eyebrow="Inventory" title="Applications" description="Manage API contracts and reviewed deception plans." actions={<Button tone="primary" onClick={() => router.navigate("/applications/new")}><span>＋</span> New application</Button>} />
      {store.summariesLoading && store.summaries.length === 0 ? <LoadingState label="Loading applications…" /> : store.summariesError && store.summaries.length === 0 ? <ErrorState message={store.summariesError} retry={() => { void store.refreshSummaries(); }} /> : (
        <section className="panel">
          <div className="panel-toolbar"><label className="search-box"><span className="sr-only">Search applications</span><span aria-hidden="true">⌕</span><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search applications" /></label><span className="muted">{rows.length} of {store.summaries.length}</span></div>
          {store.summaries.length === 0 ? <EmptyState title="No applications yet" action={<Button tone="primary" onClick={() => router.navigate("/applications/new")}>Create the first application</Button>}>Create an application, upload its OpenAPI contract, and generate a reviewed plan.</EmptyState> : rows.length === 0 ? <EmptyState title="No applications match this search">Try a name, API title, origin, or workspace ID.</EmptyState> : <AppRows rows={rows} onDelete={setDeleteTarget} />}
        </section>
      )}
      {deleteTarget && <Modal title="Delete application" onClose={() => { if (!deleting) setDeleteTarget(null); }}>
        <div className="approval-dialog">
          <div className="inline-alert error"><strong>{deleteTarget.name}</strong><span>This permanently removes its contract, plan, drafts, generation jobs, and approved bundles. It cannot be undone.</span></div>
          <div className="form-actions"><Button disabled={deleting} onClick={() => setDeleteTarget(null)}>Cancel</Button><Button tone="danger" disabled={deleting} onClick={() => { void removeApplication(); }}>{deleting ? "Deleting…" : "Delete permanently"}</Button></div>
        </div>
      </Modal>}
    </div>
  );
}
