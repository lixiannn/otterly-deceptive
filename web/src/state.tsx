import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, ApiError } from "./api";
import type { GenerationJob, Workspace, WorkspaceSummary } from "./types";
import { normalizePlan } from "./utils";

export interface Notice {
  id: number;
  message: string;
  tone: "success" | "error";
}

export interface Draft<T = unknown> {
  value: T;
  baseRevision: number;
  dirty: boolean;
}

export interface OnboardingDraft {
  name: string;
  origin: string;
}

interface StoreValue {
  summaries: WorkspaceSummary[];
  summariesLoading: boolean;
  summariesError: string;
  refreshSummaries: (quiet?: boolean) => Promise<void>;
  refreshEpoch: number;
  workspaces: Record<string, Workspace>;
  workspaceErrors: Record<string, string>;
  loadWorkspace: (id: string, force?: boolean) => Promise<Workspace | null>;
  updateWorkspace: (workspace: Workspace) => void;
  drafts: Record<string, Draft>;
  setDraft: <T>(key: string, value: T, baseRevision: number) => void;
  clearDraft: (key: string) => void;
  onboardingDraft: OnboardingDraft;
  setOnboardingDraft: (patch: Partial<OnboardingDraft>) => void;
  clearOnboardingDraft: () => void;
  jobs: Record<string, GenerationJob>;
  jobsByWorkspace: Record<string, GenerationJob[]>;
  hydrateJobs: (workspaceId: string) => Promise<void>;
  startGeneration: (workspaceId: string, revision: number) => Promise<GenerationJob>;
  repairGeneration: (workspaceId: string, jobId: string, revision: number) => Promise<GenerationJob>;
  notices: Notice[];
  notify: (message: string, tone?: Notice["tone"]) => void;
  dismissNotice: (id: number) => void;
}

const StoreContext = createContext<StoreValue | null>(null);

const onboardingStorageKey = "otterly.onboardingDraft";

function initialOnboardingDraft(): OnboardingDraft {
  const fallback = { name: "", origin: "https://" };
  try {
    const stored = JSON.parse(window.localStorage.getItem(onboardingStorageKey) || "null") as Partial<OnboardingDraft> | null;
    return {
      name: typeof stored?.name === "string" ? stored.name : fallback.name,
      origin: typeof stored?.origin === "string" ? stored.origin : fallback.origin,
    };
  } catch {
    return fallback;
  }
}

function messageOf(error: unknown): string {
  if (error instanceof ApiError) {
    const details = error.findings?.map((finding) => `${finding.path}: ${finding.message}`).join("; ");
    return details ? `${error.message}: ${details}` : error.message;
  }
  if (error instanceof Error) return error.message;
  return "The request failed.";
}

function normalizeWorkspace(workspace: Workspace): Workspace {
  if (!workspace.plan || typeof workspace.plan !== "object") return workspace;
  return { ...workspace, plan: normalizePlan(workspace.plan) };
}

export function StoreProvider({ children }: { children: ReactNode }) {
  const [summaries, setSummaries] = useState<WorkspaceSummary[]>([]);
  const [summariesLoading, setSummariesLoading] = useState(true);
  const [summariesError, setSummariesError] = useState("");
  const [refreshEpoch, setRefreshEpoch] = useState(0);
  const [workspaces, setWorkspaces] = useState<Record<string, Workspace>>({});
  const [workspaceErrors, setWorkspaceErrors] = useState<Record<string, string>>({});
  const [drafts, setDrafts] = useState<Record<string, Draft>>({});
  const [onboardingDraft, setOnboardingDraftState] = useState<OnboardingDraft>(initialOnboardingDraft);
  const [jobs, setJobs] = useState<Record<string, GenerationJob>>({});
  const [jobsByWorkspace, setJobsByWorkspace] = useState<Record<string, GenerationJob[]>>({});
  const [notices, setNotices] = useState<Notice[]>([]);
  const requests = useRef<Record<string, { sequence: number; controller: AbortController }>>({});
  const workspacesRef = useRef<Record<string, Workspace>>({});
  const syncInFlight = useRef(false);
  const noticeID = useRef(0);

  const dismissNotice = useCallback((id: number) => setNotices((current) => current.filter((notice) => notice.id !== id)), []);
  const notify = useCallback((message: string, tone: Notice["tone"] = "error") => {
    const id = ++noticeID.current;
    setNotices((current) => [...current.slice(-3), { id, message, tone }]);
    window.setTimeout(() => dismissNotice(id), 7000);
  }, [dismissNotice]);

  const refreshSummaries = useCallback(async (quiet = false) => {
    if (!quiet) setSummariesLoading(true);
    try {
      setSummaries(await api.workspaces());
      setSummariesError("");
    } catch (error) {
      setSummariesError(messageOf(error));
    } finally {
      if (!quiet) setSummariesLoading(false);
    }
  }, []);

  useEffect(() => { void refreshSummaries(); }, [refreshSummaries]);

  const updateWorkspace = useCallback((workspace: Workspace) => {
    const normalized = normalizeWorkspace(workspace);
    workspacesRef.current = { ...workspacesRef.current, [normalized.id]: normalized };
    setWorkspaces((current) => ({ ...current, [normalized.id]: normalized }));
    setSummaries((current) => current.map((item) => item.id === normalized.id ? {
      ...item,
      revision: normalized.revision,
      name: normalized.name,
      title: normalized.openapi?.title,
      origin: typeof normalized.service_config?.origin === "string" ? normalized.service_config.origin : item.origin,
      genuine_operation_count: normalized.openapi?.operation_count ?? 0,
      proposed_decoy_count: normalized.plan?.operations.filter((operation) => operation.kind === "decoy").length ?? 0,
      updated_at: normalized.updated_at,
    } : item));
  }, []);

  const loadWorkspace = useCallback(async (id: string, force = false): Promise<Workspace | null> => {
    if (!force && workspacesRef.current[id]) return workspacesRef.current[id];
    const previous = requests.current[id];
    previous?.controller.abort();
    const controller = new AbortController();
    const sequence = (previous?.sequence ?? 0) + 1;
    requests.current[id] = { sequence, controller };
    try {
      const workspace = normalizeWorkspace(await api.workspace(id, controller.signal));
      if (requests.current[id]?.sequence !== sequence) return null;
      updateWorkspace(workspace);
      setWorkspaceErrors((current) => ({ ...current, [id]: "" }));
      return workspace;
    } catch (error) {
      if (controller.signal.aborted || (error instanceof DOMException && error.name === "AbortError")) return null;
      if (requests.current[id]?.sequence === sequence) setWorkspaceErrors((current) => ({ ...current, [id]: messageOf(error) }));
      return null;
    }
  }, [updateWorkspace]);

  const setDraft = useCallback(<T,>(key: string, value: T, baseRevision: number) => {
    setDrafts((current) => ({ ...current, [key]: { value, baseRevision, dirty: true } }));
  }, []);
  const clearDraft = useCallback((key: string) => {
    setDrafts((current) => {
      const next = { ...current };
      delete next[key];
      return next;
    });
  }, []);
  const setOnboardingDraft = useCallback((patch: Partial<OnboardingDraft>) => {
    setOnboardingDraftState((current) => {
      const next = { ...current, ...patch };
      window.localStorage.setItem(onboardingStorageKey, JSON.stringify(next));
      return next;
    });
  }, []);
  const clearOnboardingDraft = useCallback(() => {
    window.localStorage.removeItem(onboardingStorageKey);
    setOnboardingDraftState({ name: "", origin: "https://" });
  }, []);

  useEffect(() => {
    const beforeUnload = (event: BeforeUnloadEvent) => {
      if (Object.values(drafts).some((draft) => draft.dirty)) {
        event.preventDefault();
        event.returnValue = "";
      }
    };
    window.addEventListener("beforeunload", beforeUnload);
    return () => window.removeEventListener("beforeunload", beforeUnload);
  }, [drafts]);

  const rememberJobs = useCallback((workspaceId: string, incoming: GenerationJob[]) => {
    setJobs((current) => {
      const next = { ...current };
      incoming.forEach((job) => { next[job.id] = job; });
      return next;
    });
    setJobsByWorkspace((current) => ({ ...current, [workspaceId]: incoming }));
  }, []);

  const hydrateJobs = useCallback(async (workspaceId: string) => {
    try {
      const incoming = await api.generationJobs(workspaceId);
      if (Array.isArray(incoming)) rememberJobs(workspaceId, incoming);
    } catch {
      // Workspace loading owns the visible error state; job hydration is best effort.
    }
  }, [rememberJobs]);

  const synchronize = useCallback(async () => {
    if (syncInFlight.current) return;
    syncInFlight.current = true;
    setRefreshEpoch((current) => current + 1);
    try {
      const workspaceIDs = Object.keys(workspacesRef.current);
      await Promise.all([
        refreshSummaries(true),
        ...workspaceIDs.map((id) => loadWorkspace(id, true)),
        ...workspaceIDs.map((id) => hydrateJobs(id)),
      ]);
    } finally {
      syncInFlight.current = false;
    }
  }, [hydrateJobs, loadWorkspace, refreshSummaries]);

  useEffect(() => {
    const refresh = () => { void synchronize(); };
    const refreshWhenVisible = () => {
      if (document.visibilityState === "visible") refresh();
    };
    window.addEventListener("focus", refresh);
    document.addEventListener("visibilitychange", refreshWhenVisible);
    return () => {
      window.removeEventListener("focus", refresh);
      document.removeEventListener("visibilitychange", refreshWhenVisible);
    };
  }, [synchronize]);

  const startGeneration = useCallback(async (workspaceId: string, revision: number) => {
    const job = await api.startGeneration(workspaceId, revision);
    rememberJobs(workspaceId, [job, ...(jobsByWorkspace[workspaceId] ?? [])]);
    return job;
  }, [jobsByWorkspace, rememberJobs]);
  const repairGeneration = useCallback(async (workspaceId: string, jobId: string, revision: number) => {
    const job = await api.repairGeneration(workspaceId, jobId, revision);
    rememberJobs(workspaceId, [job, ...(jobsByWorkspace[workspaceId] ?? [])]);
    return job;
  }, [jobsByWorkspace, rememberJobs]);

  useEffect(() => {
    const active = Object.values(jobs).filter((job) => job.status === "queued" || job.status === "running");
    if (active.length === 0) return;
    const timer = window.setInterval(async () => {
      await Promise.all(active.map(async (job) => {
        try {
          const updated = await api.generationJob(job.workspace_id, job.id);
          setJobs((current) => ({ ...current, [updated.id]: updated }));
          setJobsByWorkspace((current) => {
            const list = current[updated.workspace_id] ?? [];
            return { ...current, [updated.workspace_id]: list.map((item) => item.id === updated.id ? updated : item) };
          });
          if (updated.status === "succeeded" || (updated.status === "failed" && updated.plan_sha256)) {
            await loadWorkspace(updated.workspace_id, true);
          }
        } catch {
          // A transient poll failure does not discard the last known job state.
        }
      }));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [jobs, loadWorkspace]);

  const value = useMemo<StoreValue>(() => ({
    summaries, summariesLoading, summariesError, refreshSummaries, refreshEpoch,
    workspaces, workspaceErrors, loadWorkspace, updateWorkspace,
    drafts, setDraft, clearDraft,
    onboardingDraft, setOnboardingDraft, clearOnboardingDraft,
    jobs, jobsByWorkspace, hydrateJobs, startGeneration, repairGeneration,
    notices, notify, dismissNotice,
  }), [summaries, summariesLoading, summariesError, refreshSummaries, refreshEpoch, workspaces, workspaceErrors,
    loadWorkspace, updateWorkspace, drafts, setDraft, clearDraft, onboardingDraft, setOnboardingDraft,
    clearOnboardingDraft, jobs, jobsByWorkspace,
    hydrateJobs, startGeneration, repairGeneration, notices, notify, dismissNotice]);

  return <StoreContext.Provider value={value}>{children}</StoreContext.Provider>;
}

export function useStore(): StoreValue {
  const value = useContext(StoreContext);
  if (!value) throw new Error("useStore must be used inside StoreProvider");
  return value;
}

export function draftKey(kind: "plan" | "service" | "planner", workspaceId: string): string {
  return `${kind}:${workspaceId}`;
}
