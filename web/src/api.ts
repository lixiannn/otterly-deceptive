import type {
  GenerationJob,
  Json,
  ManagementAudit,
  PreviewTrace,
  TelemetryAlert,
  TelemetryAudit,
  TelemetryResult,
  ValidationReport,
  Workspace,
  WorkspaceSummary,
} from "./types";

export class ApiError extends Error {
  status: number;
  findings?: Array<{ path: string; message: string }>;

  constructor(message: string, status: number, findings?: Array<{ path: string; message: string }>) {
    super(message);
    this.status = status;
    this.findings = findings;
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const response = await fetch(path, options);
  const contentType = response.headers.get("content-type") || "";
  const payload = contentType.includes("application/json") ? await response.json() : await response.text();
  if (!response.ok) {
    const error = payload as { error?: string; findings?: Array<{ path: string; message: string }> };
    throw new ApiError(error.error || `Request failed with HTTP ${response.status}`, response.status, error.findings);
  }
  return payload as T;
}

function mutation(method: string, body?: unknown, revision?: number): RequestInit {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (revision !== undefined) headers["If-Match"] = String(revision);
  return { method, headers, body: body === undefined ? undefined : JSON.stringify(body) };
}

export const api = {
  workspaces: () => request<WorkspaceSummary[]>("/api/v1/workspaces"),
  workspace: (id: string, signal?: AbortSignal) => request<Workspace>(`/api/v1/workspaces/${id}`, { signal }),
  createWorkspace: (name: string) => request<Workspace>("/api/v1/workspaces", mutation("POST", { name })),
  deleteWorkspace: (id: string, revision: number) =>
    request<void>(`/api/v1/workspaces/${id}`, mutation("DELETE", undefined, revision)),
  uploadOpenAPI: async (id: string, revision: number, file: File) => {
    const response = await fetch(`/api/v1/workspaces/${id}/openapi`, {
      method: "PUT",
      headers: { "If-Match": String(revision), "X-Otterly-Filename": file.name },
      body: await file.arrayBuffer(),
    });
    const payload = await response.json();
    if (!response.ok) throw new ApiError(payload.error || "OpenAPI upload failed", response.status);
    return payload as Workspace;
  },
  saveServiceConfig: (id: string, revision: number, config: Json) =>
    request<Workspace>(`/api/v1/workspaces/${id}/service-config`, mutation("PUT", config, revision)),
  savePlannerConfig: (id: string, revision: number, config: Json) =>
    request<Workspace>(`/api/v1/workspaces/${id}/planner-config`, mutation("PUT", config, revision)),
  savePlan: (id: string, revision: number, plan: unknown) =>
    request<Workspace>(`/api/v1/workspaces/${id}/plan`, mutation("PUT", plan, revision)),
  previewOperation: (id: string, operationID: string, input: unknown = {}) =>
    request<PreviewTrace>(`/api/v1/workspaces/${id}/operations/${encodeURIComponent(operationID)}/preview`, mutation("POST", input)),
  validate: (id: string) =>
    request<ValidationReport & { plan_sha256: string }>(`/api/v1/workspaces/${id}/validate`, mutation("POST", {})),
  startGeneration: (id: string, revision: number) =>
    request<GenerationJob>(`/api/v1/workspaces/${id}/plan-jobs`, mutation("POST", {}, revision)),
  repairGeneration: (id: string, jobId: string, revision: number) =>
    request<GenerationJob>(`/api/v1/workspaces/${id}/plan-jobs/${jobId}/repair`, mutation("POST", {}, revision)),
  generationJobs: (id: string, signal?: AbortSignal) =>
    request<GenerationJob[]>(`/api/v1/workspaces/${id}/plan-jobs`, { signal }),
  generationJob: (id: string, jobId: string) =>
    request<GenerationJob>(`/api/v1/workspaces/${id}/plan-jobs/${jobId}`),
  approve: (id: string, revision: number, reviewer: string, reviewedSHA256: string, acknowledgeQualityWarnings = false) =>
    request<{ bundle: unknown; workspace: Workspace }>(
      `/api/v1/workspaces/${id}/approvals`,
      mutation("POST", { reviewer, reviewed_sha256: reviewedSHA256, acknowledge_quality_warnings: acknowledgeQualityWarnings }, revision),
    ),
  instructions: (id: string, bundleId: string) =>
    request<string>(`/api/v1/workspaces/${id}/bundles/${bundleId}/instructions`),
  telemetrySources: () => request<string[]>("/api/v1/telemetry/sources"),
  alerts: (query: URLSearchParams, signal?: AbortSignal) =>
    request<TelemetryResult<TelemetryAlert>>(`/api/v1/telemetry/alerts?${query}`, { signal }),
  audit: (query: URLSearchParams, signal?: AbortSignal) =>
    request<TelemetryResult<TelemetryAudit>>(`/api/v1/telemetry/audit-events?${query}`, { signal }),
  managementAudit: (query = new URLSearchParams(), signal?: AbortSignal) =>
    request<ManagementAudit[]>(`/api/v1/management-audit?${query}`, { signal }),
};
