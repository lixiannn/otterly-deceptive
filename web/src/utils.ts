import type { Json, Operation, Plan, SpecOperation, ValidationReport, Workspace, WorkspaceSummary } from "./types";

export const TELEMETRY_VOLUME_ROOT = "/var/log/otterly";
export const DEFAULT_DASHBOARD_SOURCE = "runtime";
export const DEFAULT_PLANNER_BASE_URL = "https://openrouter.ai/api/v1";
export const DEFAULT_PLANNER_MODEL = "deepseek/deepseek-v4.1-flash-1214";

export function validDashboardSource(value: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(value);
}

export function dashboardSourceFromName(name: string): string {
  const source = name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^[._-]+|[._-]+$/g, "")
    .slice(0, 64);
  return source || DEFAULT_DASHBOARD_SOURCE;
}

export function dashboardTelemetryPaths(source: string): { audit_path: string; alert_path: string } {
  return {
    audit_path: `${TELEMETRY_VOLUME_ROOT}/${source}/audit.jsonl`,
    alert_path: `${TELEMETRY_VOLUME_ROOT}/${source}/alerts.jsonl`,
  };
}

export function defaultServiceConfig(): Json {
  return {
    version: 2,
    mode: "deceive",
    listen: "0.0.0.0:8080",
    control_listen: "127.0.0.1:9090",
    origin: "",
    preserve_client_host: false,
    session_key_env: "OTTERLY_SESSION_KEY",
    canary_key_env: "OTTERLY_CANARY_KEY",
    session_cookie_enabled: true,
    session_cookie: "sid",
    session_ttl: "24h",
    inspection_limit_bytes: 1048576,
    request_inspection: { body_credentials: true },
    discovery: { enabled: true, path: "/openapi.json" },
    evidence: {
      window: "10m",
      dedupe_window: "1m",
      session: { enabled: true, low_total: 2, medium_distinct: 2, high_distinct: 3 },
      canary: { enabled: true, low_total: 2, medium_distinct: 2, high_distinct: 3 },
      ip: { enabled: true, low_total: 2, medium_distinct: 2, high_distinct: 3 },
    },
    alerts: { cooldown: "5m" },
    webhook: {
      enabled: false,
      url: "",
      min_severity: "medium",
      timeout: "5s",
      max_attempts: 3,
      queue_capacity: 128,
      auth_header_name: "Authorization",
      auth_header_env: "OTTERLY_WEBHOOK_TOKEN",
      include_client_address: false,
    },
    containment: {
      persistent: false,
      ttl: "1h",
      absolute_ttl: "24h",
    },
    telemetry: {
      ...dashboardTelemetryPaths(DEFAULT_DASHBOARD_SOURCE),
      dashboard_source: DEFAULT_DASHBOARD_SOURCE,
    },
    shadow_max_records: 100,
    evidence_max_sessions: 4096,
    decoy_coverage_percent: 25,
    credentials: {
      registry_max_entries: 8192,
      canary_ttl: "24h",
    },
  };
}

export function defaultPlannerConfig(): Json {
  return {
    provider: "openai-compatible",
    base_url: DEFAULT_PLANNER_BASE_URL,
    model: DEFAULT_PLANNER_MODEL,
    api_key_env: "OTTERLY_PLANNER_API_KEY",
    headers_env: {},
    response_format: "json_schema",
    max_output_tokens: 100000,
    timeout: "10m",
    max_retries: 2,
    complexity: "coherent",
  };
}

export function normalizePlannerConfig(config: Json): Json {
  return {
    ...config,
    base_url: trimPlannerText(config.base_url),
    model: trimPlannerText(config.model),
  };
}

function trimPlannerText(value: unknown): string {
  return String(value ?? "").replace(/^[\s\u200b-\u200d\u2060\ufeff]+|[\s\u200b-\u200d\u2060\ufeff]+$/gi, "");
}

export function plannerConfigOrDefault(config?: Json): Json {
  return config && Object.keys(config).length > 0 ? config : defaultPlannerConfig();
}

export function emptyPlan(): Plan {
  return { version: "2", summary: "", complexity: "coherent", application: {}, resources: [], operations: [] };
}

export function normalizePlan(plan?: Plan | null): Plan {
  const fallback = emptyPlan();
  if (!plan || typeof plan !== "object") return fallback;
  return {
    ...fallback,
    ...plan,
    resources: Array.isArray(plan.resources) ? plan.resources : [],
    operations: Array.isArray(plan.operations) ? plan.operations : [],
  };
}

export function validationSummary(report: ValidationReport | undefined, limit = 5): string {
  if (!report || report.valid) return "";
  const findings = report.findings ?? [];
  if (findings.length === 0) return "validation returned no detailed findings";
  const shown = findings.slice(0, limit).map((finding) => finding.path ? `${finding.path}: ${finding.message}` : finding.message);
  const omitted = findings.length - shown.length;
  return `${shown.join("; ")}${omitted > 0 ? ` (${omitted} more finding${omitted === 1 ? "" : "s"} not shown)` : ""}`;
}

export function stableID(): string {
  if (typeof crypto !== "undefined" && "randomUUID" in crypto) return crypto.randomUUID();
  return `id-${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

export function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

export function canonicalPath(path: string): string {
  return path
    .trim()
    .replace(/\/+/g, "/")
    .replace(/\{[^}]+\}/g, "{}")
    .replace(/\/$/, "") || "/";
}

export function methodsOverlap(left: string, right: string): boolean {
  const first = left.toUpperCase();
  const second = right.toUpperCase();
  if (first === second) return true;
  if ((first === "GET" || first === "HEAD") && (second === "GET" || second === "HEAD")) return true;
  return first === "OPTIONS" || second === "OPTIONS";
}

export function strategyFor(operation: Operation, originOnly = false): string {
  if (originOnly) return "Origin response";
  if (operation.action === "fixed") {
    return operation.credential_field ? "Fixed response + credential" : "Fixed response";
  }
  if (operation.action === "list") return operation.list ? "Synthetic list policy" : "Synthetic list";
  return `${operation.action.charAt(0).toUpperCase()}${operation.action.slice(1)} implementation`;
}

export const planStateLabels: Record<string, string> = {
  none: "No plan",
  draft: "Draft",
  invalid: "Invalid",
  validated: "Validated",
  approved: "Approved",
};

export function planStateOf(summary: WorkspaceSummary): string {
  return summary.plan_state ?? (summary.title ? "none" : "none");
}

export function validJsonObject(text: string): Json | null {
  try {
    const parsed = JSON.parse(text) as unknown;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed as Json : null;
  } catch {
    return null;
  }
}

export function valueAt(root: Json | undefined, path: string[]): unknown {
  let current: unknown = root;
  for (const key of path) {
    if (!current || typeof current !== "object") return undefined;
    current = (current as Json)[key];
  }
  return current;
}

export function updateAt(root: Json, path: string[], value: unknown): Json {
  const result = clone(root);
  let current = result;
  for (const key of path.slice(0, -1)) {
    if (!current[key] || typeof current[key] !== "object") current[key] = {};
    current = current[key] as Json;
  }
  current[path[path.length - 1]] = value;
  return result;
}
