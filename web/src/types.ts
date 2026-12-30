export type Json = Record<string, unknown>;

export interface Finding {
  code?: string;
  path: string;
  message: string;
  category?: string;
  severity?: "hard" | "quality";
  component?: string;
}

export interface ValidationReport {
  valid: boolean;
  hard_valid?: boolean;
  quality_valid?: boolean;
  findings?: Finding[];
}

export interface PreviewStep {
  label: string;
  method: string;
  path: string;
  status: number;
  headers?: Record<string, string>;
  body?: unknown;
  note?: string;
}

export interface PreviewTrace {
  available: boolean;
  reason?: string;
  steps?: PreviewStep[];
}

export interface Operation {
  id: string;
  kind: "decoy" | "genuine_shadow";
  method: string;
  path: string;
  anchor_operation_id?: string;
  tags?: string[];
  resource?: string;
  action: string;
  description?: string;
  rationale?: string;
  public_operation_id?: string;
  public_summary?: string;
  request_schema?: unknown;
  request_content_types?: string[];
  response?: {
    status?: number;
    body?: string;
    content_type?: string;
    schema?: unknown;
    fixture?: unknown;
    columns?: string[];
    max_rows?: number;
  };
  response_content_types?: string[];
  credential_field?: string;
  credential_scheme?: string;
  credential_purpose?: string;
  parameters?: unknown;
  security?: string[];
  list?: unknown;
  workflow?: unknown;
  lookup?: unknown;
}

export interface Plan {
  version: string;
  summary: string;
  complexity?: string;
  application?: Json;
  resources: unknown[];
  operations: Operation[];
}

export type SpecOperation = Omit<Operation, "kind"> & { kind: string };

export interface Spec {
  title: string;
  version: string;
  operations: SpecOperation[];
  source_sha256: string;
}

export interface OpenAPIRecord {
  filename: string;
  sha256: string;
  title: string;
  version: string;
  operation_count: number;
}

export interface ValidationRecord {
  input_hash: string;
  plan_sha256: string;
  validated_at: string;
  report: ValidationReport;
}

export interface BundleSummary {
  id: string;
  plan_version?: string;
  plan_sha256: string;
  config_sha256: string;
  discovery_sha256: string;
  openapi_sha256: string;
  reviewed_by: string;
  approved_at: string;
}

export interface Workspace {
  id: string;
  name: string;
  revision: number;
  created_at: string;
  updated_at: string;
  openapi?: OpenAPIRecord;
  service_config?: Json;
  planner_config?: Json;
  plan?: Plan;
  validation?: ValidationRecord;
  current_validation?: ValidationReport;
  bundles: BundleSummary[];
  spec?: Spec;
}

export interface WorkspaceSummary {
  id: string;
  name: string;
  revision: number;
  updated_at: string;
  title?: string;
  origin?: string;
  genuine_operation_count?: number;
  proposed_decoy_count?: number;
  plan_state?: "none" | "draft" | "invalid" | "validated" | "approved";
}

export type PlanState = NonNullable<WorkspaceSummary["plan_state"]>;

export interface GenerationJob {
  id: string;
  workspace_id: string;
  kind?: "generate" | "repair";
  source_job_id?: string;
  status: "queued" | "running" | "succeeded" | "failed" | "stale" | "interrupted";
  input_revision: number;
  plan_sha256?: string;
  model?: string;
  usage?: { prompt_tokens: number; completion_tokens: number; total_tokens: number; cost_usd?: number };
  telemetry?: {
    outcome: string;
    duration_ms: number;
    attempts?: Array<{
      number: number;
      phase: string;
      outcome: string;
      latency_ms: number;
      http_status?: number;
      provider_request_id?: string;
      finish_reason?: string;
      response_format: string;
      usage: { prompt_tokens: number; completion_tokens: number; total_tokens: number; cost_usd?: number };
      cost_source?: string;
      request_bytes: number;
      error?: string;
      validation_codes?: string[];
      validation_categories?: string[];
      corrected_count?: number;
      introduced_count?: number;
    }>;
    corrected_findings?: Array<{ code: string; path: string }>;
    introduced_findings?: Array<{ code: string; path: string }>;
  };
  error?: string;
  validation?: ValidationReport;
  created_at: string;
  finished_at?: string;
}

export interface TelemetryAlert {
  id: string;
  timestamp: string;
  severity: string;
  severity_value: number;
  operation_id: string;
  decoy_id?: string;
  source: string;
  reasons: string[];
  evidence: Array<{ source: string; exposures: number; interactions: number; confirmed: number; distinct_operations: number; distinct_related: number }>;
  behavior_confidence: string;
  attribution_confidence: string;
}

export interface TelemetryAudit {
  timestamp: string;
  request_id: string;
  method: string;
  route: string;
  operation_id?: string;
  decision: string;
  mode: string;
  source: string;
  canary_id?: string;
  canary_ids?: string[];
  operation_kind?: string;
  evidence_stage?: "exposure" | "interaction" | "confirmed" | "";
  decoy_exposed?: boolean;
  meaningful_interaction?: boolean;
  confirmed_deception?: boolean;
  credential_purpose?: string;
  credential_source?: string;
}

export interface ManagementAudit {
  timestamp: string;
  action: string;
  workspace_id?: string;
  bundle_id?: string;
  outcome: string;
  detail?: string;
}

export interface TelemetryResult<T> {
  items: T[];
  skipped_lines: number;
}
