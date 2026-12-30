package management

import (
	"encoding/json"

	"github.com/lixiannn/otterly-deceptive/internal/model"
	"github.com/lixiannn/otterly-deceptive/internal/planner"
	"github.com/lixiannn/otterly-deceptive/internal/validation"
)

const workspaceVersion = 1

type OpenAPIRecord struct {
	Filename       string `json:"filename"`
	SHA256         string `json:"sha256"`
	Title          string `json:"title"`
	Version        string `json:"version"`
	OperationCount int    `json:"operation_count"`
}

type ValidationRecord struct {
	InputHash   string            `json:"input_hash"`
	PlanSHA256  string            `json:"plan_sha256"`
	ValidatedAt string            `json:"validated_at"`
	Report      validation.Report `json:"report"`
}

type BundleSummary struct {
	ID              string `json:"id"`
	PlanVersion     string `json:"plan_version,omitempty"`
	PlanSHA256      string `json:"plan_sha256"`
	ConfigSHA256    string `json:"config_sha256"`
	DiscoverySHA256 string `json:"discovery_sha256"`
	OpenAPISHA256   string `json:"openapi_sha256"`
	ReviewedBy      string `json:"reviewed_by"`
	ApprovedAt      string `json:"approved_at"`
}

type Workspace struct {
	Version       int               `json:"version"`
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Revision      uint64            `json:"revision"`
	CreatedAt     string            `json:"created_at"`
	UpdatedAt     string            `json:"updated_at"`
	OpenAPI       *OpenAPIRecord    `json:"openapi,omitempty"`
	ServiceConfig json.RawMessage   `json:"service_config,omitempty"`
	PlannerConfig json.RawMessage   `json:"planner_config,omitempty"`
	Plan          json.RawMessage   `json:"plan,omitempty"`
	Validation    *ValidationRecord `json:"validation,omitempty"`
	Bundles       []BundleSummary   `json:"bundles"`
}

type WorkspaceSummary struct {
	ID                    string `json:"id"`
	Name                  string `json:"name"`
	Revision              uint64 `json:"revision"`
	UpdatedAt             string `json:"updated_at"`
	Title                 string `json:"title,omitempty"`
	Origin                string `json:"origin,omitempty"`
	GenuineOperationCount int    `json:"genuine_operation_count"`
	ProposedDecoyCount    int    `json:"proposed_decoy_count"`
	PlanState             string `json:"plan_state"`
}

type WorkspaceView struct {
	Workspace
	Spec              *model.Spec        `json:"spec,omitempty"`
	CurrentValidation *validation.Report `json:"current_validation,omitempty"`
}

type GenerationJob struct {
	ID            string                       `json:"id"`
	WorkspaceID   string                       `json:"workspace_id"`
	Kind          string                       `json:"kind,omitempty"`
	SourceJobID   string                       `json:"source_job_id,omitempty"`
	Status        string                       `json:"status"`
	InputRevision uint64                       `json:"input_revision"`
	InputHash     string                       `json:"input_hash"`
	PlanSHA256    string                       `json:"plan_sha256,omitempty"`
	Model         string                       `json:"model,omitempty"`
	Usage         *planner.Usage               `json:"usage,omitempty"`
	Telemetry     *planner.GenerationTelemetry `json:"telemetry,omitempty"`
	Error         string                       `json:"error,omitempty"`
	Validation    *validation.Report           `json:"validation,omitempty"`
	CreatedAt     string                       `json:"created_at"`
	FinishedAt    string                       `json:"finished_at,omitempty"`
}

type AuditEvent struct {
	Timestamp   string `json:"timestamp"`
	Action      string `json:"action"`
	WorkspaceID string `json:"workspace_id,omitempty"`
	BundleID    string `json:"bundle_id,omitempty"`
	Outcome     string `json:"outcome"`
	Detail      string `json:"detail,omitempty"`
}

type APIError struct {
	Error    string               `json:"error"`
	Findings []validation.Finding `json:"findings,omitempty"`
}
