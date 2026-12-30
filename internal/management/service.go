package management

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/approval"
	"github.com/lixiannn/otterly-deceptive/internal/config"
	"github.com/lixiannn/otterly-deceptive/internal/model"
	"github.com/lixiannn/otterly-deceptive/internal/openapi"
	"github.com/lixiannn/otterly-deceptive/internal/planner"
	internalsruntime "github.com/lixiannn/otterly-deceptive/internal/runtime"
	"github.com/lixiannn/otterly-deceptive/internal/validation"
)

type Service struct {
	store     *Store
	telemetry *TelemetryReader
	getenv    func(string) string
	now       func() time.Time
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

type UserError struct {
	Message  string
	Status   int
	Findings []validation.Finding
}

func (e *UserError) Error() string { return e.Message }

func NewService(dataDir, telemetryDir string, getenv func(string) string) (*Service, error) {
	store, err := NewStore(dataDir)
	if err != nil {
		return nil, err
	}
	if getenv == nil {
		getenv = os.Getenv
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Service{
		store: store, telemetry: &TelemetryReader{root: telemetryDir}, getenv: getenv,
		now: time.Now, ctx: ctx, cancel: cancel,
	}, nil
}

func (s *Service) Close() {
	s.cancel()
	s.wg.Wait()
}

func (s *Service) ListWorkspaces() []WorkspaceSummary { return s.store.listWorkspaces() }

func (s *Service) DeleteWorkspace(id string, expected uint64) error {
	if err := s.store.deleteWorkspace(id, expected); err != nil {
		return err
	}
	s.store.appendAudit(AuditEvent{Action: "workspace.delete", WorkspaceID: id, Outcome: "success"})
	return nil
}

func (s *Service) CreateWorkspace(name string) (Workspace, error) {
	workspace, err := s.store.createWorkspace(name)
	if err == nil {
		s.store.appendAudit(AuditEvent{Action: "workspace.create", WorkspaceID: workspace.ID, Outcome: "success"})
	}
	return workspace, err
}

func (s *Service) GetWorkspace(id string) (WorkspaceView, error) {
	workspace, openapiData, ok := s.store.getWorkspace(id)
	if !ok {
		return WorkspaceView{}, ErrNotFound
	}
	view := WorkspaceView{Workspace: *workspace}
	if len(openapiData) > 0 {
		if spec, err := openapi.Parse(openapiData); err == nil {
			view.Spec = &spec
		}
	}
	if view.Validation != nil && len(view.Workspace.Plan) > 0 && len(view.Workspace.ServiceConfig) > 0 {
		if inputHash(openapiData, view.Workspace.ServiceConfig, view.Workspace.Plan) == view.Validation.InputHash {
			report := view.Validation.Report
			view.CurrentValidation = &report
		}
	}
	return view, nil
}

func (s *Service) UploadOpenAPI(id string, expected uint64, filename string, data []byte) (Workspace, error) {
	if len(data) == 0 {
		return Workspace{}, &UserError{Message: "OpenAPI document is empty", Status: 422}
	}
	spec, err := openapi.Parse(data)
	if err != nil {
		return Workspace{}, &UserError{Message: err.Error(), Status: 422}
	}
	if filename == "" {
		filename = "openapi.yaml"
	}
	filename = filepath.Base(filename)
	if len(filename) > 128 {
		filename = filename[:128]
	}
	workspace, err := s.store.mutateWorkspace(id, expected, func(stored *storedWorkspace) error {
		stored.openapi = append([]byte(nil), data...)
		stored.workspace.OpenAPI = &OpenAPIRecord{
			Filename: filename, SHA256: digestBytes(data), Title: spec.Title, Version: spec.Version,
			OperationCount: len(spec.Operations),
		}
		stored.workspace.Validation = nil
		return nil
	})
	if err == nil {
		s.store.appendAudit(AuditEvent{Action: "openapi.upload", WorkspaceID: id, Outcome: "success", Detail: "sha256:" + digestBytes(data)})
	}
	return workspace, err
}

func (s *Service) UpdateServiceConfig(id string, expected uint64, data []byte) (Workspace, error) {
	cfg, err := config.Parse(data)
	if err != nil {
		return Workspace{}, &UserError{Message: err.Error(), Status: 422}
	}
	canonical, err := json.Marshal(cfg)
	if err != nil {
		return Workspace{}, err
	}
	workspace, err := s.store.mutateWorkspace(id, expected, func(stored *storedWorkspace) error {
		stored.workspace.ServiceConfig = canonical
		stored.workspace.Validation = nil
		return nil
	})
	if err == nil {
		s.store.appendAudit(AuditEvent{Action: "service_config.update", WorkspaceID: id, Outcome: "success"})
	}
	return workspace, err
}

func (s *Service) PreviewOperation(id, operationID string, input internalsruntime.PreviewInput) (internalsruntime.PreviewTrace, error) {
	workspace, openapiData, ok := s.store.getWorkspace(id)
	if !ok {
		return internalsruntime.PreviewTrace{}, ErrNotFound
	}
	plan, _, cfg, report, _, err := validateWorkspaceInputs(workspace, openapiData)
	if err != nil {
		return internalsruntime.PreviewTrace{}, err
	}
	if !report.Valid {
		return internalsruntime.PreviewTrace{}, &UserError{Message: "Save a valid plan before previewing an operation", Status: 422, Findings: report.Findings}
	}
	return internalsruntime.PreviewRun(plan, cfg, operationID, input), nil
}

func (s *Service) UpdatePlannerConfig(id string, expected uint64, data []byte) (Workspace, error) {
	cfg, err := planner.ParseConfig(data)
	if err != nil {
		return Workspace{}, &UserError{Message: err.Error(), Status: 422}
	}
	canonical, err := json.Marshal(cfg)
	if err != nil {
		return Workspace{}, err
	}
	workspace, err := s.store.mutateWorkspace(id, expected, func(stored *storedWorkspace) error {
		stored.workspace.PlannerConfig = canonical
		return nil
	})
	if err == nil {
		s.store.appendAudit(AuditEvent{Action: "planner_config.update", WorkspaceID: id, Outcome: "success"})
	}
	return workspace, err
}

func (s *Service) UpdatePlan(id string, expected uint64, data []byte) (Workspace, error) {
	plan, err := decodePlan(data)
	if err != nil {
		return Workspace{}, &UserError{Message: err.Error(), Status: 422}
	}
	_, canonical, err := approval.PlanDigest(plan)
	if err != nil {
		return Workspace{}, &UserError{Message: err.Error(), Status: 422}
	}
	workspace, err := s.store.mutateWorkspace(id, expected, func(stored *storedWorkspace) error {
		stored.workspace.Plan = canonical
		stored.workspace.Validation = nil
		return nil
	})
	if err == nil {
		s.store.appendAudit(AuditEvent{Action: "plan.update", WorkspaceID: id, Outcome: "success"})
	}
	return workspace, err
}

func (s *Service) Validate(id string) (validation.Report, error) {
	workspace, openapiData, ok := s.store.getWorkspace(id)
	if !ok {
		return validation.Report{}, ErrNotFound
	}
	plan, spec, cfg, report, digest, err := validateWorkspaceInputs(workspace, openapiData)
	_ = plan
	_ = spec
	_ = cfg
	if err != nil {
		return report, err
	}
	record := &ValidationRecord{
		InputHash: inputHash(openapiData, workspace.ServiceConfig, workspace.Plan), PlanSHA256: digest,
		ValidatedAt: s.now().UTC().Format(time.RFC3339Nano), Report: report,
	}
	s.store.mu.Lock()
	if stored, exists := s.store.items[id]; exists {
		stored.workspace.Validation = record
		_ = s.store.persistWorkspace(stored)
	}
	s.store.mu.Unlock()
	s.store.appendAudit(AuditEvent{Action: "plan.validate", WorkspaceID: id, Outcome: map[bool]string{true: "success", false: "rejected"}[report.Valid], Detail: digest})
	return report, nil
}

func (s *Service) Approve(id string, expected uint64, reviewer, reviewedSHA string, acknowledgeQualityWarnings bool) (BundleSummary, Workspace, error) {
	reviewer = strings.TrimSpace(reviewer)
	if reviewer == "" || len(reviewer) > 128 {
		return BundleSummary{}, Workspace{}, &UserError{Message: "reviewer name is required and must be 128 characters or fewer", Status: 422}
	}
	workspace, openapiData, ok := s.store.getWorkspace(id)
	if !ok {
		return BundleSummary{}, Workspace{}, ErrNotFound
	}
	if workspace.Revision != expected {
		return BundleSummary{}, Workspace{}, ErrConflict
	}
	plan, spec, cfg, report, actualDigest, err := validateWorkspaceInputs(workspace, openapiData)
	if err != nil {
		return BundleSummary{}, Workspace{}, err
	}
	if !strings.EqualFold(strings.TrimSpace(reviewedSHA), actualDigest) {
		return BundleSummary{}, Workspace{}, &UserError{Message: "reviewed plan digest does not match the current saved plan", Status: 409}
	}
	if !report.HardValid {
		return BundleSummary{}, Workspace{}, &UserError{Message: "plan validation failed", Status: 422, Findings: report.Findings}
	}
	if !report.QualityValid && !acknowledgeQualityWarnings {
		return BundleSummary{}, Workspace{}, &UserError{Message: "quality warnings must be acknowledged before approval", Status: 422, Findings: report.Findings}
	}
	artifacts, report, err := approval.Build(plan, spec, cfg, compactJSON(workspace.ServiceConfig), reviewer, s.now())
	if err != nil {
		return BundleSummary{}, Workspace{}, &UserError{Message: err.Error(), Status: 422, Findings: report.Findings}
	}
	bundleID := "bundle-" + randomID(8)
	bundleDir := filepath.Join(s.store.root, "bundles", bundleID)
	if err := writeBundleDirectory(bundleDir, artifacts); err != nil {
		return BundleSummary{}, Workspace{}, err
	}
	var manifest model.Approval
	if err := json.Unmarshal(artifacts.Activation, &manifest); err != nil {
		_ = os.RemoveAll(bundleDir)
		return BundleSummary{}, Workspace{}, err
	}
	summary := BundleSummary{
		ID: bundleID, PlanVersion: plan.Version, PlanSHA256: actualDigest, ConfigSHA256: digestBytes(artifacts.Config),
		DiscoverySHA256: digestBytes(artifacts.Discovery), OpenAPISHA256: manifest.OpenAPISHA256,
		ReviewedBy: reviewer, ApprovedAt: manifest.ApprovedAt,
	}
	updated, err := s.store.mutateWorkspace(id, expected, func(stored *storedWorkspace) error {
		stored.workspace.Bundles = append(stored.workspace.Bundles, summary)
		stored.workspace.Validation = &ValidationRecord{
			InputHash:  inputHash(openapiData, stored.workspace.ServiceConfig, stored.workspace.Plan),
			PlanSHA256: actualDigest, ValidatedAt: manifest.ApprovedAt, Report: report,
		}
		return nil
	})
	if err != nil {
		_ = os.RemoveAll(bundleDir)
		return BundleSummary{}, Workspace{}, err
	}
	auditDetail := actualDigest
	if !report.QualityValid {
		auditDetail += "; quality_warnings_acknowledged=true"
	}
	s.store.appendAudit(AuditEvent{Action: "bundle.approve", WorkspaceID: id, BundleID: bundleID, Outcome: "success", Detail: auditDetail})
	return summary, updated, nil
}

func writeBundleDirectory(dir string, artifacts approval.Artifacts) error {
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return err
	}
	temp, err := os.MkdirTemp(parent, ".bundle-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	files := map[string][]byte{
		"plan.json": artifacts.Plan, "config.json": artifacts.Config,
		"discovery.json": artifacts.Discovery, "activation.json": artifacts.Activation,
	}
	for name, data := range files {
		if err := writeAtomic(filepath.Join(temp, name), data, 0o600); err != nil {
			return err
		}
	}
	return os.Rename(temp, dir)
}

func (s *Service) StartGeneration(id string) (GenerationJob, error) {
	workspace, openapiData, ok := s.store.getWorkspace(id)
	if !ok {
		return GenerationJob{}, ErrNotFound
	}
	if s.store.hasActiveJob(id) {
		return GenerationJob{}, &UserError{Message: "a plan generation job is already active for this workspace", Status: 409}
	}
	if workspace.OpenAPI == nil || len(workspace.ServiceConfig) == 0 || len(workspace.PlannerConfig) == 0 {
		return GenerationJob{}, &UserError{Message: "OpenAPI, service configuration, and planner configuration are required before generation", Status: 422}
	}
	spec, err := openapi.Parse(openapiData)
	if err != nil {
		return GenerationJob{}, &UserError{Message: err.Error(), Status: 422}
	}
	cfg, err := config.Parse(workspace.ServiceConfig)
	if err != nil {
		return GenerationJob{}, &UserError{Message: err.Error(), Status: 422}
	}
	plannerFile, err := planner.ParseConfig(workspace.PlannerConfig)
	if err != nil {
		return GenerationJob{}, &UserError{Message: err.Error(), Status: 422}
	}
	plannerConfig, err := planner.ResolveConfig(plannerFile, s.getenv)
	if err != nil {
		return GenerationJob{}, &UserError{Message: err.Error(), Status: 422}
	}
	job := GenerationJob{
		ID: "job-" + randomID(8), WorkspaceID: id, Kind: "generate", Status: "queued", InputRevision: workspace.Revision,
		InputHash: generationHash(openapiData, workspace.ServiceConfig, workspace.PlannerConfig),
		CreatedAt: s.now().UTC().Format(time.RFC3339Nano),
	}
	if !s.store.reserveJob(job) {
		return GenerationJob{}, &UserError{Message: "a plan generation job is already active for this workspace", Status: 409}
	}
	client := &planner.Client{Config: plannerConfig}
	s.wg.Add(1)
	go func(job GenerationJob) {
		defer s.wg.Done()
		job.Status = "running"
		s.store.saveJob(job)
		result, generateErr := client.GenerateValidatedWithContext(s.ctx, spec, planner.ContextForService(cfg, spec), func(plan model.Plan) validation.Report {
			return validation.Validate(plan, spec, cfg)
		})
		finished := s.now().UTC().Format(time.RFC3339Nano)
		normalizePlanCollections(&result.Plan)
		usage := result.Usage
		telemetry := result.Telemetry
		job.Model = result.Model
		job.Usage = &usage
		job.Telemetry = &telemetry
		job.FinishedAt = finished

		if generateErr == nil || hasPlanDraft(result.Plan) {
			planDigest, planJSON, canonicalErr := approval.PlanDigest(result.Plan)
			if canonicalErr != nil {
				job.Status = "failed"
				if generateErr == nil {
					job.Error = "generated plan could not be encoded"
				} else {
					job.Error = sanitizePlannerError(generateErr)
				}
				job.Validation = &result.Report
				s.store.saveJob(job)
				s.store.appendAudit(AuditEvent{Timestamp: finished, Action: "plan.generate", WorkspaceID: id, Outcome: "failed", Detail: "provider request failed"})
				return
			}
			report := validation.Validate(result.Plan, spec, cfg)
			job.PlanSHA256 = planDigest
			job.Validation = &report
			if generateErr != nil {
				job.Status = "failed"
				job.Error = sanitizePlannerError(generateErr)
			} else if !report.HardValid {
				job.Status = "failed"
				job.Error = validationFailureMessage(report)
			} else {
				job.Status = "succeeded"
			}
			switch s.persistGeneratedDraft(id, job.InputHash, "", planDigest, planJSON, report, finished) {
			case "stored":
			case "stale":
				job.Status = "stale"
				job.PlanSHA256 = ""
				job.Validation = nil
			default:
				job.Status = "failed"
				job.Error = "generated plan could not be persisted"
			}
		} else {
			job.Status = "failed"
			job.Error = sanitizePlannerError(generateErr)
			job.Validation = &result.Report
		}
		s.store.saveJob(job)
		detail := job.PlanSHA256
		if detail == "" && generateErr != nil {
			detail = "provider request failed"
		}
		s.store.appendAudit(AuditEvent{Timestamp: finished, Action: "plan.generate", WorkspaceID: id, Outcome: job.Status, Detail: detail})
	}(job)
	return job, nil
}

func (s *Service) StartRepair(id, sourceJobID string) (GenerationJob, error) {
	workspace, openapiData, ok := s.store.getWorkspace(id)
	if !ok {
		return GenerationJob{}, ErrNotFound
	}
	if s.store.hasActiveJob(id) {
		return GenerationJob{}, &UserError{Message: "a plan generation job is already active for this workspace", Status: 409}
	}
	sourceJob, ok := s.store.getJob(id, sourceJobID)
	if !ok {
		return GenerationJob{}, ErrNotFound
	}
	if sourceJob.Status != "failed" || sourceJob.PlanSHA256 == "" {
		return GenerationJob{}, &UserError{Message: "only a failed generation with a preserved plan can be repaired", Status: 409}
	}
	plan, spec, cfg, report, planDigest, err := validateWorkspaceInputs(workspace, openapiData)
	if err != nil {
		return GenerationJob{}, err
	}
	if planDigest != sourceJob.PlanSHA256 {
		return GenerationJob{}, &UserError{Message: "the preserved plan has changed since that failure; edit it or start a new generation", Status: 409}
	}
	if report.HardValid {
		return GenerationJob{}, &UserError{Message: "the preserved plan already passes hard validation", Status: 409}
	}
	plannerFile, err := planner.ParseConfig(workspace.PlannerConfig)
	if err != nil {
		return GenerationJob{}, &UserError{Message: err.Error(), Status: 422}
	}
	plannerConfig, err := planner.ResolveConfig(plannerFile, s.getenv)
	if err != nil {
		return GenerationJob{}, &UserError{Message: err.Error(), Status: 422}
	}
	job := GenerationJob{
		ID: "job-" + randomID(8), WorkspaceID: id, Kind: "repair", SourceJobID: sourceJobID,
		Status: "queued", InputRevision: workspace.Revision,
		InputHash: generationHash(openapiData, workspace.ServiceConfig, workspace.PlannerConfig),
		CreatedAt: s.now().UTC().Format(time.RFC3339Nano),
	}
	if !s.store.reserveJob(job) {
		return GenerationJob{}, &UserError{Message: "a plan generation job is already active for this workspace", Status: 409}
	}
	client := &planner.Client{Config: plannerConfig}
	s.wg.Add(1)
	go func(job GenerationJob) {
		defer s.wg.Done()
		job.Status = "running"
		s.store.saveJob(job)
		result, repairErr := client.RepairValidatedWithContext(s.ctx, spec, planner.ContextForService(cfg, spec), plan, report, func(candidate model.Plan) validation.Report {
			return validation.Validate(candidate, spec, cfg)
		})
		finished := s.now().UTC().Format(time.RFC3339Nano)
		normalizePlanCollections(&result.Plan)
		usage := result.Usage
		telemetry := result.Telemetry
		job.Model = result.Model
		job.Usage = &usage
		job.Telemetry = &telemetry
		job.FinishedAt = finished

		if repairErr == nil || hasPlanDraft(result.Plan) {
			candidateDigest, planJSON, canonicalErr := approval.PlanDigest(result.Plan)
			if canonicalErr != nil {
				job.Status = "failed"
				job.PlanSHA256 = planDigest
				job.Validation = &report
				if repairErr == nil {
					job.Error = "repaired plan could not be encoded"
				} else {
					job.Error = sanitizePlannerError(repairErr)
				}
				s.store.saveJob(job)
				s.store.appendAudit(AuditEvent{Timestamp: finished, Action: "plan.repair", WorkspaceID: id, Outcome: "failed", Detail: planDigest})
				return
			}
			candidateReport := validation.Validate(result.Plan, spec, cfg)
			job.PlanSHA256 = candidateDigest
			job.Validation = &candidateReport
			if repairErr != nil {
				job.Status = "failed"
				job.Error = sanitizePlannerError(repairErr)
			} else if !candidateReport.HardValid {
				job.Status = "failed"
				job.Error = planValidationFailureMessage(candidateReport, "Repaired plan")
			} else {
				job.Status = "succeeded"
			}
			switch s.persistGeneratedDraft(id, job.InputHash, planDigest, candidateDigest, planJSON, candidateReport, finished) {
			case "stored":
			case "stale":
				job.Status = "stale"
				job.PlanSHA256 = ""
				job.Validation = nil
			default:
				job.Status = "failed"
				job.PlanSHA256 = planDigest
				job.Validation = &report
				job.Error = "repaired plan could not be persisted"
			}
		} else {
			job.Status = "failed"
			job.Error = sanitizePlannerError(repairErr)
			job.PlanSHA256 = planDigest
			job.Validation = &report
		}
		s.store.saveJob(job)
		s.store.appendAudit(AuditEvent{Timestamp: finished, Action: "plan.repair", WorkspaceID: id, Outcome: job.Status, Detail: job.PlanSHA256})
	}(job)
	return job, nil
}

func (s *Service) persistGeneratedDraft(id, expectedInputHash, expectedCurrentPlanDigest, planDigest string, planJSON []byte, report validation.Report, finished string) string {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	stored, exists := s.store.items[id]
	if !exists || generationHash(stored.openapi, stored.workspace.ServiceConfig, stored.workspace.PlannerConfig) != expectedInputHash {
		return "stale"
	}
	if expectedCurrentPlanDigest != "" {
		currentPlan, err := decodePlan(stored.workspace.Plan)
		if err != nil {
			return "stale"
		}
		currentDigest, _, err := approval.PlanDigest(currentPlan)
		if err != nil || currentDigest != expectedCurrentPlanDigest {
			return "stale"
		}
	}
	candidate := &storedWorkspace{workspace: cloneWorkspace(stored.workspace), openapi: append([]byte(nil), stored.openapi...)}
	candidate.workspace.Plan = planJSON
	candidate.workspace.Validation = &ValidationRecord{
		InputHash:  inputHash(candidate.openapi, candidate.workspace.ServiceConfig, candidate.workspace.Plan),
		PlanSHA256: planDigest, ValidatedAt: finished, Report: report,
	}
	candidate.workspace.Revision++
	candidate.workspace.UpdatedAt = finished
	if err := s.store.persistWorkspace(candidate); err != nil {
		return "error"
	}
	stored.workspace = candidate.workspace
	return "stored"
}

func (s *Service) ListJobs(id string) ([]GenerationJob, error) {
	if _, _, ok := s.store.getWorkspace(id); !ok {
		return nil, ErrNotFound
	}
	return s.store.listJobs(id), nil
}

func (s *Service) GetJob(id, jobID string) (GenerationJob, error) {
	job, ok := s.store.getJob(id, jobID)
	if !ok {
		return GenerationJob{}, ErrNotFound
	}
	return job, nil
}

func sanitizePlannerError(err error) string {
	if errors.Is(err, context.Canceled) {
		return "management service stopped during generation"
	}
	var generationErr *planner.GenerationError
	if errors.As(err, &generationErr) && strings.TrimSpace(generationErr.Message) != "" {
		switch generationErr.Outcome {
		case planner.OutcomeMalformedOutput, planner.OutcomeSemanticFailure, planner.OutcomeSafetyRejection, planner.OutcomeCompilerDefect, planner.OutcomeBudgetExhausted:
			return truncatePlannerError(generationErr.Message)
		}
	}
	message := err.Error()
	if strings.Contains(message, "environment variable") || strings.Contains(message, "HTTP ") || strings.Contains(message, "planner request failed") {
		return message
	}
	for _, detail := range []string{
		"decode planner response",
		"planner response has no choices",
		"planner response was truncated",
		"planner returned no textual JSON response",
		"planner returned invalid plan JSON",
		"planner returned invalid application design JSON",
		"planner returned trailing JSON content",
		"planner returned complexity",
	} {
		if strings.Contains(message, detail) {
			return truncatePlannerError(message)
		}
	}
	return "provider returned an invalid or unsuccessful response"
}

func truncatePlannerError(message string) string {
	const limit = 300
	if len(message) > limit {
		return message[:limit] + "..."
	}
	return message
}

func validationFailureMessage(report validation.Report) string {
	return planValidationFailureMessage(report, "Generated plan")
}

func planValidationFailureMessage(report validation.Report, subject string) string {
	if report.Valid {
		return ""
	}
	const displayedFindings = 5
	if len(report.Findings) == 0 {
		return subject + " is invalid: validation returned no detailed findings."
	}
	details := make([]string, 0, displayedFindings+1)
	for index, finding := range report.Findings {
		if index == displayedFindings {
			break
		}
		if finding.Path == "" {
			details = append(details, finding.Message)
		} else {
			details = append(details, finding.Path+": "+finding.Message)
		}
	}
	message := subject + " is invalid: " + strings.Join(details, "; ") + "."
	if len(report.Findings) > displayedFindings {
		message += fmt.Sprintf(" (%d more; expand the generation findings for the full list.)", len(report.Findings)-displayedFindings)
	}
	return message
}

func validateWorkspaceInputs(workspace *Workspace, openapiData []byte) (model.Plan, model.Spec, config.Service, validation.Report, string, error) {
	if len(openapiData) == 0 || len(workspace.ServiceConfig) == 0 || len(workspace.Plan) == 0 {
		return model.Plan{}, model.Spec{}, config.Service{}, validation.Report{}, "", &UserError{Message: "OpenAPI, service configuration, and draft plan are required", Status: 422}
	}
	spec, err := openapi.Parse(openapiData)
	if err != nil {
		return model.Plan{}, model.Spec{}, config.Service{}, validation.Report{}, "", &UserError{Message: err.Error(), Status: 422}
	}
	cfg, err := config.Parse(workspace.ServiceConfig)
	if err != nil {
		return model.Plan{}, model.Spec{}, config.Service{}, validation.Report{}, "", &UserError{Message: err.Error(), Status: 422}
	}
	plan, err := decodePlan(workspace.Plan)
	if err != nil {
		return model.Plan{}, model.Spec{}, config.Service{}, validation.Report{}, "", &UserError{Message: err.Error(), Status: 422}
	}
	digest, _, err := approval.PlanDigest(plan)
	if err != nil {
		return model.Plan{}, model.Spec{}, config.Service{}, validation.Report{}, "", err
	}
	return plan, spec, cfg, validation.Validate(plan, spec, cfg), digest, nil
}

func decodePlan(data []byte) (model.Plan, error) {
	var plan model.Plan
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&plan); err != nil {
		return model.Plan{}, fmt.Errorf("decode plan: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return model.Plan{}, errors.New("plan contains trailing JSON data")
	}
	normalizePlanCollections(&plan)
	return plan, nil
}

func normalizePlanCollections(plan *model.Plan) {
	if plan.Resources == nil {
		plan.Resources = []model.Resource{}
	}
	if plan.Operations == nil {
		plan.Operations = []model.Operation{}
	}
}

func hasPlanDraft(plan model.Plan) bool {
	return len(plan.Resources) > 0 || len(plan.Operations) > 0
}
