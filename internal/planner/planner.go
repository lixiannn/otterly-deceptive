package planner

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/model"
	"github.com/lixiannn/otterly-deceptive/internal/routes"
	"github.com/lixiannn/otterly-deceptive/internal/validation"
)

type Usage struct {
	PromptTokens     int      `json:"prompt_tokens"`
	CompletionTokens int      `json:"completion_tokens"`
	TotalTokens      int      `json:"total_tokens"`
	CostUSD          *float64 `json:"cost_usd,omitempty"`
}

type AttemptOutcome string

const (
	OutcomeSuccess          AttemptOutcome = "success"
	OutcomeProviderFailure  AttemptOutcome = "provider_failure"
	OutcomeMalformedOutput  AttemptOutcome = "malformed_output"
	OutcomeSemanticFailure  AttemptOutcome = "semantic_failure"
	OutcomeCompilerDefect   AttemptOutcome = "compiler_defect"
	OutcomeSafetyRejection  AttemptOutcome = "safety_rejection"
	OutcomeQualityShortfall AttemptOutcome = "quality_shortfall"
	OutcomeBudgetExhausted  AttemptOutcome = "budget_exhausted"
)

type AttemptTelemetry struct {
	Number               int            `json:"number"`
	Phase                string         `json:"phase"`
	Outcome              AttemptOutcome `json:"outcome"`
	LatencyMilliseconds  int64          `json:"latency_ms"`
	HTTPStatus           int            `json:"http_status,omitempty"`
	ProviderRequestID    string         `json:"provider_request_id,omitempty"`
	FinishReason         string         `json:"finish_reason,omitempty"`
	ResponseFormat       string         `json:"response_format"`
	Usage                Usage          `json:"usage"`
	CostSource           string         `json:"cost_source,omitempty"`
	RequestBytes         int            `json:"request_bytes"`
	Error                string         `json:"error,omitempty"`
	ValidationCodes      []string       `json:"validation_codes,omitempty"`
	ValidationCategories []string       `json:"validation_categories,omitempty"`
	CorrectedCount       int            `json:"corrected_count,omitempty"`
	IntroducedCount      int            `json:"introduced_count,omitempty"`
}

type FindingReference struct {
	Code string `json:"code"`
	Path string `json:"path"`
}

type GenerationTelemetry struct {
	Outcome              AttemptOutcome     `json:"outcome"`
	DurationMilliseconds int64              `json:"duration_ms"`
	Attempts             []AttemptTelemetry `json:"attempts,omitempty"`
	CorrectedFindings    []FindingReference `json:"corrected_findings,omitempty"`
	IntroducedFindings   []FindingReference `json:"introduced_findings,omitempty"`
}

type Result struct {
	Plan      model.Plan
	Report    validation.Report
	Usage     Usage
	Model     string
	Attempts  int
	Telemetry GenerationTelemetry
}

type PlanValidator func(model.Plan) validation.Report

type Client struct {
	Config Config
	HTTP   *http.Client
}

type repairInput struct {
	Plan     model.Plan
	Findings []CompileIssue
}

type GenerationError struct {
	Outcome AttemptOutcome
	Message string
}

func (e *GenerationError) Error() string { return e.Message }

func (c *Client) Generate(ctx context.Context, spec model.Spec) (Result, error) {
	planning := PlanningContext{DecoyCoveragePercent: 100, AnchorStrategy: "all"}
	return c.GenerateValidatedWithContext(ctx, spec, planning, nil)
}

func (c *Client) GenerateValidated(ctx context.Context, spec model.Spec, validate PlanValidator) (Result, error) {
	planning := PlanningContext{DecoyCoveragePercent: 25, AnchorStrategy: "all"}
	return c.GenerateValidatedWithContext(ctx, spec, planning, validate)
}

func (c *Client) GenerateValidatedWithContext(ctx context.Context, spec model.Spec, planning PlanningContext, validate PlanValidator) (Result, error) {
	return c.generateValidatedWithContext(ctx, spec, planning, validate, nil)
}

func (c *Client) RepairValidatedWithContext(ctx context.Context, spec model.Spec, planning PlanningContext, plan model.Plan, report validation.Report, validate PlanValidator) (Result, error) {
	return c.generateValidatedWithContext(ctx, spec, planning, validate, &repairInput{
		Plan:     plan,
		Findings: validationIssues(report),
	})
}

func (c *Client) generateValidatedWithContext(ctx context.Context, spec model.Spec, planning PlanningContext, validate PlanValidator, repair *repairInput) (Result, error) {
	if c.HTTP == nil {
		c.HTTP = &http.Client{}
	}
	if planning.AnchorStrategy == "" {
		planning.AnchorStrategy = "all"
	}
	noValidation := validate == nil
	if noValidation {
		validate = func(model.Plan) validation.Report {
			return validation.Report{Valid: true, HardValid: true, QualityValid: true}
		}
	}
	run := generationRun{
		client: c, context: ctx, started: time.Now(),
		result: Result{Telemetry: GenerationTelemetry{Outcome: OutcomeSuccess}},
	}
	eligible := selectReferenceOperations(spec, planning)
	planning.EligibleAnchorIDs = planning.EligibleAnchorIDs[:0]
	for _, operation := range eligible {
		planning.EligibleAnchorIDs = append(planning.EligibleAnchorIDs, operation.ID)
	}
	if planning.RequiredDecoyCount <= 0 {
		coverage := planning.DecoyCoveragePercent
		if coverage <= 0 {
			coverage = 25
		}
		planning.RequiredDecoyCount = requiredDecoyCount(len(spec.Operations), coverage)
	}
	run.minimumOperations = planning.RequiredDecoyCount
	selected := eligible
	offered := map[string]bool{}
	for _, operation := range selected {
		offered[operation.ID] = true
	}
	compiler := Compiler{Spec: spec, Planning: planning, Complexity: c.Config.Complexity, ReferenceOperationIDs: offered}
	maxRepairAttempts := c.Config.MaxRetries
	if maxRepairAttempts < 0 {
		maxRepairAttempts = 0
	}
	if maxRepairAttempts > 3 {
		maxRepairAttempts = 3
	}
	feedback := []CompileIssue{}
	if repair != nil {
		feedback = append(feedback, repair.Findings...)
	}
	lastOutcome := OutcomeSemanticFailure
	lastError := ""
	for attempt := 0; attempt <= maxRepairAttempts; attempt++ {
		phase := "generate"
		if repair != nil || attempt > 0 {
			phase = "repair"
		}
		var messages []any
		if repair != nil {
			messages = buildRepairMessages(spec, planning, selected, repair.Plan, feedback)
		} else {
			messages = buildMessages(spec, planning, selected, feedback)
		}
		response, diagnostics := run.request(attempt+1, phase, messages)
		record := diagnostics.record
		run.recordUsage(diagnostics.usage)
		record.CostSource = diagnostics.costSource
		if response.err != nil {
			record.Outcome = response.outcome
			record.Error = sanitizeDiagnostic(response.err.Error())
			lastOutcome = response.outcome
			lastError = record.Error
			run.telemetry.Attempts = append(run.telemetry.Attempts, record)
			if run.context.Err() != nil {
				run.telemetry.Outcome = OutcomeBudgetExhausted
				return run.finish(emptyPlan(c.Config.Complexity), &GenerationError{Outcome: OutcomeBudgetExhausted, Message: "generation time budget exhausted"})
			}
			if attempt < maxRepairAttempts {
				if response.outcome == OutcomeMalformedOutput {
					feedback = []CompileIssue{{Code: "malformed_output", Path: "response", Message: response.err.Error()}}
				} else {
					feedback = nil
				}
				continue
			}
			run.telemetry.Outcome = lastOutcome
			return run.finish(emptyPlan(c.Config.Complexity), generationFailure(lastOutcome, lastError, len(run.telemetry.Attempts)))
		}
		run.model = diagnostics.model
		intent := response.intent.clone()
		intent.normalizeIntentKeys()
		candidate, issues := compiler.Compile(intent)
		if len(issues) > 0 {
			record.Outcome = OutcomeSemanticFailure
			record.ValidationCodes = compileIssueCodes(issues)
			record.ValidationCategories = []string{"compatibility"}
			record.Error = compileIssueSummary(issues)
			run.telemetry.Attempts = append(run.telemetry.Attempts, record)
			lastOutcome = OutcomeSemanticFailure
			lastError = record.Error
			if attempt < maxRepairAttempts {
				feedback = issues
				continue
			}
			run.telemetry.Outcome = lastOutcome
			return run.finish(candidate.Plan, generationFailure(lastOutcome, lastError, len(run.telemetry.Attempts)))
		}
		report := validate(candidate.Plan)
		if report.HardValid {
			record.Outcome = OutcomeSuccess
			record.ValidationCodes = findingCodes(report, false)
			if !report.QualityValid {
				record.Outcome = OutcomeQualityShortfall
				record.ValidationCategories = findingCategories(report, "quality")
			}
			run.telemetry.Attempts = append(run.telemetry.Attempts, record)
			run.result.Report = report
			run.telemetry.Outcome = record.Outcome
			return run.finish(candidate.Plan, nil)
		}
		outcome := OutcomeSemanticFailure
		if hasSafetyFinding(report) {
			outcome = OutcomeSafetyRejection
		} else if !hasModelOwnedHardFinding(report) {
			outcome = OutcomeCompilerDefect
		}
		record.Outcome = outcome
		record.ValidationCodes = findingCodes(report, true)
		record.ValidationCategories = findingCategories(report, "hard")
		record.Error = hardFindingSummary(report)
		run.telemetry.Attempts = append(run.telemetry.Attempts, record)
		run.result.Report = report
		lastOutcome = outcome
		lastError = record.Error
		if outcome == OutcomeCompilerDefect {
			run.telemetry.Outcome = outcome
			return run.finish(candidate.Plan, generationFailure(outcome, lastError, len(run.telemetry.Attempts)))
		}
		if attempt < maxRepairAttempts {
			feedback = validationIssues(report)
			continue
		}
		run.telemetry.Outcome = lastOutcome
		return run.finish(candidate.Plan, generationFailure(lastOutcome, lastError, len(run.telemetry.Attempts)))
	}
	run.telemetry.Outcome = lastOutcome
	return run.finish(emptyPlan(c.Config.Complexity), generationFailure(lastOutcome, lastError, len(run.telemetry.Attempts)))
}

type generationRun struct {
	client            *Client
	context           context.Context
	started           time.Time
	usage             Usage
	costUSD           float64
	costKnown         bool
	telemetry         GenerationTelemetry
	result            Result
	model             string
	minimumOperations int
}

func (r *generationRun) finish(plan model.Plan, err error) (Result, error) {
	r.telemetry.DurationMilliseconds = time.Since(r.started).Milliseconds()
	r.result.Plan = plan
	r.result.Usage = r.usage
	if r.costKnown {
		cost := r.costUSD
		r.result.Usage.CostUSD = &cost
	}
	r.result.Attempts = len(r.telemetry.Attempts)
	r.result.Model = r.model
	r.result.Telemetry = r.telemetry
	return r.result, err
}

func (r *generationRun) recordUsage(usage Usage) {
	r.usage.PromptTokens += usage.PromptTokens
	r.usage.CompletionTokens += usage.CompletionTokens
	r.usage.TotalTokens += usage.TotalTokens
	if usage.CostUSD != nil {
		r.costUSD += *usage.CostUSD
		r.costKnown = true
	}
}

func emptyPlan(complexity string) model.Plan {
	if complexity == "" {
		complexity = "coherent"
	}
	return model.Plan{Version: model.PlanVersion, Complexity: complexity}
}

func generationFailure(outcome AttemptOutcome, detail string, attempts int) error {
	message := fmt.Sprintf("planner failed after %d attempt(s): %s", attempts, outcome)
	if detail != "" {
		message += ": " + detail
	}
	return &GenerationError{Outcome: outcome, Message: message}
}

func (o AttemptOutcome) String() string { return string(o) }

func validationIssues(report validation.Report) []CompileIssue {
	out := make([]CompileIssue, 0)
	for _, finding := range report.Findings {
		if finding.Severity != "hard" {
			continue
		}
		out = append(out, CompileIssue{Code: finding.Code, Path: finding.Path, Message: finding.Message})
	}
	return out
}

func compileIssueCodes(issues []CompileIssue) []string {
	out := make([]string, 0, len(issues))
	for _, issue := range issues {
		out = append(out, issue.Code)
	}
	return uniqueStrings(out)
}

func compileIssueSummary(issues []CompileIssue) string {
	parts := make([]string, 0, len(issues))
	for _, issue := range issues {
		parts = append(parts, issue.Path+": "+issue.Message)
	}
	return strings.Join(parts, "; ")
}

func findingCodes(report validation.Report, hardOnly bool) []string {
	out := make([]string, 0)
	for _, finding := range report.Findings {
		if hardOnly && finding.Severity != "hard" {
			continue
		}
		out = append(out, finding.Code)
	}
	return uniqueStrings(out)
}

func findingCategories(report validation.Report, severity string) []string {
	out := make([]string, 0)
	for _, finding := range report.Findings {
		if finding.Severity == severity {
			out = append(out, finding.Category)
		}
	}
	return uniqueStrings(out)
}

func hardFindingSummary(report validation.Report) string {
	parts := make([]string, 0)
	for _, finding := range report.Findings {
		if finding.Severity == "hard" {
			parts = append(parts, finding.Path+": "+finding.Message)
		}
	}
	return strings.Join(parts, "; ")
}

func hasSafetyFinding(report validation.Report) bool {
	for _, finding := range report.Findings {
		if finding.Severity == "hard" && finding.Category == "safety" {
			return true
		}
	}
	return false
}

func hasModelOwnedHardFinding(report validation.Report) bool {
	for _, finding := range report.Findings {
		if finding.Severity != "hard" {
			continue
		}
		if finding.Component != "" || strings.HasPrefix(finding.Path, "operations[") || strings.HasPrefix(finding.Path, "resources[") {
			return true
		}
	}
	return false
}

func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out
}

func routeCollides(method string, template routes.Template, occupied []collisionRoute) bool {
	for _, route := range occupied {
		if routes.MethodsOverlap(method, route.method) && routes.Ambiguous(template, route.template) {
			return true
		}
	}
	return false
}

func collisionPathSuffix(action string, attempt int) string {
	base := "records"
	switch action {
	case "browse", "list":
		base = "catalog"
	case "create":
		base = "entries"
	case "update":
		base = "changes"
	case "delete":
		base = "archive"
	case "progress", "action":
		base = "steps"
	case "lookup":
		base = "lookups"
	case "export", "download":
		base = "exports"
	}
	if attempt == 0 {
		return base
	}
	return base + "-" + strconv.Itoa(attempt+1)
}
