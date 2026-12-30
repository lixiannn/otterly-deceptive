package management

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/approval"
	"github.com/lixiannn/otterly-deceptive/internal/planner"
	"github.com/lixiannn/otterly-deceptive/internal/validation"
)

const managementOpenAPI = `{
  "openapi": "3.0.3",
  "info": {"title": "Northstar Order Operations", "version": "2026.12"},
  "paths": {
    "/orders": {"post": {"operationId": "createOrder"}},
    "/orders/{orderId}": {"get": {"operationId": "getOrder"}}
  }
}`

const managementServiceConfig = `{
  "version": 2,
  "mode": "deceive",
  "origin": "http://orders-origin:3000",
  "session_key_env": "OTTERLY_SESSION_KEY",
  "canary_key_env": "OTTERLY_CANARY_KEY",
  "discovery": {"enabled": true, "path": "/discovery"},
  "telemetry": {"audit_path": "/var/log/otterly/northstar/audit.jsonl", "alert_path": "/var/log/otterly/northstar/alerts.jsonl", "dashboard_source": "northstar"},
  "planning": {"allowed_data_domains": ["northstar.acme.internal"], "allowed_hosts": ["metadata.northstar.acme.internal"]}
}`

const managementPlannerConfig = `{
  "provider": "openai-compatible",
  "base_url": "http://127.0.0.1:11434/v1",
  "model": "local-model",
  "api_key_env": "PLANNER_TEST_KEY",
  "max_output_tokens": 4096,
  "timeout": "30s",
  "max_retries": 0
}`

const managementPlan = `{
  "version": "2",
  "complexity": "coherent",
  "summary": "Northstar order operations",
  "application": {
    "locale": "en-GB",
    "timezone": "Europe/London",
    "currency": "GBP",
    "data_domains": ["northstar.acme.internal"],
    "allowed_hosts": ["metadata.northstar.acme.internal"],
    "collection": {"items_field": "items", "total_field": "total", "has_more_field": "has_more"},
    "errors": {"style": "nested"}
  },
  "resources": [{
    "id": "orders",
    "name": "Order",
    "plural": "Orders",
    "id_prefix": "ord_",
    "schema": {
      "type": "object",
      "required": ["id", "status", "amount"],
      "additionalProperties": false,
      "properties": {
        "id": {"type": "string"},
        "status": {"type": "string", "enum": ["queued", "ready", "dispatched"]},
        "amount": {"type": "integer", "minimum": 0}
      }
    },
    "fixtures": [
      {"id": "ord_94a1", "status": "queued", "amount": 4100},
      {"id": "ord_94a2", "status": "ready", "amount": 5200}
    ]
  }],
  "operations": [
    {"id": "orders_shadow_get", "kind": "genuine_shadow", "method": "GET", "path": "/orders/{orderId}", "resource": "orders", "action": "get"},
    {"id": "orders_reconciliation", "kind": "decoy", "method": "GET", "path": "/internal/orders/reconciliation", "anchor_operation_id": "getOrder", "resource": "orders", "action": "list", "public_summary": "List reconciliation batches", "description": "List reconciliation batches", "rationale": "Related order operations"},
    {"id": "orders_audit", "kind": "decoy", "method": "GET", "path": "/internal/audit/orders", "anchor_operation_id": "getOrder", "resource": "orders", "action": "list", "public_summary": "List order audit records", "description": "List order audit records", "rationale": "Related order operations"}
  ]
}`

const managementIntent = `{
  "summary": "Order support records",
  "entities": [{
    "key": "orders",
    "label": "Order Record",
    "fields": [
      {"key": "queue", "required": true, "example": "North desk"},
      {"key": "amount", "example": 4100}
    ]
  }],
  "operations": [{
    "source_operation_id": "createOrder",
    "behavior": "retrieve",
    "entity": "orders",
    "purpose": "Review an order record"
  }]
}`

func fixtureFile(t *testing.T, name string) []byte {
	t.Helper()
	switch name {
	case "openapi.yaml":
		return []byte(managementOpenAPI)
	case "service.json":
		return []byte(managementServiceConfig)
	case "planner.example.json":
		return []byte(managementPlannerConfig)
	case "plan.json":
		return []byte(managementPlan)
	default:
		t.Fatalf("unknown fixture %q", name)
		return nil
	}
}

func testService(t *testing.T) *Service {
	t.Helper()
	service, err := NewService(t.TempDir(), t.TempDir(), func(name string) string {
		if name == "PLANNER_TEST_KEY" {
			return "management-test-secret"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Close)
	return service
}

func waitForJob(t *testing.T, service *Service, workspaceID, jobID string) GenerationJob {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		job, err := service.GetJob(workspaceID, jobID)
		if err != nil {
			t.Fatal(err)
		}
		if job.Status == "succeeded" || job.Status == "failed" || job.Status == "stale" {
			return job
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("job %s did not finish before the deadline", jobID)
	return GenerationJob{}
}

func reloadService(t *testing.T, service *Service) *Service {
	t.Helper()
	root := service.store.root
	telemetryRoot := service.telemetry.root
	getenv := service.getenv
	service.Close()
	reloaded, err := NewService(root, telemetryRoot, getenv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reloaded.Close)
	return reloaded
}

func prepareWorkspace(t *testing.T, service *Service) (Workspace, string) {
	t.Helper()
	workspace, err := service.CreateWorkspace("Orders")
	if err != nil {
		t.Fatal(err)
	}
	workspace, err = service.UploadOpenAPI(workspace.ID, workspace.Revision, "openapi.yaml", fixtureFile(t, "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	workspace, err = service.UpdateServiceConfig(workspace.ID, workspace.Revision, fixtureFile(t, "service.json"))
	if err != nil {
		t.Fatal(err)
	}
	workspace, err = service.UpdatePlannerConfig(workspace.ID, workspace.Revision, fixtureFile(t, "planner.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	workspace, err = service.UpdatePlan(workspace.ID, workspace.Revision, fixtureFile(t, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	report, err := service.Validate(workspace.ID)
	if err != nil || !report.Valid {
		t.Fatalf("Validate() report=%+v err=%v", report, err)
	}
	view, err := service.GetWorkspace(workspace.ID)
	if err != nil || view.Validation == nil {
		t.Fatalf("GetWorkspace() err=%v validation=%+v", err, view.Validation)
	}
	return workspace, view.Validation.PlanSHA256
}

func TestApprovalCreatesVerifiedImmutableBundleAndRejectsStaleWrites(t *testing.T) {
	service := testService(t)
	workspace, digest := prepareWorkspace(t, service)
	if _, err := service.UpdatePlan(workspace.ID, workspace.Revision+1, []byte(`{"version":"1","summary":"bad","resources":[],"operations":[]}`)); err != ErrConflict {
		t.Fatalf("stale update error = %v, want conflict", err)
	}
	current, _ := service.GetWorkspace(workspace.ID)
	bundle, updated, err := service.Approve(current.ID, current.Revision, "reviewer", digest, false)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.PlanSHA256 != digest || updated.Revision != current.Revision+1 {
		t.Fatalf("approval result bundle=%+v revision=%d", bundle, updated.Revision)
	}
	if bundle.PlanVersion != "2" || len(updated.Bundles) != 1 || updated.Bundles[0].PlanVersion != "2" {
		t.Fatalf("approved bundle plan version was not recorded: bundle=%+v updated=%+v", bundle, updated.Bundles)
	}
	dir := filepath.Join(service.store.root, "bundles", bundle.ID)
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if _, _, err := approval.Verify(read("plan.json"), read("config.json"), read("discovery.json"), read("activation.json")); err != nil {
		t.Fatalf("approved bundle failed verification: %v", err)
	}
	if _, _, err := service.Approve(current.ID, current.Revision, "second", strings.Repeat("0", 64), false); err == nil {
		t.Fatal("approval accepted a mismatched reviewed digest")
	}
}

func TestApprovalRequiresAcknowledgementForQualityWarnings(t *testing.T) {
	service := testService(t)
	workspace, err := service.CreateWorkspace("Orders")
	if err != nil {
		t.Fatal(err)
	}
	workspace, err = service.UploadOpenAPI(workspace.ID, workspace.Revision, "openapi.yaml", fixtureFile(t, "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	workspace, err = service.UpdateServiceConfig(workspace.ID, workspace.Revision, fixtureFile(t, "service.json"))
	if err != nil {
		t.Fatal(err)
	}
	qualityPlan := strings.Replace(managementPlan, "List reconciliation batches", "Decoy reconciliation batches", 1)
	workspace, err = service.UpdatePlan(workspace.ID, workspace.Revision, []byte(qualityPlan))
	if err != nil {
		t.Fatal(err)
	}
	report, err := service.Validate(workspace.ID)
	if err != nil || !report.HardValid || report.QualityValid {
		t.Fatalf("quality report = %+v err=%v", report, err)
	}
	view, _ := service.GetWorkspace(workspace.ID)
	if _, _, err := service.Approve(view.ID, view.Revision, "reviewer", view.Validation.PlanSHA256, false); err == nil {
		t.Fatal("approval accepted quality warnings without acknowledgement")
	}
	if _, _, err := service.Approve(view.ID, view.Revision, "reviewer", view.Validation.PlanSHA256, true); err != nil {
		t.Fatalf("acknowledged quality warnings were rejected: %v", err)
	}
}

func TestWorkspaceSummariesTrackCountsAndPlanState(t *testing.T) {
	service := testService(t)
	workspace, err := service.CreateWorkspace("Orders")
	if err != nil {
		t.Fatal(err)
	}
	summary := summaryFor(t, service, workspace.ID)
	if summary.PlanState != "none" || summary.GenuineOperationCount != 0 || summary.ProposedDecoyCount != 0 || summary.Origin != "" {
		t.Fatalf("new workspace summary = %+v", summary)
	}

	workspace, err = service.UploadOpenAPI(workspace.ID, workspace.Revision, "openapi.yaml", fixtureFile(t, "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	workspace, err = service.UpdateServiceConfig(workspace.ID, workspace.Revision, fixtureFile(t, "service.json"))
	if err != nil {
		t.Fatal(err)
	}
	workspace, err = service.UpdatePlannerConfig(workspace.ID, workspace.Revision, fixtureFile(t, "planner.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	summary = summaryFor(t, service, workspace.ID)
	if summary.Origin != "http://orders-origin:3000" || summary.GenuineOperationCount != workspace.OpenAPI.OperationCount {
		t.Fatalf("configured workspace summary = %+v, openapi=%+v", summary, workspace.OpenAPI)
	}

	workspace, err = service.UpdatePlan(workspace.ID, workspace.Revision, []byte(`{"version":"2","summary":"invalid","resources":[],"operations":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := summaryFor(t, service, workspace.ID).PlanState; got != "draft" {
		t.Fatalf("plan state after draft save = %q, want draft", got)
	}
	report, err := service.Validate(workspace.ID)
	if err != nil || report.Valid {
		t.Fatalf("Validate() report=%+v err=%v, want invalid", report, err)
	}
	if got := summaryFor(t, service, workspace.ID).PlanState; got != "invalid" {
		t.Fatalf("plan state after invalid validation = %q, want invalid", got)
	}

	workspace, err = service.UpdatePlan(workspace.ID, workspace.Revision, fixtureFile(t, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	summary = summaryFor(t, service, workspace.ID)
	if summary.PlanState != "draft" || summary.ProposedDecoyCount != 2 {
		t.Fatalf("reviewed draft summary = %+v", summary)
	}
	report, err = service.Validate(workspace.ID)
	if err != nil || !report.Valid {
		t.Fatalf("Validate() report=%+v err=%v, want valid", report, err)
	}
	summary = summaryFor(t, service, workspace.ID)
	if summary.PlanState != "validated" {
		t.Fatalf("plan state after valid validation = %q, want validated", summary.PlanState)
	}

	view, err := service.GetWorkspace(workspace.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.Approve(view.ID, view.Revision, "reviewer", view.Validation.PlanSHA256, false); err != nil {
		t.Fatal(err)
	}
	summary = summaryFor(t, service, workspace.ID)
	if summary.PlanState != "approved" || summary.ProposedDecoyCount != 2 {
		t.Fatalf("approved summary = %+v", summary)
	}
}

func summaryFor(t *testing.T, service *Service, workspaceID string) WorkspaceSummary {
	t.Helper()
	for _, summary := range service.ListWorkspaces() {
		if summary.ID == workspaceID {
			return summary
		}
	}
	t.Fatalf("workspace %s was not listed", workspaceID)
	return WorkspaceSummary{}
}

func TestHTTPDownloadContainsBundleAndSafeInstructions(t *testing.T) {
	service := testService(t)
	workspace, digest := prepareWorkspace(t, service)
	current, _ := service.GetWorkspace(workspace.ID)
	bundle, _, err := service.Approve(current.ID, current.Revision, "reviewer", digest, false)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHTTPHandler(service, HTTPOptions{})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/workspaces/"+workspace.ID+"/bundles/"+bundle.ID+"/download", nil)
	request.Host = "127.0.0.1:8081"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("download status=%d headers=%v", response.Code, response.Header())
	}
	archive, err := zip.NewReader(bytes.NewReader(response.Body.Bytes()), int64(response.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, file := range archive.File {
		names[file.Name] = true
		if file.Name == "DEPLOYMENT.md" {
			reader, _ := file.Open()
			data, _ := io.ReadAll(reader)
			reader.Close()
			text := string(data)
			if strings.Contains(text, "demo-only") || strings.Contains(text, "management-test-secret") {
				t.Fatal("deployment instructions leaked a secret value")
			}
			if !strings.Contains(text, "OTTERLY_SESSION_KEY") {
				t.Fatal("deployment instructions omitted secret environment references")
			}
			buildStep := strings.Index(text, `make image BUNDLE_DIR="$PWD/approved-bundle/bundle"`)
			runStep := strings.Index(text, "docker run --rm --read-only")
			if buildStep < 0 || runStep < 0 || buildStep > runStep {
				t.Fatal("deployment instructions must build the runtime image before running it")
			}
			if !strings.Contains(text, `openssl rand -base64 32`) {
				t.Fatal("deployment instructions omitted signing-key generation")
			}
			if !strings.Contains(text, "does not contain or start the origin application") {
				t.Fatal("deployment instructions did not distinguish the runtime image from the origin application")
			}
			if !strings.Contains(text, "--add-host=host.docker.internal:host-gateway") {
				t.Fatal("deployment instructions did not configure the Docker host gateway")
			}
			if strings.Contains(text, "--network host") {
				t.Fatal("deployment instructions still recommend host networking")
			}
			if !strings.Contains(text, "dashboard source `northstar`") || !strings.Contains(text, "otterly-telemetry") {
				t.Fatal("deployment instructions did not describe dashboard telemetry delivery")
			}
		}
	}
	for _, name := range []string{"bundle/plan.json", "bundle/config.json", "bundle/discovery.json", "bundle/activation.json", "DEPLOYMENT.md"} {
		if !names[name] {
			t.Fatalf("archive is missing %s", name)
		}
	}
}

func TestHTTPRejectsCrossOriginAndRequiresRevision(t *testing.T) {
	service := testService(t)
	workspace, _ := service.CreateWorkspace("Test")
	handler := NewHTTPHandler(service, HTTPOptions{})
	body, _ := json.Marshal(map[string]string{"name": "Updated"})
	request := httptest.NewRequest(http.MethodPut, "/api/v1/workspaces/"+workspace.ID+"/service-config", bytes.NewReader(body))
	request.Host = "localhost:8081"
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://evil.invalid")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("cross-origin mutation status = %d", response.Code)
	}
	request = httptest.NewRequest(http.MethodPut, "/api/v1/workspaces/"+workspace.ID+"/service-config", bytes.NewReader(body))
	request.Host = "localhost:8081"
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity && response.Code != http.StatusPreconditionRequired {
		t.Fatalf("missing revision status = %d", response.Code)
	}
}

func TestTelemetryFiltersAndSkipsMalformedLines(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "orders-prod"), 0o750); err != nil {
		t.Fatal(err)
	}
	alerts := strings.Join([]string{
		`{"id":"one","timestamp":"2026-01-01T00:00:00Z","severity":"high","evidence":[{"source":"canary"}],"operation_id":"op"}`,
		`not-json`,
		`{"id":"two","timestamp":"2026-01-02T00:00:00Z","severity":"low","evidence":[{"source":"ip"}],"operation_id":"op2"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(root, "orders-prod", "alerts.jsonl"), []byte(alerts), 0o600); err != nil {
		t.Fatal(err)
	}
	reader := &TelemetryReader{root: root}
	result := reader.Alerts(TelemetryQuery{Source: "orders-prod", Severity: "high", EvidenceSource: "canary"})
	if len(result.Items) != 1 || result.Items[0].ID != "one" || result.Skipped != 1 {
		t.Fatalf("filtered alerts = %+v", result)
	}
	if _, err := os.Stat(filepath.Join(root, "orders-prod", "audit.jsonl")); !os.IsNotExist(err) {
		t.Fatal("test setup unexpectedly created audit log")
	}
}

func TestTelemetrySearchAppliesToAlertsAndAudit(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "orders-prod"), 0o750); err != nil {
		t.Fatal(err)
	}
	alerts := strings.Join([]string{
		`{"id":"export-alert","timestamp":"2026-01-01T00:00:00Z","severity":"high","operation_id":"exportOrders","evidence":[{"source":"canary"}],"reasons":["credential replay"]}`,
		`{"id":"read-alert","timestamp":"2026-01-02T00:00:00Z","severity":"low","operation_id":"listOrders","evidence":[{"source":"ip"}],"reasons":["repeated reads"]}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(root, "orders-prod", "alerts.jsonl"), []byte(alerts), 0o600); err != nil {
		t.Fatal(err)
	}
	audit := strings.Join([]string{
		`{"timestamp":"2026-01-01T00:00:00Z","request_id":"one","method":"POST","route":"/orders/export","decision":"shadow","source":"orders-prod"}`,
		`{"timestamp":"2026-01-02T00:00:00Z","request_id":"two","method":"GET","route":"/orders","decision":"origin","source":"orders-prod"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(root, "orders-prod", "audit.jsonl"), []byte(audit), 0o600); err != nil {
		t.Fatal(err)
	}

	reader := &TelemetryReader{root: root}
	alertResult := reader.Alerts(TelemetryQuery{Search: "EXPORTORDERS"})
	if len(alertResult.Items) != 1 || alertResult.Items[0].ID != "export-alert" {
		t.Fatalf("searched alerts = %+v", alertResult)
	}
	auditResult := reader.Audit(TelemetryQuery{Search: "export"})
	if len(auditResult.Items) != 1 || auditResult.Items[0].RequestID != "one" {
		t.Fatalf("searched audit = %+v", auditResult)
	}
}

func TestTelemetryReaderDistinguishesEvidenceStagesAndCredentialMetadata(t *testing.T) {
	root := t.TempDir()
	sourceDir := filepath.Join(root, "orders-prod")
	if err := os.MkdirAll(sourceDir, 0o750); err != nil {
		t.Fatal(err)
	}
	alerts := `{"id":"stage-alert","timestamp":"2026-01-03T00:00:00Z","severity":"critical","operation_id":"orders_shadow_create","evidence":[{"source":"canary","exposures":3,"interactions":2,"confirmed":1,"distinct_operations":1,"distinct_related":1}],"reasons":["confirmed lure credential reuse"]}` + "\n"
	if err := os.WriteFile(filepath.Join(sourceDir, "alerts.jsonl"), []byte(alerts), 0o600); err != nil {
		t.Fatal(err)
	}
	audits := strings.Join([]string{
		`{"timestamp":"2026-01-01T00:00:00Z","request_id":"exposure","method":"GET","route":"/internal/reconciliation","operation_id":"orders_reconciliation","decoy_id":"orders_reconciliation","decision":"shadow","evidence_stage":"exposure","decoy_exposed":true,"meaningful_interaction":false,"confirmed_deception":false}`,
		`{"timestamp":"2026-01-02T00:00:00Z","request_id":"interaction","method":"POST","route":"/internal/reconciliation","operation_id":"orders_reconciliation","decoy_id":"orders_reconciliation","decision":"shadow","evidence_stage":"interaction","credential_purpose":"lure","credential_source":"orders_reconciliation","meaningful_interaction":true,"confirmed_deception":false}`,
		`{"timestamp":"2026-01-03T00:00:00Z","request_id":"confirmed","method":"POST","route":"/orders","operation_id":"orders_shadow_create","decision":"shadow","evidence_stage":"confirmed","canary_ids":["issuer-1"],"credential_purpose":"lure","credential_source":"orders_session_token","meaningful_interaction":true,"confirmed_deception":true}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(sourceDir, "audit.jsonl"), []byte(audits), 0o600); err != nil {
		t.Fatal(err)
	}

	reader := &TelemetryReader{root: root}
	result := reader.Audit(TelemetryQuery{Source: "orders-prod", EvidenceStage: "confirmed"})
	if len(result.Items) != 1 {
		t.Fatalf("confirmed audit query = %+v", result)
	}
	event := result.Items[0]
	if event.RequestID != "confirmed" || !event.ConfirmedDeception || event.CredentialSource != "orders_session_token" || len(event.CanaryIDs) != 1 || event.CanaryIDs[0] != "issuer-1" {
		t.Fatalf("confirmed credential metadata was lost: %+v", event)
	}
	search := reader.Audit(TelemetryQuery{Search: "orders_session_token"})
	if len(search.Items) != 1 || search.Items[0].RequestID != "confirmed" {
		t.Fatalf("credential source search = %+v", search)
	}
	alertResult := reader.Alerts(TelemetryQuery{Source: "orders-prod"})
	if len(alertResult.Items) != 1 || len(alertResult.Items[0].Evidence) != 1 {
		t.Fatalf("stage counts were not decoded: %+v", alertResult)
	}
	count := alertResult.Items[0].Evidence[0]
	if count.Exposures != 3 || count.Interactions != 2 || count.Confirmed != 1 {
		t.Fatalf("alert evidence stages were conflated: %+v", count)
	}
}

func TestManagementAuditIsNewestFirstSearchableAndPaginated(t *testing.T) {
	service := testService(t)
	for _, event := range []AuditEvent{
		{Timestamp: "2026-01-01T00:00:00Z", Action: "workspace.create", Outcome: "success", Detail: "alpha"},
		{Timestamp: "2026-01-02T00:00:00Z", Action: "plan.update", Outcome: "success", Detail: "beta"},
		{Timestamp: "2026-01-03T00:00:00Z", Action: "bundle.approve", Outcome: "success", Detail: "gamma"},
		{Timestamp: "2026-01-04T00:00:00Z", Action: "bundle.download", Outcome: "success", Detail: "delta"},
	} {
		service.store.appendAudit(event)
	}

	page := service.store.managementAudit(2, 1, "")
	if len(page) != 2 || page[0].Detail != "gamma" || page[1].Detail != "beta" {
		t.Fatalf("paginated audit = %+v", page)
	}
	searched := service.store.managementAudit(10, 0, "BETA")
	if len(searched) != 1 || searched[0].Action != "plan.update" {
		t.Fatalf("searched management audit = %+v", searched)
	}
}

func TestGenerationPersistsValidatedDraft(t *testing.T) {
	var attempts atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer management-test-secret" {
			t.Errorf("provider auth was not resolved from the environment")
		}
		content := managementIntent
		if attempts.Add(1) == 1 {
			content = `{"version":"2","complexity":"coherent","summary":"old grammar","resources":[],"operations":[]}`
		}
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"model": "test-model", "choices": []any{map[string]any{"message": map[string]any{"content": content}}},
			"usage": map[string]any{"prompt_tokens": 4, "completion_tokens": 8, "total_tokens": 12},
		})
	}))
	defer provider.Close()
	service := testService(t)
	workspace, _ := service.CreateWorkspace("Generated")
	workspace, _ = service.UploadOpenAPI(workspace.ID, workspace.Revision, "openapi.yaml", fixtureFile(t, "openapi.yaml"))
	workspace, _ = service.UpdateServiceConfig(workspace.ID, workspace.Revision, fixtureFile(t, "service.json"))
	plannerConfig := []byte(`{"provider":"openai-compatible","base_url":"` + provider.URL + `/v1","model":"requested","api_key_env":"PLANNER_TEST_KEY","max_retries":1}`)
	workspace, _ = service.UpdatePlannerConfig(workspace.ID, workspace.Revision, plannerConfig)
	service = reloadService(t, service)
	job, err := service.StartGeneration(workspace.ID)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		job, err = service.GetJob(workspace.ID, job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if job.Status == "succeeded" || job.Status == "failed" || job.Status == "stale" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if job.Status != "succeeded" || job.Validation == nil || !job.Validation.Valid {
		t.Fatalf("generation job = %+v", job)
	}
	if attempts.Load() != 2 {
		t.Fatalf("planner attempts = %d, want 2", attempts.Load())
	}
	view, _ := service.GetWorkspace(workspace.ID)
	var storedPlan struct {
		Operations []json.RawMessage `json:"operations"`
	}
	_ = json.Unmarshal(view.Plan, &storedPlan)
	if len(storedPlan.Operations) == 0 || view.Validation == nil || view.Validation.PlanSHA256 != job.PlanSHA256 {
		t.Fatalf("generated plan was not stored with validation: %+v", view)
	}
	stored, _ := os.ReadFile(filepath.Join(service.store.root, "workspaces", workspace.ID, "workspace.json"))
	if strings.Contains(string(stored), "management-test-secret") {
		t.Fatal("planner credential was persisted")
	}
}

func TestFailedGenerationPersistsEditableDraftWithFindings(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		content := `{
  "summary": "Order support records",
  "entities": [{"key":"orders","label":"Order Record","fields":[{"key":"reference","example":"Reference 42"}]}],
  "operations": [{"method":"GET","path":"/orders/{orderId}","entity":"orders","purpose":"Review a new order record"}]
}`
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"model": "test-model", "choices": []any{map[string]any{"message": map[string]any{"content": content}}},
			"usage": map[string]any{"prompt_tokens": 4, "completion_tokens": 8, "total_tokens": 12},
		})
	}))
	defer provider.Close()
	service := testService(t)
	workspace, _ := service.CreateWorkspace("Generated")
	workspace, _ = service.UploadOpenAPI(workspace.ID, workspace.Revision, "openapi.yaml", fixtureFile(t, "openapi.yaml"))
	workspace, _ = service.UpdateServiceConfig(workspace.ID, workspace.Revision, fixtureFile(t, "service.json"))
	plannerConfig := []byte(`{"provider":"openai-compatible","base_url":"` + provider.URL + `/v1","model":"requested","api_key_env":"PLANNER_TEST_KEY","max_retries":0}`)
	workspace, _ = service.UpdatePlannerConfig(workspace.ID, workspace.Revision, plannerConfig)
	beforeRevision := workspace.Revision

	job, err := service.StartGeneration(workspace.ID)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		job, err = service.GetJob(workspace.ID, job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if job.Status == "succeeded" || job.Status == "failed" || job.Status == "stale" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if job.Status != "failed" || job.PlanSHA256 == "" || job.Validation == nil || job.Validation.Valid {
		t.Fatalf("failed generation draft = %+v", job)
	}
	foundOverlap := false
	for _, finding := range job.Validation.Findings {
		if strings.Contains(finding.Message, "decoy overlaps genuine operation") {
			foundOverlap = true
		}
	}
	if !foundOverlap {
		t.Fatalf("failed draft findings did not identify the overlap: %+v", job.Validation.Findings)
	}
	view, err := service.GetWorkspace(workspace.ID)
	if err != nil {
		t.Fatal(err)
	}
	if view.Revision != beforeRevision+1 || view.Validation == nil || view.Validation.PlanSHA256 != job.PlanSHA256 {
		t.Fatalf("failed draft was not installed in the workspace: %+v", view)
	}
	var storedPlan struct {
		Operations []struct {
			Method string `json:"method"`
			Path   string `json:"path"`
		} `json:"operations"`
	}
	if err := json.Unmarshal(view.Plan, &storedPlan); err != nil {
		t.Fatal(err)
	}
	if len(storedPlan.Operations) != 1 || storedPlan.Operations[0].Method != "GET" || storedPlan.Operations[0].Path != "/orders/{orderId}" {
		t.Fatalf("returned operation was not preserved for editing: %+v", storedPlan.Operations)
	}
}

func TestRepairUsesPreservedDraftAndPersistsValidatedReplacement(t *testing.T) {
	var calls atomic.Int32
	repairPrompt := make(chan string, 1)
	provider := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		content := `{
  "summary": "Order support records",
  "entities": [{"key":"orders","label":"Order Record","fields":[{"key":"reference","example":"Reference 42"}]}],
  "operations": [{"method":"GET","path":"/orders/{orderId}","entity":"orders","purpose":"Review a new order record"}]
}`
		if calls.Add(1) > 1 {
			var payload struct {
				Messages []struct {
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(request.Body).Decode(&payload)
			if len(payload.Messages) > 1 {
				repairPrompt <- payload.Messages[1].Content
			}
			content = managementIntent
		}
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"model": "test-model", "choices": []any{map[string]any{"message": map[string]any{"content": content}}},
			"usage": map[string]any{"prompt_tokens": 4, "completion_tokens": 8, "total_tokens": 12},
		})
	}))
	defer provider.Close()
	service := testService(t)
	workspace, _ := service.CreateWorkspace("Repair")
	workspace, _ = service.UploadOpenAPI(workspace.ID, workspace.Revision, "openapi.yaml", fixtureFile(t, "openapi.yaml"))
	workspace, _ = service.UpdateServiceConfig(workspace.ID, workspace.Revision, fixtureFile(t, "service.json"))
	plannerConfig := []byte(`{"provider":"openai-compatible","base_url":"` + provider.URL + `/v1","model":"requested","api_key_env":"PLANNER_TEST_KEY","max_retries":0}`)
	workspace, _ = service.UpdatePlannerConfig(workspace.ID, workspace.Revision, plannerConfig)
	sourceJob, err := service.StartGeneration(workspace.ID)
	if err != nil {
		t.Fatal(err)
	}
	sourceJob = waitForJob(t, service, workspace.ID, sourceJob.ID)
	if sourceJob.Status != "failed" || sourceJob.PlanSHA256 == "" {
		t.Fatalf("source generation = %+v", sourceJob)
	}
	before, err := service.GetWorkspace(workspace.ID)
	if err != nil {
		t.Fatal(err)
	}

	repairJob, err := service.StartRepair(workspace.ID, sourceJob.ID)
	if err != nil {
		t.Fatal(err)
	}
	if repairJob.Kind != "repair" || repairJob.SourceJobID != sourceJob.ID {
		t.Fatalf("repair job metadata = %+v", repairJob)
	}
	repairJob = waitForJob(t, service, workspace.ID, repairJob.ID)
	if repairJob.Status != "succeeded" || repairJob.Validation == nil || !repairJob.Validation.Valid || repairJob.PlanSHA256 == sourceJob.PlanSHA256 {
		t.Fatalf("repair job = %+v", repairJob)
	}
	select {
	case prompt := <-repairPrompt:
		for _, expected := range []string{`"path": "/orders/{orderId}"`, "overlaps existing operation", "complete replacement design intent"} {
			if !strings.Contains(prompt, expected) {
				t.Fatalf("repair request is missing %q: %s", expected, prompt)
			}
		}
	case <-time.After(time.Second):
		t.Fatal("repair request was not captured")
	}
	after, err := service.GetWorkspace(workspace.ID)
	if err != nil {
		t.Fatal(err)
	}
	if string(after.Plan) == string(before.Plan) || after.Validation == nil || after.Validation.PlanSHA256 != repairJob.PlanSHA256 || !after.Validation.Report.Valid {
		t.Fatalf("repaired draft = %+v", after)
	}
	storedSource, _ := service.GetJob(workspace.ID, sourceJob.ID)
	if storedSource.Status != "failed" || storedSource.PlanSHA256 != sourceJob.PlanSHA256 {
		t.Fatalf("source job history changed: %+v", storedSource)
	}
}

func TestFailedRepairPreservesOriginalDraft(t *testing.T) {
	var calls atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		content := `{
  "summary": "Order support records",
  "entities": [{"key":"orders","label":"Order Record","fields":[{"key":"reference","example":"Reference 42"}]}],
  "operations": [{"method":"GET","path":"/orders/{orderId}","entity":"orders","purpose":"Review a new order record"}]
}`
		if calls.Add(1) > 1 {
			content = "not-json"
		}
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"model": "test-model", "choices": []any{map[string]any{"message": map[string]any{"content": content}}},
			"usage": map[string]any{"prompt_tokens": 4, "completion_tokens": 8, "total_tokens": 12},
		})
	}))
	defer provider.Close()
	service := testService(t)
	workspace, _ := service.CreateWorkspace("Repair")
	workspace, _ = service.UploadOpenAPI(workspace.ID, workspace.Revision, "openapi.yaml", fixtureFile(t, "openapi.yaml"))
	workspace, _ = service.UpdateServiceConfig(workspace.ID, workspace.Revision, fixtureFile(t, "service.json"))
	plannerConfig := []byte(`{"provider":"openai-compatible","base_url":"` + provider.URL + `/v1","model":"requested","api_key_env":"PLANNER_TEST_KEY","max_retries":0}`)
	workspace, _ = service.UpdatePlannerConfig(workspace.ID, workspace.Revision, plannerConfig)
	sourceJob, err := service.StartGeneration(workspace.ID)
	if err != nil {
		t.Fatal(err)
	}
	sourceJob = waitForJob(t, service, workspace.ID, sourceJob.ID)
	before, _ := service.GetWorkspace(workspace.ID)

	repairJob, err := service.StartRepair(workspace.ID, sourceJob.ID)
	if err != nil {
		t.Fatal(err)
	}
	repairJob = waitForJob(t, service, workspace.ID, repairJob.ID)
	if repairJob.Status != "failed" || repairJob.PlanSHA256 != sourceJob.PlanSHA256 || repairJob.Validation == nil || repairJob.Validation.Valid {
		t.Fatalf("failed repair job = %+v", repairJob)
	}
	after, _ := service.GetWorkspace(workspace.ID)
	if string(after.Plan) != string(before.Plan) || after.Validation == nil || after.Validation.PlanSHA256 != sourceJob.PlanSHA256 {
		t.Fatalf("failed repair changed the preserved draft: before=%+v after=%+v", before, after)
	}
}

func TestGenerationReportsMalformedProviderOutputAsFailure(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"model": "test-model", "choices": []any{map[string]any{"finish_reason": "stop", "message": map[string]any{"content": "not-json"}}},
			"usage": map[string]any{"prompt_tokens": 4, "completion_tokens": 8, "total_tokens": 12},
		})
	}))
	defer provider.Close()
	service := testService(t)
	workspace, _ := service.CreateWorkspace("Generated")
	workspace, _ = service.UploadOpenAPI(workspace.ID, workspace.Revision, "openapi.yaml", fixtureFile(t, "openapi.yaml"))
	workspace, _ = service.UpdateServiceConfig(workspace.ID, workspace.Revision, fixtureFile(t, "service.json"))
	plannerConfig := []byte(`{"provider":"openai-compatible","base_url":"` + provider.URL + `/v1","model":"requested","api_key_env":"PLANNER_TEST_KEY","max_retries":0}`)
	workspace, _ = service.UpdatePlannerConfig(workspace.ID, workspace.Revision, plannerConfig)
	job, err := service.StartGeneration(workspace.ID)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		job, err = service.GetJob(workspace.ID, job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if job.Status == "succeeded" || job.Status == "failed" || job.Status == "stale" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if job.Status != "failed" {
		t.Fatalf("generation job status = %q, want failed: %+v", job.Status, job)
	}
	if job.Telemetry == nil || job.Telemetry.Outcome != planner.OutcomeMalformedOutput || len(job.Telemetry.Attempts) != 1 || job.Telemetry.Attempts[0].Outcome != planner.OutcomeMalformedOutput {
		t.Fatalf("generation telemetry = %+v, want malformed-output classification", job.Telemetry)
	}
	if job.PlanSHA256 != "" {
		t.Fatalf("malformed generation unexpectedly persisted a plan: %+v", job)
	}
	view, err := service.GetWorkspace(workspace.ID)
	if err != nil {
		t.Fatal(err)
	}
	if string(view.Plan) != "" {
		t.Fatalf("malformed generation replaced the workspace plan: %+v", view)
	}
}

func TestStoreLoadMigratesLegacySucceededInvalidJob(t *testing.T) {
	root := t.TempDir()
	if _, err := NewStore(root); err != nil {
		t.Fatal(err)
	}
	jobDirectory := filepath.Join(root, "jobs")
	if err := os.MkdirAll(jobDirectory, 0o750); err != nil {
		t.Fatal(err)
	}
	legacy := GenerationJob{
		ID: "job-legacy", WorkspaceID: "workspace-1", Status: "succeeded", InputRevision: 4,
		PlanSHA256: strings.Repeat("a", 64),
		Validation: &validation.Report{Valid: false, Findings: []validation.Finding{{Path: "operations", Message: "plan has no operations"}}},
	}
	data, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jobDirectory, legacy.ID+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	job, ok := store.getJob(legacy.WorkspaceID, legacy.ID)
	if !ok {
		t.Fatal("migrated job was not loaded")
	}
	if job.Status != "failed" || !strings.Contains(job.Error, "operations: plan has no operations") {
		t.Fatalf("migrated job = %+v", job)
	}
}

func TestSanitizePlannerErrorExposesSafeResponseParsingDetails(t *testing.T) {
	if got := sanitizePlannerError(errors.New("planner failed after 3 attempt(s): planner returned invalid plan JSON: unexpected EOF")); !strings.Contains(got, "planner returned invalid plan JSON") {
		t.Fatalf("sanitizePlannerError() = %q", got)
	}
	if got := sanitizePlannerError(errors.New(`planner failed after 3 attempt(s): planner returned invalid application design JSON: json: unknown field "source_operation_id"`)); !strings.Contains(got, "invalid application design JSON") {
		t.Fatalf("sanitizePlannerError() did not expose semantic JSON parsing details: %q", got)
	}
	if got := sanitizePlannerError(errors.New("planner failed after 1 attempt(s): planner response was truncated because max_output_tokens=12000 was exhausted")); !strings.Contains(got, "planner response was truncated") {
		t.Fatalf("sanitizePlannerError() did not expose truncation: %q", got)
	}
	if got := sanitizePlannerError(&planner.GenerationError{Outcome: planner.OutcomeSemanticFailure, Message: `planner failed after 3 attempt(s): semantic_failure: operations[order_read].source_operation_id: source operation "missing" is not in the OpenAPI contract`}); !strings.Contains(got, "source operation") {
		t.Fatalf("sanitizePlannerError() did not expose semantic failure details: %q", got)
	}
	if got := sanitizePlannerError(errors.New("planner failed after 3 attempt(s): upstream secret provider failure")); got != "provider returned an invalid or unsuccessful response" {
		t.Fatalf("sanitizePlannerError() exposed an opaque provider error: %q", got)
	}
	if got := sanitizePlannerError(&planner.GenerationError{Outcome: planner.OutcomeProviderFailure, Message: "upstream secret provider failure"}); got != "provider returned an invalid or unsuccessful response" {
		t.Fatalf("sanitizePlannerError() exposed an opaque provider failure: %q", got)
	}
}

func TestDecodePlanNormalizesMissingCollections(t *testing.T) {
	plan, err := decodePlan([]byte(`{"version":"2","summary":"invalid","resources":null,"operations":null}`))
	if err != nil {
		t.Fatal(err)
	}
	if plan.Resources == nil || plan.Operations == nil {
		t.Fatalf("decodePlan retained nil collections: %+v", plan)
	}
	encoded, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"resources":[]`) || !strings.Contains(string(encoded), `"operations":[]`) {
		t.Fatalf("normalized plan encoding = %s", encoded)
	}
}

func TestDeleteWorkspaceRemovesStoredApplication(t *testing.T) {
	root := t.TempDir()
	store, err := NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	workspace, err := store.createWorkspace("Disposable application")
	if err != nil {
		t.Fatal(err)
	}
	workspaceDir := filepath.Join(root, "workspaces", workspace.ID)
	if err := store.deleteWorkspace(workspace.ID, workspace.Revision); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(workspaceDir); !os.IsNotExist(err) {
		t.Fatalf("workspace directory still exists: %v", err)
	}
	if len(store.listWorkspaces()) != 0 {
		t.Fatal("deleted workspace remained in the store")
	}
}
