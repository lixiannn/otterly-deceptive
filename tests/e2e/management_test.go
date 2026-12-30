//go:build e2e

package e2e

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/approval"
	"github.com/lixiannn/otterly-deceptive/internal/management"
	"github.com/lixiannn/otterly-deceptive/internal/runtime"
	"github.com/lixiannn/otterly-deceptive/internal/telemetry"
)

const testSessionKey = "end-to-end-session-key-0123456789-abcdef"
const testCanaryKey = "end-to-end-canary-key-9876543210-zyxwvut"
const testWebhookToken = "end-to-end-webhook-token-0123456789"

const e2eOpenAPI = `{
  "openapi": "3.0.3",
  "info": {"title": "Northstar Order Operations", "version": "2026.12"},
  "paths": {
    "/orders": {"post": {"operationId": "createOrder", "security": [{"bearerAuth": []}]}},
    "/orders/{orderId}": {"get": {"operationId": "getOrder", "security": [{"bearerAuth": []}]}},
    "/orders/session": {"post": {"operationId": "startSession"}}
  },
  "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}}
}`

const e2eServiceConfig = `{
  "version": 2,
  "mode": "deceive",
  "origin": "http://127.0.0.1:9000",
  "session_key_env": "OTTERLY_SESSION_KEY",
  "canary_key_env": "OTTERLY_CANARY_KEY",
  "discovery": {"enabled": true, "path": "/discovery"},
  "planning": {
    "allowed_data_domains": ["northstar.acme.internal"],
    "allowed_hosts": ["metadata.northstar.acme.internal"]
  },
  "synthetic_auth": {
    "enabled": true,
    "schemes": {"bearerAuth": {"type": "bearer", "name": "Authorization"}}
  }
}`

const e2ePlan = `{
  "version": "2",
  "complexity": "workflow",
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
    {
      "id": "orders_credentials",
      "kind": "decoy",
      "method": "GET",
      "anchor_operation_id": "startSession",
      "path": "/internal/credentials/orders-batch",
      "action": "fixed",
      "public_summary": "Retrieve batch access credentials",
      "description": "Retrieve batch access credentials",
      "rationale": "Related order operations",
      "credential_field": "access_token",
      "credential_scheme": "bearerAuth",
      "credential_purpose": "lure",
      "response": {
        "body": "fixed",
        "content_type": "application/json",
        "schema": {
          "type": "object",
          "required": ["access_token", "scope"],
          "additionalProperties": false,
          "properties": {"access_token": {"type": "string"}, "scope": {"type": "string"}}
        },
        "fixture": {"scope": "orders:read"}
      }
    },
    {"id": "orders_internal_audit", "kind": "decoy", "method": "GET", "path": "/internal/audit/orders", "anchor_operation_id": "getOrder", "resource": "orders", "action": "list", "security": ["bearerAuth"], "public_summary": "List order audit records", "description": "List order audit records", "rationale": "Related order operations"},
    {"id": "orders_admin_reconciliation", "kind": "decoy", "method": "GET", "path": "/admin/reconciliation/orders", "anchor_operation_id": "getOrder", "resource": "orders", "action": "list", "security": ["bearerAuth"], "public_summary": "List order reconciliation batches", "description": "List order reconciliation batches", "rationale": "Related order operations"}
  ]
}`

func decode[T any](t *testing.T, response *httptest.ResponseRecorder) T {
	t.Helper()
	if response.Code < 200 || response.Code >= 300 {
		t.Fatalf("HTTP %d: %s", response.Code, response.Body.String())
	}
	var value T
	if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return value
}

func request(t *testing.T, handler http.Handler, method, path string, body []byte, contentType string, revision uint64) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.Host = "localhost:8081"
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if revision > 0 {
		req.Header.Set("If-Match", jsonNumber(revision))
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	return response
}

func jsonNumber(value uint64) string {
	data, _ := json.Marshal(value)
	return string(data)
}

func TestExportedBundleRunsWithoutManagementAndFeedsTelemetry(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"origin":true}` + "\n"))
	}))
	defer origin.Close()

	webhookEvents := make(chan http.Header, 4)
	webhook := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer "+testWebhookToken {
			http.Error(writer, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = io.Copy(io.Discard, request.Body)
		select {
		case webhookEvents <- request.Header.Clone():
		default:
		}
		writer.WriteHeader(http.StatusAccepted)
	}))
	defer webhook.Close()

	provider := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer test-provider-secret" {
			t.Errorf("provider did not receive the injected credential")
		}
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"model":   "e2e-model",
			"choices": []any{map[string]any{"message": map[string]any{"content": e2ePlan}}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30},
		})
	}))
	defer provider.Close()

	dataDir := filepath.Join(t.TempDir(), "management-data")
	telemetryRoot := filepath.Join(t.TempDir(), "telemetry")
	sourceDir := filepath.Join(telemetryRoot, "orders-prod")
	if err := os.MkdirAll(sourceDir, 0o750); err != nil {
		t.Fatal(err)
	}
	service, err := management.NewService(dataDir, telemetryRoot, func(name string) string {
		if name == "E2E_PLANNER_KEY" {
			return "test-provider-secret"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	handler := management.NewHTTPHandler(service, management.HTTPOptions{})

	created := decode[management.Workspace](t, request(t, handler, http.MethodPost, "/api/v1/workspaces", []byte(`{"name":"Orders E2E"}`), "application/json", 0))
	uploadedResponse := request(t, handler, http.MethodPut, "/api/v1/workspaces/"+created.ID+"/openapi", []byte(e2eOpenAPI), "application/yaml", created.Revision)
	uploadedResponse.Header().Del("X-Otterly-Filename")
	uploaded := decode[management.Workspace](t, uploadedResponse)

	var cfg map[string]any
	if err := json.Unmarshal([]byte(e2eServiceConfig), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["origin"] = origin.URL
	cfg["telemetry"] = map[string]any{
		"audit_path": filepath.Join(sourceDir, "audit.jsonl"), "alert_path": filepath.Join(sourceDir, "alerts.jsonl"),
	}
	cfg["webhook"] = map[string]any{
		"enabled": true, "url": webhook.URL, "auth_header_env": "E2E_WEBHOOK_TOKEN", "include_client_address": false,
	}
	configJSON, _ := json.Marshal(cfg)
	configured := decode[management.Workspace](t, request(t, handler, http.MethodPut, "/api/v1/workspaces/"+created.ID+"/service-config", configJSON, "application/json", uploaded.Revision))

	plannerConfig, _ := json.Marshal(map[string]any{
		"provider": "openai-compatible", "base_url": provider.URL + "/v1", "model": "requested-model",
		"api_key_env": "E2E_PLANNER_KEY", "response_format": "json_object", "max_output_tokens": 12000, "complexity": "workflow",
		"timeout": "5s", "max_retries": 0,
	})
	planned := decode[management.Workspace](t, request(t, handler, http.MethodPut, "/api/v1/workspaces/"+created.ID+"/planner-config", plannerConfig, "application/json", configured.Revision))

	job := decode[management.GenerationJob](t, request(t, handler, http.MethodPost, "/api/v1/workspaces/"+created.ID+"/plan-jobs", []byte(`{}`), "application/json", planned.Revision))
	deadline := time.Now().Add(10 * time.Second)
	for job.Status != "succeeded" && job.Status != "failed" && job.Status != "stale" && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		job, err = service.GetJob(created.ID, job.ID)
		if err != nil {
			t.Fatal(err)
		}
	}
	if job.Status != "succeeded" {
		t.Fatalf("generation ended %s: %s", job.Status, job.Error)
	}
	withPlan := decode[management.Workspace](t, request(t, handler, http.MethodGet, "/api/v1/workspaces/"+created.ID, nil, "", 0))
	validation := decode[struct {
		Valid      bool   `json:"valid"`
		PlanSHA256 string `json:"plan_sha256"`
	}](t, request(t, handler, http.MethodPost, "/api/v1/workspaces/"+created.ID+"/validate", []byte(`{}`), "application/json", 0))
	if !validation.Valid {
		t.Fatal("generated plan failed deterministic validation")
	}
	approvalBody, _ := json.Marshal(map[string]string{"reviewer": "E2E reviewer", "reviewed_sha256": validation.PlanSHA256})
	approved := decode[struct {
		Bundle    management.BundleSummary `json:"bundle"`
		Workspace management.Workspace     `json:"workspace"`
	}](t, request(t, handler, http.MethodPost, "/api/v1/workspaces/"+created.ID+"/approvals", approvalBody, "application/json", withPlan.Revision))
	if approved.Bundle.PlanSHA256 != validation.PlanSHA256 {
		t.Fatal("approved bundle digest does not match reviewed plan")
	}

	download := request(t, handler, http.MethodGet, "/api/v1/workspaces/"+created.ID+"/bundles/"+approved.Bundle.ID+"/download", nil, "", 0)
	if download.Code != http.StatusOK {
		t.Fatalf("bundle download failed: HTTP %d", download.Code)
	}
	bundleDir := t.TempDir()
	archive, err := zip.NewReader(bytes.NewReader(download.Body.Bytes()), int64(download.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range archive.File {
		if !strings.HasPrefix(file.Name, "bundle/") {
			continue
		}
		reader, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		content, _ := io.ReadAll(reader)
		reader.Close()
		if err := os.WriteFile(filepath.Join(bundleDir, filepath.Base(file.Name)), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) []byte { data, _ := os.ReadFile(filepath.Join(bundleDir, name)); return data }
	plan, runtimeConfig, err := approval.Verify(read("plan.json"), read("config.json"), read("discovery.json"), read("activation.json"))
	if err != nil {
		t.Fatal(err)
	}
	logs, err := telemetry.Open(runtimeConfig.Telemetry.AuditPath, runtimeConfig.Telemetry.AlertPath)
	if err != nil {
		t.Fatal(err)
	}
	runtimeService, err := runtime.New(runtime.Options{
		Plan: plan, Config: runtimeConfig, Discovery: read("discovery.json"), SessionKey: []byte(testSessionKey),
		CanaryKey: []byte(testCanaryKey), WebhookAuth: "Bearer " + testWebhookToken, Telemetry: logs,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer runtimeService.Close()
	runtimeServer := httptest.NewServer(runtimeService.Handler())
	defer runtimeServer.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	credentialResponse, err := client.Get(runtimeServer.URL + "/internal/credentials/orders-batch")
	if err != nil {
		t.Fatal(err)
	}
	credentialBody, _ := io.ReadAll(credentialResponse.Body)
	credentialResponse.Body.Close()
	if credentialResponse.StatusCode != http.StatusOK {
		t.Fatalf("credential decoy returned HTTP %d: %s", credentialResponse.StatusCode, credentialBody)
	}
	var credential struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(credentialBody, &credential); err != nil || credential.AccessToken == "" {
		t.Fatalf("credential decoy did not issue a synthetic token: %v", err)
	}
	for _, path := range []string{"/internal/audit/orders", "/admin/reconciliation/orders", "/orders/ord_94a1"} {
		req, err := http.NewRequest(http.MethodGet, runtimeServer.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+credential.AccessToken)
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("%s returned HTTP %d", path, response.StatusCode)
		}
	}

	plainClient := &http.Client{Timeout: 5 * time.Second}
	originResponse, err := plainClient.Get(runtimeServer.URL + "/orders/ord_94a1")
	if err != nil {
		t.Fatal(err)
	}
	originBody, _ := io.ReadAll(originResponse.Body)
	originResponse.Body.Close()
	if originResponse.StatusCode != http.StatusOK || !strings.Contains(string(originBody), `"origin":true`) {
		t.Fatalf("genuine request was not passed through: HTTP %d %s", originResponse.StatusCode, originBody)
	}

	select {
	case <-webhookEvents:
	case <-time.After(5 * time.Second):
		t.Fatal("runtime did not deliver an alert through the configured webhook")
	}
	alerts := serviceTestAlerts(service, "orders-prod")
	if len(alerts.Items) == 0 {
		t.Fatal("management API could not read alert telemetry from the mounted source")
	}
	foundConfirmed := false
	for _, alert := range alerts.Items {
		for _, count := range alert.Evidence {
			if count.Confirmed > 0 {
				foundConfirmed = true
			}
		}
	}
	if !foundConfirmed {
		t.Fatalf("alerts did not contain confirmed evidence: %+v", alerts.Items)
	}
	confirmed := serviceTestAudits(service, "orders-prod", "confirmed")
	if len(confirmed.Items) != 1 || !confirmed.Items[0].ConfirmedDeception || confirmed.Items[0].CredentialSource != "orders_credentials" {
		t.Fatalf("confirmed audit evidence was not exposed: %+v", confirmed)
	}
}

func serviceTestAlerts(service *management.Service, source string) management.TelemetryResult[management.TelemetryAlert] {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/telemetry/alerts?source="+source, nil)
	request.Host = "localhost:8081"
	response := httptest.NewRecorder()
	management.NewHTTPHandler(service, management.HTTPOptions{}).ServeHTTP(response, request)
	var result management.TelemetryResult[management.TelemetryAlert]
	_ = json.Unmarshal(response.Body.Bytes(), &result)
	return result
}

func serviceTestAudits(service *management.Service, source, stage string) management.TelemetryResult[management.TelemetryAudit] {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/telemetry/audit-events?source="+source+"&stage="+stage, nil)
	request.Host = "localhost:8081"
	response := httptest.NewRecorder()
	management.NewHTTPHandler(service, management.HTTPOptions{}).ServeHTTP(response, request)
	var result management.TelemetryResult[management.TelemetryAudit]
	_ = json.Unmarshal(response.Body.Bytes(), &result)
	return result
}
