package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lixiannn/otterly-deceptive/internal/approval"
	"github.com/lixiannn/otterly-deceptive/internal/model"
)

const testOpenAPI = `{
  "openapi": "3.0.3",
  "info": {"title": "Northstar Order Operations", "version": "2026.12"},
  "paths": {
    "/orders": {"post": {"operationId": "createOrder"}},
    "/orders/{orderId}": {"get": {"operationId": "getOrder"}}
  }
}`

const testConfig = `{
  "version": 2,
  "mode": "deceive",
  "origin": "http://127.0.0.1:9000",
  "session_key_env": "OTTERLY_SESSION_KEY",
  "canary_key_env": "OTTERLY_CANARY_KEY",
  "discovery": {"enabled": true, "path": "/discovery"},
  "planning": {
    "allowed_data_domains": ["northstar.acme.internal"],
    "allowed_hosts": ["metadata.northstar.acme.internal"]
  }
}`

const testPlan = `{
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
    {"id": "orders_reconciliation", "kind": "decoy", "method": "GET", "path": "/internal/orders/reconciliation", "anchor_operation_id": "getOrder", "resource": "orders", "action": "list", "public_summary": "List reconciliation batches", "description": "List reconciliation batches", "rationale": "Related order operations"}
  ]
}`

const testPlannerConfig = `{
  "provider": "openai-compatible",
  "base_url": "http://127.0.0.1:9/v1",
  "model": "local-model",
  "api_key_env": "OTTERLY_PLANNER_API_KEY",
  "max_output_tokens": 4096,
  "timeout": "1s",
  "max_retries": 0
}`

func writeCLIFixtures(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"openapi.yaml": testOpenAPI,
		"plan.json":    testPlan,
		"config.json":  testConfig,
		"planner.json": testPlannerConfig,
	}
	paths := map[string]string{}
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		paths[name] = path
	}
	return paths
}

func TestApproveAndServeCheckRoundTrip(t *testing.T) {
	paths := writeCLIFixtures(t)
	planData, err := os.ReadFile(paths["plan.json"])
	if err != nil {
		t.Fatal(err)
	}
	var plan model.Plan
	if err := json.Unmarshal(planData, &plan); err != nil {
		t.Fatal(err)
	}
	digest, _, err := approval.PlanDigest(plan)
	if err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(t.TempDir(), "bundle")
	if err := runApprove([]string{
		"--openapi", paths["openapi.yaml"],
		"--plan", paths["plan.json"],
		"--config", paths["config.json"],
		"--reviewer", "test-reviewer",
		"--reviewed-sha256", digest,
		"--out-dir", outDir,
	}); err != nil {
		t.Fatalf("approve failed: %v", err)
	}
	for _, name := range []string{"plan.json", "config.json", "discovery.json", "activation.json"} {
		if _, err := os.Stat(filepath.Join(outDir, name)); err != nil {
			t.Fatalf("approved bundle is missing %s: %v", name, err)
		}
	}
	t.Setenv("OTTERLY_SESSION_KEY", "")
	t.Setenv("OTTERLY_CANARY_KEY", "")
	if err := runServe([]string{"--bundle", outDir, "--check"}); err != nil {
		t.Fatalf("serve --check failed for approved bundle: %v", err)
	}
}

func TestApproveRejectsMismatchedDigest(t *testing.T) {
	paths := writeCLIFixtures(t)
	outDir := filepath.Join(t.TempDir(), "bundle")
	err := runApprove([]string{
		"--openapi", paths["openapi.yaml"],
		"--plan", paths["plan.json"],
		"--config", paths["config.json"],
		"--reviewer", "test-reviewer",
		"--reviewed-sha256", strings.Repeat("0", 64),
		"--out-dir", outDir,
	})
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("approve accepted a mismatched digest: %v", err)
	}
	if _, statErr := os.Stat(outDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("mismatched approval created output: %v", statErr)
	}
}

func TestPlanProviderFailureWritesNoDraft(t *testing.T) {
	paths := writeCLIFixtures(t)
	t.Setenv("OTTERLY_PLANNER_API_KEY", "")
	outPath := filepath.Join(t.TempDir(), "draft.json")
	err := runPlan([]string{
		"--openapi", paths["openapi.yaml"],
		"--planner", paths["planner.json"],
		"--config", paths["config.json"],
		"--out", outPath,
	})
	if err == nil || !strings.Contains(err.Error(), "unset") {
		t.Fatalf("plan unexpectedly used a missing provider key: %v", err)
	}
	if _, statErr := os.Stat(outPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("failed planning wrote a draft: %v", statErr)
	}
}
