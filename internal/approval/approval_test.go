package approval

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/config"
	"github.com/lixiannn/otterly-deceptive/internal/model"
	"github.com/lixiannn/otterly-deceptive/internal/openapi"
)

const approvalSpec = `{
  "openapi":"3.0.3",
  "info":{"title":"Orders","version":"1"},
  "paths":{"/orders":{"get":{}}}
}`

const approvalConfig = `{
  "version":2,
  "mode":"deceive",
  "origin":"http://127.0.0.1:9000",
  "decoy_coverage_percent":0,
  "session_key_env":"OD_SESSION_KEY",
  "canary_key_env":"OD_CANARY_KEY",
  "discovery":{"enabled":true,"path":"/openapi.json"},
  "planning":{"allowed_data_domains":["northstar.acme.internal"]}
}`

func approvalFixture(t *testing.T) (model.Plan, model.Spec, config.Service, []byte) {
	t.Helper()
	spec, err := openapi.Parse([]byte(approvalSpec))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]byte(approvalConfig))
	if err != nil {
		t.Fatal(err)
	}
	plan := model.Plan{
		Version: model.PlanVersion, Complexity: "compact", Summary: "Orders",
		Application: model.ApplicationProfile{DataDomains: []string{"northstar.acme.internal"}},
		Resources: []model.Resource{{
			ID: "orders", Name: "Order", Plural: "Orders", IDPrefix: "ord_",
			Schema:   json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}}}`),
			Fixtures: []json.RawMessage{json.RawMessage(`{"id":"ord_5f3a9c"}`)},
		}},
		Operations: []model.Operation{{ID: "orders_shadow_list", Kind: "genuine_shadow", Method: "GET", Path: "/orders", Resource: "orders", Action: "list"}},
	}
	return plan, spec, cfg, []byte(approvalConfig)
}

func TestBuildVerifyAndDigestMismatch(t *testing.T) {
	plan, spec, cfg, configJSON := approvalFixture(t)
	artifacts, report, err := Build(plan, spec, cfg, configJSON, "reviewer", time.Unix(1_800_000_000, 0).UTC())
	if err != nil || !report.Valid {
		t.Fatalf("Build() report=%+v err=%v", report.Findings, err)
	}
	verified, _, err := Verify(artifacts.Plan, artifacts.Config, artifacts.Discovery, artifacts.Activation)
	if err != nil || len(verified.Operations) != 1 || verified.Version != "2" {
		t.Fatalf("Verify() = %+v, %v", verified, err)
	}
	planDigest, canonical, err := PlanDigest(plan)
	if err != nil || planDigest != digest(artifacts.Plan) || !bytes.Equal(canonical, artifacts.Plan) {
		t.Fatalf("PlanDigest() does not match approved plan")
	}
	tamperedPlan := append([]byte(nil), artifacts.Plan...)
	tamperedPlan = bytes.Replace(tamperedPlan, []byte("Orders"), []byte("Tampered"), 1)
	if _, _, err := Verify(tamperedPlan, artifacts.Config, artifacts.Discovery, artifacts.Activation); err == nil {
		t.Fatal("Verify() accepted a digest mismatch")
	}
	tamperedDiscovery := append([]byte(nil), artifacts.Discovery...)
	tamperedDiscovery = append(tamperedDiscovery, '\n')
	if _, _, err := Verify(artifacts.Plan, artifacts.Config, tamperedDiscovery, artifacts.Activation); err == nil {
		t.Fatal("Verify() accepted tampered discovery content")
	}
}

func TestBuildRejectsLegacyAndInvalidPlans(t *testing.T) {
	for name, mutate := range map[string]func(*model.Plan){
		"legacy version": func(plan *model.Plan) { plan.Version = "1" },
	} {
		t.Run(name, func(t *testing.T) {
			plan, spec, cfg, configJSON := approvalFixture(t)
			mutate(&plan)
			_, report, err := Build(plan, spec, cfg, configJSON, "reviewer", time.Now())
			if err == nil || report.Valid {
				t.Fatalf("Build() accepted invalid plan: report=%+v err=%v", report, err)
			}
		})
	}
}
