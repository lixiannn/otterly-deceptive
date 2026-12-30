package validation

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/lixiannn/otterly-deceptive/internal/config"
	"github.com/lixiannn/otterly-deceptive/internal/model"
	"github.com/lixiannn/otterly-deceptive/internal/openapi"
)

const validationSpec = `{
  "openapi": "3.0.3",
  "info": {"title": "Orders", "version": "1", "description": "Order management service"},
  "tags": [{"name": "orders", "description": "Order workflows"}, {"name": "customers"}],
  "paths": {
    "/orders": {
      "get": {"operationId": "listOrders", "tags": ["orders"], "security": [{"bearerAuth": []}]},
      "post": {"operationId": "createOrder", "tags": ["orders"], "security": [{"bearerAuth": []}]}
    },
    "/orders/{orderId}": {"get": {"operationId": "getOrder", "tags": ["orders"], "security": [{"bearerAuth": []}]}},
    "/customers/{customerId}": {"get": {"operationId": "getCustomer", "tags": ["customers"], "security": [{"bearerAuth": []}]}}
  },
  "components": {
    "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}
  }
}`

const validationConfig = `{
  "version": 2,
  "mode": "deceive",
  "origin": "http://127.0.0.1:9000",
  "session_key_env": "OD_SESSION_KEY",
  "canary_key_env": "OD_CANARY_KEY",
  "discovery": {"enabled": true, "path": "/discovery"},
  "synthetic_auth": {"enabled": true, "schemes": {"bearerAuth": {"type": "bearer", "name": "Authorization"}}},
  "planning": {"allowed_data_domains": ["northstar.acme.internal"], "allowed_hosts": ["metadata.northstar.acme.internal"]}
}`

func validPlan() model.Plan {
	return model.Plan{
		Version: model.PlanVersion, Complexity: "coherent", Summary: "Northstar order operations",
		Application: model.ApplicationProfile{
			Locale: "en-GB", Timezone: "Europe/London", Currency: "GBP",
			DataDomains: []string{"northstar.acme.internal"}, AllowedHosts: []string{"metadata.northstar.acme.internal"},
			Collection: model.CollectionConvention{ItemsField: "items", TotalField: "total", HasMoreField: "has_more"},
			Errors:     model.ErrorConvention{Style: "nested"},
		},
		Resources: []model.Resource{
			{
				ID: "customers", Name: "Customer", Plural: "Customers", IDPrefix: "cus_",
				Schema:   json.RawMessage(`{"type":"object","required":["id","email"],"properties":{"id":{"type":"string"},"email":{"type":"string","format":"email"}}}`),
				Fixtures: []json.RawMessage{json.RawMessage(`{"id":"cus_84a20c","email":"alex.morgan@northstar.acme.internal"}`)},
			},
			{
				ID: "orders", Name: "Order", Plural: "Orders", IDPrefix: "ord_",
				Schema:        json.RawMessage(`{"type":"object","required":["id","customer_id","status"],"properties":{"id":{"type":"string"},"customer_id":{"type":"string"},"status":{"type":"string","enum":["pending","approved","packed"]}}}`),
				Fixtures:      []json.RawMessage{json.RawMessage(`{"id":"ord_5f3a9c","customer_id":"cus_84a20c","status":"pending"}`)},
				Relationships: []model.Relationship{{Field: "customer_id", Resource: "customers", OnDelete: "restrict"}},
			},
		},
		Operations: []model.Operation{
			{ID: "orders_shadow_get", Kind: "genuine_shadow", Method: "GET", Path: "/orders/{orderId}", Resource: "orders", Action: "get"},
			{
				ID: "orders_internal_list", Kind: "decoy", Method: "GET", Path: "/orders/reconciliation/batches", Resource: "orders", Action: "list",
				AnchorOperationID: "listOrders", Tags: []string{"orders"}, Security: []string{"bearerAuth"},
				Description: "List reconciliation batches", Rationale: "Adjacent order operations",
				Parameters: []model.Parameter{{Name: "status", In: "query", Schema: json.RawMessage(`{"type":"string","enum":["pending","approved","packed"]}`)}},
				List:       &model.ListPolicy{Filters: []string{"status"}},
			},
		},
	}
}

func mustSpec(t *testing.T) model.Spec {
	t.Helper()
	spec, err := openapi.Parse([]byte(validationSpec))
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

func mustConfig(t *testing.T, raw string) config.Service {
	t.Helper()
	cfg, err := config.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestValidateAcceptsCoherentV2Plan(t *testing.T) {
	report := Validate(validPlan(), mustSpec(t), mustConfig(t, validationConfig))
	if !report.Valid {
		t.Fatalf("valid plan rejected: %+v", report.Findings)
	}
}

func TestValidateRequiresPathParametersForRecordActions(t *testing.T) {
	for _, action := range []string{"get", "update", "action", "delete"} {
		t.Run(action, func(t *testing.T) {
			plan := validPlan()
			plan.Operations[1].Action = action
			plan.Operations[1].Path = "/orders/reconciliation/" + action
			plan.Operations[1].List = nil
			plan.Operations[1].Parameters = nil
			report := Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
			if report.HardValid || !strings.Contains(findings(report), "require a path parameter") {
				t.Fatalf("%s collection operation was accepted: %+v", action, report.Findings)
			}
		})
	}
}

func TestDirectObjectDoesNotDuplicateMissingPathFinding(t *testing.T) {
	plan := validPlan()
	plan.Operations[1].Action = "get"
	plan.Operations[1].Path = "/orders/reconciliation/batches"
	plan.Operations[1].Weakness = model.WeaknessDirectObject
	plan.Operations[1].List = nil
	plan.Operations[1].Parameters = nil
	report := Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
	pathFindings := 0
	weaknessFindings := 0
	for _, finding := range report.Findings {
		if strings.HasSuffix(finding.Path, ".path") && strings.Contains(finding.Message, "require a path parameter") {
			pathFindings++
		}
		if strings.HasSuffix(finding.Path, ".weakness") && strings.Contains(finding.Message, "path parameter") {
			weaknessFindings++
		}
	}
	if pathFindings != 1 || weaknessFindings != 0 {
		t.Fatalf("path findings=%d weakness findings=%d, all=%+v", pathFindings, weaknessFindings, report.Findings)
	}
}

func TestValidateWeaknessProfiles(t *testing.T) {
	valid := []model.Operation{
		{ID: "list", Kind: "decoy", Action: "list", Weakness: model.WeaknessFilterInjection, List: &model.ListPolicy{Filters: []string{"status"}}},
		{ID: "get", Kind: "decoy", Action: "get", Path: "/orders/{id}", Weakness: model.WeaknessDirectObject},
		{ID: "create", Kind: "decoy", Action: "create", Weakness: model.WeaknessMassAssignment, RequestSchema: json.RawMessage(`{"type":"object"}`)},
		{ID: "action", Kind: "decoy", Action: "action", Weakness: model.WeaknessPrivilegedAction, Workflow: &model.Workflow{}},
		{ID: "export", Kind: "decoy", Action: "download", Weakness: model.WeaknessBulkExport, Response: &model.ResponseContract{Body: "csv"}},
	}
	for _, operation := range valid {
		report := Report{}
		validateWeakness(&report, "operations[0]", operation)
		if len(report.Findings) != 0 {
			t.Fatalf("valid weakness %q rejected: %+v", operation.Weakness, report.Findings)
		}
	}

	for name, operation := range map[string]model.Operation{
		"genuine operation":           {ID: "get", Kind: "genuine_shadow", Action: "get", Path: "/orders/{id}", Weakness: model.WeaknessDirectObject},
		"secured operation":           {ID: "get", Kind: "decoy", Action: "get", Path: "/orders/{id}", Security: []string{"bearer"}, Weakness: model.WeaknessDirectObject},
		"filter without list":         {ID: "list", Kind: "decoy", Action: "list", Weakness: model.WeaknessFilterInjection},
		"direct on list":              {ID: "get", Kind: "decoy", Action: "list", Path: "/orders/{id}", Weakness: model.WeaknessDirectObject},
		"mass without body":           {ID: "create", Kind: "decoy", Action: "create", Weakness: model.WeaknessMassAssignment},
		"privileged without workflow": {ID: "action", Kind: "decoy", Action: "action", Weakness: model.WeaknessPrivilegedAction},
		"export without csv":          {ID: "export", Kind: "decoy", Action: "download", Weakness: model.WeaknessBulkExport, Response: &model.ResponseContract{Body: "resource"}},
		"unknown weakness":            {ID: "get", Kind: "decoy", Action: "get", Path: "/orders/{id}", Weakness: "unsupported"},
	} {
		t.Run(name, func(t *testing.T) {
			report := Report{}
			validateWeakness(&report, "operations[0]", operation)
			if len(report.Findings) == 0 {
				t.Fatalf("malformed weakness accepted: %+v", operation)
			}
		})
	}
}

func TestValidateOperationFollowUps(t *testing.T) {
	list := model.Operation{ID: "list", Kind: "decoy", Resource: "orders"}
	item := model.Operation{ID: "item", Kind: "decoy", Resource: "orders"}
	list.FollowUps = []model.OperationLink{{Relation: "item", OperationID: item.ID}}
	report := Report{}
	validateOperationLinks(&report, "operations[0]", list, map[string]model.Operation{list.ID: list, item.ID: item})
	if len(report.Findings) != 0 {
		t.Fatalf("valid follow-up rejected: %+v", report.Findings)
	}

	other := model.Operation{ID: "other", Kind: "decoy", Resource: "customers"}
	genuine := model.Operation{ID: "genuine", Kind: "genuine_shadow", Resource: "orders"}
	list.FollowUps = []model.OperationLink{
		{Relation: "item", OperationID: "missing"},
		{Relation: "item", OperationID: list.ID},
		{Relation: "other", OperationID: other.ID},
		{Relation: "real", OperationID: genuine.ID},
	}
	report = Report{}
	validateOperationLinks(&report, "operations[0]", list, map[string]model.Operation{list.ID: list, other.ID: other, genuine.ID: genuine})
	text := findings(report)
	for _, expected := range []string{"does not exist", "cannot target its own", "same resource", "must be an extension operation", "duplicate follow-up"} {
		if !strings.Contains(text, expected) {
			t.Fatalf("missing finding %q in %s", expected, text)
		}
	}
}

func TestValidateEnforcesVersionAndApplicationMetadata(t *testing.T) {
	for name, mutate := range map[string]func(*model.Plan){
		"legacy version": func(plan *model.Plan) { plan.Version = "1" },
		"placeholder domain": func(plan *model.Plan) {
			plan.Application.DataDomains = []string{"ops.example.com"}
		},
		"placeholder host": func(plan *model.Plan) {
			plan.Application.AllowedHosts = []string{"metadata.invalid"}
		},
		"invalid collection field": func(plan *model.Plan) {
			plan.Application.Collection.ItemsField = "Items-List"
		},
	} {
		t.Run(name, func(t *testing.T) {
			plan := validPlan()
			mutate(&plan)
			report := Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
			if report.Valid {
				t.Fatalf("invalid plan accepted: %+v", plan)
			}
		})
	}
}

func TestValidateRequiresApplicationDomainsFromTrustedConfig(t *testing.T) {
	plan := validPlan()
	cfg := mustConfig(t, validationConfig)
	cfg.Planning.AllowedDataDomains = nil
	cfg.Planning.AllowedHosts = nil
	report := Validate(plan, mustSpec(t), cfg)
	if report.HardValid || !strings.Contains(findings(report), "trusted planning configuration") {
		t.Fatalf("untrusted application domains were accepted: %+v", report.Findings)
	}
}

func TestValidateRejectsCollisions(t *testing.T) {
	tests := []struct {
		name string
		edit func(*model.Plan, *config.Service)
		want string
	}{
		{"decoy overlaps genuine parameter route", func(plan *model.Plan, _ *config.Service) { plan.Operations[1].Path = "/orders/{id}" }, "overlaps genuine"},
		{"lowercase method is normalized", func(plan *model.Plan, _ *config.Service) {
			plan.Operations[1].Method = "get"
			plan.Operations[1].Path = "/orders/{id}"
		}, "overlaps genuine"},
		{"implicit options", func(plan *model.Plan, _ *config.Service) {
			plan.Operations[1].Method = "OPTIONS"
			plan.Operations[1].Path = "/orders"
		}, "overlaps genuine"},
		{"duplicate literal decoys", func(plan *model.Plan, _ *config.Service) {
			plan.Operations[1].Path = "/orders/export.csv"
			plan.Operations = append(plan.Operations, model.Operation{
				ID: "orders_export_duplicate", Kind: "decoy", Method: "GET", Path: "/orders/export.csv", Resource: "orders", Action: "list",
				AnchorOperationID: "listOrders", Tags: []string{"orders"}, Security: []string{"bearerAuth"},
			})
		}, "overlaps decoy"},
		{"discovery overlaps decoy", func(_ *model.Plan, cfg *config.Service) { cfg.Discovery.Path = "/orders/reconciliation/batches" }, "discovery route overlaps decoy"},
		{"genuine shadow missing", func(plan *model.Plan, _ *config.Service) { plan.Operations[0].Path = "/invented/{id}" }, "does not exist"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plan, cfg := validPlan(), mustConfig(t, validationConfig)
			test.edit(&plan, &cfg)
			report := Validate(plan, mustSpec(t), cfg)
			if report.Valid && report.QualityValid || !strings.Contains(findings(report), test.want) {
				t.Fatalf("report = %+v, want %q", report.Findings, test.want)
			}
		})
	}
}

func TestValidateAllowsMoreSpecificRoutesAlongsideParameterRoutes(t *testing.T) {
	t.Run("literal decoy and parameter genuine route", func(t *testing.T) {
		plan := validPlan()
		plan.Operations[1].Path = "/orders/export.csv"
		report := Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
		if !report.HardValid || strings.Contains(findings(report), "overlaps") {
			t.Fatalf("specific static route was treated as a collision: %+v", report.Findings)
		}
	})

	t.Run("literal and parameter decoy routes", func(t *testing.T) {
		plan := validPlan()
		plan.Operations[1].Path = "/reports/export.csv"
		plan.Operations = append(plan.Operations, model.Operation{
			ID: "reports_record", Kind: "decoy", Method: "GET", Path: "/reports/{reportId}", Resource: "orders", Action: "get",
			AnchorOperationID: "listOrders", Tags: []string{"orders"}, Security: []string{"bearerAuth"},
		})
		report := Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
		if !report.HardValid || strings.Contains(findings(report), "overlaps") {
			t.Fatalf("specific static decoy route was treated as a collision: %+v", report.Findings)
		}
	})
}

func TestValidateRejectsEquivalentParameterRoutes(t *testing.T) {
	plan := validPlan()
	plan.Operations[1].Path = "/reports/{reportId}"
	plan.Operations = append(plan.Operations, model.Operation{
		ID: "reports_record", Kind: "decoy", Method: "GET", Path: "/reports/{id}", Resource: "orders", Action: "get",
		AnchorOperationID: "listOrders", Tags: []string{"orders"}, Security: []string{"bearerAuth"},
	})
	report := Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
	if report.HardValid || !strings.Contains(findings(report), "overlaps decoy") {
		t.Fatalf("equivalent parameter routes were accepted: %+v", report.Findings)
	}
}

func TestValidateTreatsAnchorAsOptionalProvenance(t *testing.T) {
	plan := validPlan()
	plan.Operations[1].AnchorOperationID = ""
	plan.Operations[1].Tags = []string{"customers"}
	plan.Operations[1].Security = nil
	plan.Operations[1].Path = "/reports/reconciliation/batches"
	report := Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
	if !report.Valid {
		t.Fatalf("route without an anchor was rejected: %+v", report.Findings)
	}

	plan.Operations[1].AnchorOperationID = "missingOrder"
	report = Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
	if report.Valid || !strings.Contains(findings(report), "anchor operation") {
		t.Fatalf("unknown optional anchor was accepted: %+v", report.Findings)
	}
}

func TestValidateDoesNotRequireUnconfiguredSyntheticSecurityForAnchor(t *testing.T) {
	plan := validPlan()
	plan.Operations[1].Security = nil
	cfg := mustConfig(t, validationConfig)
	cfg.SyntheticAuth.Enabled = false
	cfg.SyntheticAuth.Schemes = nil
	report := Validate(plan, mustSpec(t), cfg)
	if !report.Valid {
		t.Fatalf("plan with omitted unconfigured security was rejected: %+v", report.Findings)
	}
}

func TestValidateDoesNotRequireAnchorCoverage(t *testing.T) {
	extra := model.Operation{
		ID: "customers_reconciliation", Kind: "decoy", Method: "GET", Path: "/orders/secondary/batches",
		AnchorOperationID: "getOrder", Tags: []string{"orders"}, Security: []string{"bearerAuth"},
		Resource: "orders", Action: "list", Description: "List secondary order batches", Rationale: "Adjacent order operations",
	}
	plan := validPlan()
	plan.Operations = append(plan.Operations, extra)
	report := Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
	if !report.Valid {
		t.Fatalf("single-area proposal was rejected for missing coverage: %+v", report.Findings)
	}

	extra.Path = "/customers/reconciliation/batches"
	extra.AnchorOperationID = "getCustomer"
	extra.Tags = []string{"customers"}
	extra.Resource = "customers"
	extra.Description = "List customer reconciliation batches"
	plan.Operations[2] = extra
	report = Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
	if !report.Valid {
		t.Fatalf("multi-area proposal was rejected: %+v", report.Findings)
	}
}

func TestValidateIgnoresConfiguredCoverageFloor(t *testing.T) {
	plan := validPlan()
	cfg := mustConfig(t, validationConfig)
	coverage := 100
	cfg.DecoyCoveragePercent = &coverage
	report := Validate(plan, mustSpec(t), cfg)
	if !report.Valid {
		t.Fatalf("legacy coverage setting rejected a coherent plan: %+v", report.Findings)
	}
	coverage = 0
	cfg.DecoyCoveragePercent = &coverage
	if report := Validate(plan, mustSpec(t), cfg); !report.Valid {
		t.Fatalf("disabled coverage floor rejected valid plan: %+v", report.Findings)
	}
}

func TestValidateRejectsUnsafeFixtures(t *testing.T) {
	for name, fixture := range map[string]string{
		"executable markup": `{"value":"<script>alert(1)</script>"}`,
		"external URL":      `{"value":"https://attacker.example/payload"}`,
		"real-looking card": `{"card":"4242 4242 4242 4242"}`,
		"placeholder email": `{"value":"ops@northstar.example.com"}`,
		"internal example":  `{"value":"ops@example.internal"}`,
		"unapproved email":  `{"value":"ops@external-ops.net"}`,
	} {
		t.Run(name, func(t *testing.T) {
			plan := validPlan()
			plan.Operations[1] = fixedOperation(`{"type":"object","properties":{"value":{"type":"string"},"card":{"type":"string"}}}`, fixture)
			report := Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
			if report.HardValid {
				t.Fatalf("unsafe fixture accepted: %s", fixture)
			}
		})
	}
}

func TestValidateTreatsArtificialFixtureLabelsAsQuality(t *testing.T) {
	plan := validPlan()
	plan.Operations[1] = fixedOperation(`{"type":"object","properties":{"value":{"type":"string"}}}`, `{"value":"credential_demo_7f1c"}`)
	report := Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
	if !report.Valid || !report.HardValid || report.QualityValid || !strings.Contains(findings(report), "fixture contains artificial label") {
		t.Fatalf("artificial fixture report = %+v", report)
	}
}

func TestValidateRejectsUnsupportedBehaviorAndClientMarkers(t *testing.T) {
	tests := []struct {
		name string
		edit func(*model.Plan)
		want string
	}{
		{
			name: "nested required credential",
			edit: func(plan *model.Plan) {
				plan.Operations[1].RequestSchema = json.RawMessage(`{"type":"object","properties":{"profile":{"type":"object","required":["api_key"],"properties":{"api_key":{"type":"string"}}}}}`)
			},
			want: "credential-like name",
		},
		{
			name: "unsupported schema composition",
			edit: func(plan *model.Plan) {
				plan.Operations[1].RequestSchema = json.RawMessage(`{"oneOf":[{"type":"object"}]}`)
			},
			want: "unsupported schema keyword",
		},
		{
			name: "unsupported query parameter array",
			edit: func(plan *model.Plan) {
				plan.Operations[1].Parameters[0].Schema = json.RawMessage(`{"type":"array","items":{"type":"string"}}`)
			},
			want: "supported scalar type",
		},
		{
			name: "client visible marker",
			edit: func(plan *model.Plan) { plan.Operations[1].PublicSummary = "List synthetic reconciliation jobs" },
			want: "client-facing summary",
		},
		{
			name: "marker in decoy path",
			edit: func(plan *model.Plan) { plan.Operations[1].Path = "/internal/canary-records" },
			want: "client-facing path",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plan := validPlan()
			test.edit(&plan)
			report := Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
			if report.Valid && report.QualityValid || !strings.Contains(findings(report), test.want) {
				t.Fatalf("report = %+v, want %q", report.Findings, test.want)
			}
		})
	}
}

func TestValidateResponseContractsAndCredentialInjection(t *testing.T) {
	t.Run("credential response is coherent", func(t *testing.T) {
		plan := validPlan()
		operation := fixedOperation(
			`{"type":"object","required":["access_token","scope"],"additionalProperties":false,"properties":{"access_token":{"type":"string"},"scope":{"type":"string"}}}`,
			`{"scope":"orders:read"}`,
		)
		operation.CredentialField = "access_token"
		operation.CredentialScheme = "bearerAuth"
		plan.Operations[1] = operation
		report := Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
		if !report.Valid {
			t.Fatalf("valid credential operation rejected: %+v", report.Findings)
		}
	})
	t.Run("credential purpose must be bounded", func(t *testing.T) {
		plan := validPlan()
		operation := fixedOperation(
			`{"type":"object","required":["access_token","scope"],"additionalProperties":false,"properties":{"access_token":{"type":"string"},"scope":{"type":"string"}}}`,
			`{"scope":"orders:read"}`,
		)
		operation.CredentialField = "access_token"
		operation.CredentialPurpose = "administrator"
		plan.Operations[1] = operation
		report := Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
		if report.Valid || !strings.Contains(findings(report), "lure or containment") {
			t.Fatalf("invalid credential purpose accepted: %+v", report.Findings)
		}
	})
	for name, mutate := range map[string]func(*model.Operation){
		"credential field not allowed": func(operation *model.Operation) {
			operation.Response.Schema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"scope":{"type":"string"}}}`)
			operation.CredentialField = "access_token"
		},
		"204 with body": func(operation *model.Operation) {
			operation.Response.Status = 204
			operation.Response.Body = "fixed"
		},
		"CSV with JSON content type": func(operation *model.Operation) {
			operation.Action = "download"
			operation.Resource = "orders"
			operation.Response = &model.ResponseContract{Body: "csv", ContentType: "application/json", Columns: []string{"id"}, MaxRows: 100}
		},
		"fixture violates response schema": func(operation *model.Operation) {
			operation.Response.Fixture = json.RawMessage(`{"value":42}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			plan := validPlan()
			operation := fixedOperation(`{"type":"object","required":["value"],"properties":{"value":{"type":"string"}}}`, `{"value":"ready"}`)
			mutate(&operation)
			plan.Operations[1] = operation
			report := Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
			if report.Valid {
				t.Fatalf("invalid response contract accepted: %+v", operation.Response)
			}
		})
	}
}

func TestValidateWorkflowsLookupsJobsAndRelationships(t *testing.T) {
	t.Run("missing fixture relation", func(t *testing.T) {
		plan := validPlan()
		plan.Resources[1].Fixtures[0] = json.RawMessage(`{"id":"ord_5f3a9c","customer_id":"cus_missing","status":"pending"}`)
		report := Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
		if report.Valid || !strings.Contains(findings(report), "does not exist") {
			t.Fatalf("report = %+v", report.Findings)
		}
	})
	t.Run("invalid workflow state", func(t *testing.T) {
		plan := validPlan()
		plan.Operations[1].Action = "action"
		plan.Operations[1].Path = "/internal/reconciliation/{orderId}/approve"
		plan.Operations[1].Parameters = []model.Parameter{{Name: "orderId", In: "path", Required: true, Schema: json.RawMessage(`{"type":"string"}`)}}
		plan.Operations[1].List = nil
		plan.Operations[1].Workflow = &model.Workflow{Set: []model.FieldValue{{Field: "missing_field", From: "literal", Value: "approved"}}}
		report := Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
		if report.Valid || !strings.Contains(findings(report), "not present in the resource schema") {
			t.Fatalf("report = %+v", report.Findings)
		}
	})
	t.Run("lookup host requires approval", func(t *testing.T) {
		plan := validPlan()
		operation := fixedOperation(`{"type":"object"}`, `{"status":"ok"}`)
		operation.Action = "lookup"
		operation.Response = nil
		operation.Lookup = &model.LookupPolicy{TargetField: "target", TargetFrom: "query", Results: []model.LookupCase{{Host: "attacker.external", Body: json.RawMessage(`{"status":"ok"}`)}}}
		plan.Operations[1] = operation
		report := Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
		if report.Valid || !strings.Contains(findings(report), "approved lookup host") {
			t.Fatalf("report = %+v", report.Findings)
		}
	})
	t.Run("job status must exist in enum", func(t *testing.T) {
		plan := validPlan()
		plan.Resources[1].Job = &model.JobPolicy{StatusField: "status", InitialStatus: "queued", RunningStatus: "running", CompletedStatus: "done", RunningAfter: 1, CompletedAfter: 2}
		report := Validate(plan, mustSpec(t), mustConfig(t, validationConfig))
		if report.Valid || !strings.Contains(findings(report), "not allowed by the job status field enum") {
			t.Fatalf("report = %+v", report.Findings)
		}
	})
}

func fixedOperation(schema, fixture string) model.Operation {
	return model.Operation{
		ID: "internal_session_token", Kind: "decoy", Method: "GET", Path: "/orders/session-token/issue", Action: "fixed",
		AnchorOperationID: "listOrders", Tags: []string{"orders"}, Security: []string{"bearerAuth"},
		Response: &model.ResponseContract{Body: "fixed", Schema: json.RawMessage(schema), Fixture: json.RawMessage(fixture)},
	}
}

func findings(report Report) string {
	var builder strings.Builder
	for _, finding := range report.Findings {
		builder.WriteString(finding.Message + "\n")
	}
	return builder.String()
}
