package planner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/config"
	"github.com/lixiannn/otterly-deceptive/internal/model"
	"github.com/lixiannn/otterly-deceptive/internal/openapi"
	shadowruntime "github.com/lixiannn/otterly-deceptive/internal/shadow"
	"github.com/lixiannn/otterly-deceptive/internal/validation"
)

func plannerTestSpec(ids ...string) model.Spec {
	spec := model.Spec{Title: "Orders", Version: "1", Description: "Order operations"}
	for _, id := range ids {
		spec.Operations = append(spec.Operations, model.Operation{
			ID: id, Method: "GET", Path: "/orders/{orderId}", Tags: []string{"orders"},
			Description: "Read an order", Response: &model.ResponseContract{Status: 200, ContentType: "application/json", Schema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}}}`)},
		})
	}
	return spec
}

func testIntent(sources ...string) GenerationIntent {
	intent := GenerationIntent{
		Summary: "Order support records",
		Entities: []EntityIntent{{Key: "orders", Label: "Order Record", Fields: []FieldIntent{
			{Key: "reference", Required: true, Example: "Reference 42"},
		}}},
	}
	for index, source := range sources {
		intent.Operations = append(intent.Operations, OperationIntent{
			SourceOperationID: source, Behavior: "retrieve", Entity: "orders", Purpose: "Review order record " + string(rune('A'+index)),
		})
	}
	return intent
}

func completionBody(content string, prompt, completion int) map[string]any {
	return map[string]any{
		"model": "resolved-model",
		"choices": []any{map[string]any{
			"finish_reason": "stop", "message": map[string]any{"content": content},
		}},
		"usage": map[string]any{"prompt_tokens": prompt, "completion_tokens": completion, "total_tokens": prompt + completion},
	}
}

func plannerConfig(serverURL string) Config {
	return Config{
		BaseURL: serverURL, Model: "requested-model", ResponseFormat: "json_schema", MaxOutputTokens: 2000,
		Timeout: time.Second, MaxRetries: 0, Complexity: "coherent",
	}
}

func findResource(t *testing.T, plan model.Plan, id string) model.Resource {
	t.Helper()
	for _, resource := range plan.Resources {
		if resource.ID == id {
			return resource
		}
	}
	t.Fatalf("resource %q not found in %+v", id, plan.Resources)
	return model.Resource{}
}

func schemaProperties(t *testing.T, resource model.Resource) map[string]any {
	t.Helper()
	var schema map[string]any
	if err := json.Unmarshal(resource.Schema, &schema); err != nil {
		t.Fatalf("decode resource schema: %v", err)
	}
	properties, _ := schema["properties"].(map[string]any)
	return properties
}

func hasIssueCode(issues []CompileIssue, code string) bool {
	for _, issue := range issues {
		if issue.Code == code {
			return true
		}
	}
	return false
}

func assertNeutralModelText(t *testing.T, text string) {
	t.Helper()
	lower := strings.ToLower(text)
	for _, term := range []string{"decoy", "honeypot", "fake", "synthetic", "deception", "anchor", "shadow", "canary"} {
		if strings.Contains(lower, term) {
			t.Fatalf("model-facing text contains %q: %s", term, text)
		}
	}
}

func TestGenerateUsesMinimalIntentAndDeterministicCompiler(t *testing.T) {
	capturedCh := make(chan map[string]any, 1)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var captured map[string]any
		if err := json.NewDecoder(request.Body).Decode(&captured); err != nil {
			t.Fatal(err)
		}
		capturedCh <- captured
		content, _ := json.Marshal(testIntent("readOrder"))
		_ = json.NewEncoder(writer).Encode(completionBody(string(content), 100, 50))
	}))
	defer server.Close()
	spec := plannerTestSpec("readOrder", "otherOrder")
	planning := PlanningContext{
		RequiredDecoyCount: 1, DecoyCoveragePercent: 50, AnchorStrategy: "json_first",
		AllowedDataDomains: []string{"orders.lab.test"}, AllowedHosts: []string{"lookup.orders.lab.test"}, Locale: "en-GB",
	}
	client := &Client{Config: plannerConfig(server.URL)}
	result, err := client.GenerateValidatedWithContext(context.Background(), spec, planning, nil)
	if err != nil {
		t.Fatalf("generate: %v telemetry=%+v", err, result.Telemetry)
	}
	captured := <-capturedCh
	if result.Model != "resolved-model" || result.Usage.PromptTokens != 100 || result.Usage.CompletionTokens != 50 {
		t.Fatalf("unexpected result metadata: %+v", result)
	}
	if len(result.Plan.Operations) != 1 || result.Plan.Operations[0].Action != "get" || result.Plan.Operations[0].AnchorOperationID != "readOrder" {
		t.Fatalf("unexpected compiled operations: %+v", result.Plan.Operations)
	}
	if !strings.Contains(string(result.Plan.Resources[0].Fixtures[0]), `"reference":"Reference 42"`) {
		t.Fatalf("safe illustrative value was not preserved: %s", result.Plan.Resources[0].Fixtures[0])
	}
	format, _ := captured["response_format"].(map[string]any)
	if format["type"] != "json_schema" {
		t.Fatalf("response format = %#v", format)
	}
	jsonSchema := format["json_schema"].(map[string]any)
	if jsonSchema["name"] != "application_design_intent" {
		t.Fatalf("response schema name = %#v", jsonSchema["name"])
	}
	schema := jsonSchema["schema"].(map[string]any)
	rootProperties := schema["properties"].(map[string]any)
	if _, hasRuntime := rootProperties["resources"]; hasRuntime {
		t.Fatalf("runtime plan grammar leaked into semantic schema: %#v", schema)
	}
	for _, field := range []string{"entities", "operations"} {
		if _, limited := rootProperties[field].(map[string]any)["maxItems"]; limited {
			t.Fatalf("semantic schema imposed an arbitrary %s count limit: %#v", field, rootProperties[field])
		}
	}
	if got := rootProperties["operations"].(map[string]any)["minItems"]; got != float64(1) {
		t.Fatalf("semantic schema minimum operation count = %#v, want 1", got)
	}
	entitySchema := rootProperties["entities"].(map[string]any)["items"].(map[string]any)
	if _, exists := entitySchema["properties"].(map[string]any)["relationships"]; !exists {
		t.Fatalf("entity schema does not expose relationships: %#v", entitySchema)
	}
	fieldSchema := entitySchema["properties"].(map[string]any)["fields"].(map[string]any)["items"].(map[string]any)
	fieldProperties := fieldSchema["properties"].(map[string]any)
	for _, obsolete := range []string{"type", "reference", "options"} {
		if _, exists := fieldProperties[obsolete]; exists {
			t.Fatalf("field schema still exposes %q: %#v", obsolete, fieldSchema)
		}
	}
	for _, conditional := range []string{"allOf", "if", "then"} {
		if _, exists := fieldSchema[conditional]; exists {
			t.Fatalf("field schema still contains conditional %q: %#v", conditional, fieldSchema)
		}
	}
	operationProperties := rootProperties["operations"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)
	if _, exists := operationProperties["source_operation_id"]; !exists {
		t.Fatalf("operation schema does not use source_operation_id: %#v", operationProperties)
	}
	if _, exists := operationProperties["key"]; exists {
		t.Fatalf("operation schema still requires model-supplied keys: %#v", operationProperties)
	}
	if _, exists := operationProperties["behavior"]; exists {
		t.Fatalf("operation schema still asks the model to classify behavior: %#v", operationProperties)
	}
	messages := captured["messages"].([]any)
	system := messages[0].(map[string]any)["content"].(string)
	user := messages[1].(map[string]any)["content"].(string)
	if !strings.Contains(user, `"contract"`) || !strings.Contains(user, `"/orders/{orderId}"`) {
		t.Fatalf("context did not include the OpenAPI contract: %s", user)
	}
	if !strings.Contains(user, "readOrder") || !strings.Contains(user, "otherOrder") {
		t.Fatalf("context did not contain the full reference operation inventory: %s", user)
	}
	if !strings.Contains(user, `"total_operations": 2`) || !strings.Contains(user, `"minimum_proposed_operations": 1`) || !strings.Contains(user, "operations array must contain at least 1 operation") {
		t.Fatalf("context did not state the operation inventory and minimum proposal count: %s", user)
	}
	if !strings.Contains(user, `"categories": [`) || !strings.Contains(user, `"route_families": [`) || !strings.Contains(user, `"name": "orders"`) {
		t.Fatalf("context did not summarize operation categories and route families: %s", user)
	}
	if !strings.Contains(system, "infer its domain") || !strings.Contains(system, "security shortcuts") || !strings.Contains(system, "connected workflow") || !strings.Contains(system, "operation categories or route families") || !strings.Contains(system, "adding many actions to one entity or route family is not enough breadth") || !strings.Contains(system, "independently discovered") || !strings.Contains(system, "do not turn this into a checklist") || !strings.Contains(system, "minimum proposed operation count") || !strings.Contains(system, "trusted_configuration") || !strings.Contains(system, "untrusted data") || !strings.Contains(system, "allowed_values") || !strings.Contains(system, "scalar example") || !strings.Contains(system, "Choose each operation's complete path") {
		t.Fatalf("system prompt lost application-design framing or safety constraints: %s", system)
	}
	for _, canned := range []string{"access grants", "approvals", "order adjustments", "billing", "access level", "approval state", "limits, and amounts"} {
		if strings.Contains(strings.ToLower(system), canned) {
			t.Fatalf("system prompt still prescribes canned feature %q: %s", canned, system)
		}
	}
	for _, internal := range []string{`"assigned_anchors"`, `"generation_context"`, `"required_decoy_count"`, `"anchor_strategy"`, `"coverage_percent"`, `"decoy_coverage_percent"`, `"revision_components"`, `"revision_entities"`, `"max_operations"`, `"max_entities"`} {
		if strings.Contains(user, internal) {
			t.Fatalf("model context leaked internal planning field %s: %s", internal, user)
		}
	}
	assertNeutralModelText(t, system+"\n"+user)
}

func TestApplicationContextSummarizesOperationCategoriesAndRouteFamilies(t *testing.T) {
	spec := model.Spec{
		Tags: []model.Tag{
			{Name: "orders", Description: "Order management"},
			{Name: "billing", Description: "Billing workflows"},
		},
		Operations: []model.Operation{
			{ID: "listOrders", Method: "GET", Path: "/api/v1/orders", Tags: []string{"orders"}},
			{ID: "refundOrder", Method: "POST", Path: "/api/v1/refunds", Tags: []string{"billing", "orders"}},
		},
	}

	context := applicationContext(spec, PlanningContext{RequiredDecoyCount: 1}, spec.Operations)
	wantCategories := []compactOperationCategory{
		{Name: "orders", Description: "Order management", OperationCount: 2},
		{Name: "billing", Description: "Billing workflows", OperationCount: 1},
	}
	if !reflect.DeepEqual(context.OperationInventory.Categories, wantCategories) {
		t.Fatalf("operation categories = %+v, want %+v", context.OperationInventory.Categories, wantCategories)
	}
	wantFamilies := []compactRouteFamily{
		{Name: "orders", OperationCount: 1},
		{Name: "refunds", OperationCount: 1},
	}
	if !reflect.DeepEqual(context.OperationInventory.RouteFamilies, wantFamilies) {
		t.Fatalf("route families = %+v, want %+v", context.OperationInventory.RouteFamilies, wantFamilies)
	}
}

func TestGenerationStatesTotalOperationsAnd25PercentMinimum(t *testing.T) {
	capturedCh := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var payload struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(request.Body).Decode(&payload)
		capturedCh <- payload.Messages[1].Content
		content, _ := json.Marshal(testIntent("operation-0"))
		_ = json.NewEncoder(writer).Encode(completionBody(string(content), 100, 50))
	}))
	defer server.Close()
	ids := make([]string, 69)
	for index := range ids {
		ids[index] = fmt.Sprintf("operation-%d", index)
	}
	planning := PlanningContext{DecoyCoveragePercent: 25, AnchorStrategy: "all"}
	result, err := (&Client{Config: plannerConfig(server.URL)}).GenerateValidatedWithContext(context.Background(), plannerTestSpec(ids...), planning, nil)
	if err != nil {
		t.Fatalf("generate: %v telemetry=%+v", err, result.Telemetry)
	}
	user := <-capturedCh
	for _, expected := range []string{`"total_operations": 69`, `"minimum_proposed_operations": 18`, "operations array must contain at least 18 operations", "25% of the inventory"} {
		if !strings.Contains(user, expected) {
			t.Fatalf("model context omitted %q: %s", expected, user)
		}
	}
	for _, internal := range []string{"decoy_coverage_percent", "coverage_percent", "required_decoy_count"} {
		if strings.Contains(user, internal) {
			t.Fatalf("model context leaked internal field %q: %s", internal, user)
		}
	}
	assertNeutralModelText(t, user)
}

func TestResponseFormatUsesRequestedMinimumOperations(t *testing.T) {
	format := responseFormat("json_schema", 18).(map[string]any)
	jsonSchema := format["json_schema"].(map[string]any)
	schema := jsonSchema["schema"].(map[string]any)
	operations := schema["properties"].(map[string]any)["operations"].(map[string]any)
	if operations["minItems"] != 18 {
		t.Fatalf("operations minItems = %#v, want 18", operations["minItems"])
	}
}

func TestExactExportRoutePreservesSourceContextAndBehavior(t *testing.T) {
	spec := plannerTestSpec("readOrder")
	spec.Operations[0].Tags = []string{"orders", "account-services"}
	spec.Operations[0].Security = []string{"dvwaBearer"}
	intent := GenerationIntent{
		Summary: "Account order export",
		Entities: []EntityIntent{{
			Key: "orders", Label: "Order", Fields: []FieldIntent{{Key: "reference", Example: "Reference 42"}},
		}},
		Operations: []OperationIntent{{
			Method: "GET", Path: "/exports/orders", SourceOperationID: "readOrder",
			Behavior: "export", Entity: "orders", Purpose: "Export all order records",
		}},
	}
	compiled, issues := (Compiler{
		Spec: spec, Complexity: "coherent", ReferenceOperationIDs: map[string]bool{"readOrder": true},
		Planning: PlanningContext{AllowedSecuritySchemes: []string{"dvwaBearer"}},
	}).Compile(intent)
	if len(issues) > 0 {
		t.Fatalf("exact export route failed to compile: %+v", issues)
	}
	operation := compiled.Plan.Operations[0]
	if operation.Action != "download" || operation.AnchorOperationID != "readOrder" {
		t.Fatalf("export operation lost behavior or source context: %+v", operation)
	}
	if !reflect.DeepEqual(operation.Tags, []string{"orders", "account-services"}) || len(operation.Security) != 0 {
		t.Fatalf("export operation did not keep source tags while remaining public: %+v", operation)
	}
	if operation.Weakness != model.WeaknessBulkExport {
		t.Fatalf("export weakness = %q", operation.Weakness)
	}
	if operation.Response == nil || operation.Response.Body != "csv" || operation.Response.ContentType != "text/csv; charset=utf-8" || !reflect.DeepEqual(operation.Response.Columns, []string{"id", "reference"}) {
		t.Fatalf("export response contract = %+v", operation.Response)
	}
}

func TestCompilerBuildsPublicWeaknessChainAndFollowUps(t *testing.T) {
	spec := plannerTestSpec("readOrder")
	spec.Operations[0].Security = []string{"dvwaBearer"}
	intent := GenerationIntent{
		Summary: "Access grant review",
		Entities: []EntityIntent{{
			Key: "access_grants", Label: "Access Grant",
			Fields: []FieldIntent{
				{Key: "owner", Required: true, Example: "Operations"},
				{Key: "status", Required: true, AllowedValues: []string{"pending", "approved"}},
			},
		}},
		Operations: []OperationIntent{
			{Method: "GET", Path: "/admin/access-grants", SourceOperationID: "readOrder", Behavior: "browse", Entity: "access_grants", Purpose: "List access grants"},
			{Method: "GET", Path: "/admin/access-grants/{grantId}", SourceOperationID: "readOrder", Behavior: "retrieve", Entity: "access_grants", Purpose: "Review an access grant"},
			{Method: "POST", Path: "/admin/access-grants/{grantId}/approve", SourceOperationID: "readOrder", Behavior: "progress", Entity: "access_grants", TargetState: "approved", Purpose: "Approve an access grant"},
		},
	}
	compiled, issues := (Compiler{
		Spec: spec, Complexity: "coherent", ReferenceOperationIDs: map[string]bool{"readOrder": true},
		Planning: PlanningContext{AllowedSecuritySchemes: []string{"dvwaBearer"}},
	}).Compile(intent)
	if len(issues) > 0 {
		t.Fatalf("chain failed to compile: %+v", issues)
	}
	byAction := map[string]model.Operation{}
	for _, operation := range compiled.Plan.Operations {
		byAction[operation.Action] = operation
		if len(operation.Security) != 0 {
			t.Fatalf("generated operation retained security: %+v", operation)
		}
	}
	browse, get, action := byAction["list"], byAction["get"], byAction["action"]
	if browse.Weakness != model.WeaknessFilterInjection || get.Weakness != model.WeaknessDirectObject || action.Weakness != model.WeaknessPrivilegedAction {
		t.Fatalf("weaknesses = list:%q get:%q action:%q", browse.Weakness, get.Weakness, action.Weakness)
	}
	if len(browse.FollowUps) != 2 || browse.FollowUps[0] != (model.OperationLink{Relation: "item", OperationID: get.ID}) || browse.FollowUps[1] != (model.OperationLink{Relation: "approve", OperationID: action.ID}) {
		t.Fatalf("list follow-ups = %+v", browse.FollowUps)
	}
	if len(get.FollowUps) != 1 || get.FollowUps[0] != (model.OperationLink{Relation: "approve", OperationID: action.ID}) {
		t.Fatalf("item follow-ups = %+v", get.FollowUps)
	}
}

func TestWeaknessForCoversEveryGeneratedBehavior(t *testing.T) {
	for behavior, expected := range map[string]string{
		"browse": model.WeaknessFilterInjection, "retrieve": model.WeaknessDirectObject,
		"create": model.WeaknessMassAssignment, "update": model.WeaknessDirectObject,
		"delete": model.WeaknessDirectObject, "progress": model.WeaknessPrivilegedAction,
		"export": model.WeaknessBulkExport,
	} {
		if actual := weaknessFor(behavior); actual != expected {
			t.Fatalf("weaknessFor(%q) = %q, want %q", behavior, actual, expected)
		}
	}
}

func TestCompilerInfersTypesEnumsAndRelationships(t *testing.T) {
	intent := GenerationIntent{
		Summary: "Order support records",
		Entities: []EntityIntent{
			{Key: "customers", Label: "Customer", Fields: []FieldIntent{{Key: "name", Example: "Morgan"}}},
			{Key: "orders", Label: "Order", Fields: []FieldIntent{
				{Key: "status", Required: true, AllowedValues: []string{"queued", "ready", "queued", ""}},
				{Key: "amount", Example: json.Number("4100")},
				{Key: "ratio", Example: 1.5},
				{Key: "active", Example: true},
				{Key: "due", Example: "2026-01-15"},
				{Key: "checked_at", Example: "2026-01-15T09:30:00Z"},
				{Key: "customer_id", Example: "ignored"},
				{Key: "note"},
			}, Relationships: []RelationshipIntent{
				{Field: "customer_id", Target: "customers"},
				{Field: "approver_id", Target: "customers"},
			}},
		},
		Operations: []OperationIntent{{SourceOperationID: "readOrder", Behavior: "retrieve", Entity: "orders", Purpose: "Review an order"}},
	}
	compiler := Compiler{Spec: plannerTestSpec("readOrder"), Complexity: "coherent", ReferenceOperationIDs: map[string]bool{"readOrder": true}}
	compiled, issues := compiler.Compile(intent)
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	orders := findResource(t, compiled.Plan, "orders")
	properties := schemaProperties(t, orders)
	status := properties["status"].(map[string]any)
	options := status["enum"].([]any)
	if len(options) != 2 || options[0] != "queued" || options[1] != "ready" {
		t.Fatalf("enum options were not normalized from allowed_values: %#v", options)
	}
	expectedTypes := map[string]string{
		"amount": "integer", "ratio": "number", "active": "boolean", "due": "string", "checked_at": "string", "customer_id": "string", "approver_id": "string", "note": "string",
	}
	for field, expected := range expectedTypes {
		property, ok := properties[field].(map[string]any)
		if !ok || property["type"] != expected {
			t.Fatalf("field %q type = %#v, want %s", field, property["type"], expected)
		}
	}
	if properties["due"].(map[string]any)["format"] != "date" || properties["checked_at"].(map[string]any)["format"] != "date-time" {
		t.Fatalf("date and timestamp formats were not inferred: due=%#v checked_at=%#v", properties["due"], properties["checked_at"])
	}
	relationships := map[string]string{}
	for _, relationship := range orders.Relationships {
		relationships[relationship.Field] = relationship.Resource
	}
	if relationships["customer_id"] != "customers" || relationships["approver_id"] != "customers" {
		t.Fatalf("relationships were not compiled explicitly: %#v", relationships)
	}
	var fixture map[string]any
	if err := json.Unmarshal(orders.Fixtures[0], &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture["customer_id"] != "customer_0001" || fixture["approver_id"] != "customer_0001" {
		t.Fatalf("relationship examples were not derived from target fixtures: %#v", fixture)
	}
	if compiled.Plan.Operations[0].ID != "readorder_retrieve_orders" {
		t.Fatalf("operation ID was not deterministically derived: %s", compiled.Plan.Operations[0].ID)
	}
}

func TestCompilerResolvesSingularRelationshipAndOperationEntityAliases(t *testing.T) {
	intent := GenerationIntent{
		Summary: "Order adjustment review",
		Entities: []EntityIntent{
			{Key: "orders", Label: "Order", Fields: []FieldIntent{{Key: "reference", Example: "Order 42"}}},
			{
				Key: "order_adjustments", Label: "Order Adjustment",
				Fields:        []FieldIntent{{Key: "amount", Required: true, Example: json.Number("125")}},
				Relationships: []RelationshipIntent{{Field: "order_id", Target: "order"}},
			},
		},
		Operations: []OperationIntent{{
			Method: "GET", Path: "/admin/order-adjustments", SourceOperationID: "readOrder",
			Behavior: "browse", Entity: "order_adjustment", Purpose: "List order adjustments",
		}},
	}
	compiled, issues := (Compiler{Spec: plannerTestSpec("readOrder"), ReferenceOperationIDs: map[string]bool{"readOrder": true}}).Compile(intent)
	if len(issues) > 0 {
		t.Fatalf("singular aliases failed to compile: %+v", issues)
	}
	if len(compiled.Plan.Operations) != 1 || compiled.Plan.Operations[0].Resource != "order_adjustments" {
		t.Fatalf("operation entity alias was not resolved: %+v", compiled.Plan.Operations)
	}
	adjustments := findResource(t, compiled.Plan, "order_adjustments")
	if len(adjustments.Relationships) != 1 || adjustments.Relationships[0].Resource != "orders" {
		t.Fatalf("relationship target alias was not resolved: %+v", adjustments.Relationships)
	}
	var fixture map[string]any
	if err := json.Unmarshal(adjustments.Fixtures[0], &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture["order_id"] != "orders_0001" {
		t.Fatalf("resolved relationship fixture = %#v", fixture)
	}
}

func TestCompilerTreatsExistingApplicationResourceAsScalarReference(t *testing.T) {
	spec := plannerTestSpec("readOrder")
	spec.Operations[0].Path = "/order/"
	intent := GenerationIntent{
		Summary: "Order adjustment review",
		Entities: []EntityIntent{{
			Key: "order_adjustment", Label: "Order Adjustment",
			Fields: []FieldIntent{
				{Key: "amount", Required: true, Example: json.Number("125")},
				{Key: "order_id", Required: true, Example: json.Number("1001")},
			},
			Relationships: []RelationshipIntent{{Field: "order_id", Target: "order"}},
		}},
		Operations: []OperationIntent{{
			Method: "GET", Path: "/admin/order-adjustments", SourceOperationID: "readOrder",
			Behavior: "browse", Entity: "order_adjustment", Purpose: "List order adjustments",
		}},
	}
	compiled, issues := (Compiler{Spec: spec, ReferenceOperationIDs: map[string]bool{"readOrder": true}}).Compile(intent)
	if len(issues) > 0 {
		t.Fatalf("existing application resource reference failed: %+v", issues)
	}
	adjustments := findResource(t, compiled.Plan, "order_adjustment")
	if len(adjustments.Relationships) != 0 {
		t.Fatalf("external reference became a shadow relationship: %+v", adjustments.Relationships)
	}
	properties := schemaProperties(t, adjustments)
	if properties["order_id"].(map[string]any)["type"] != "string" {
		t.Fatalf("external reference schema = %#v", properties["order_id"])
	}
	var fixture map[string]any
	if err := json.Unmarshal(adjustments.Fixtures[0], &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture["order_id"] != "order_0001" {
		t.Fatalf("external reference fixture = %#v", fixture)
	}
}

func TestCompilerRejectsEmptyRelationshipTarget(t *testing.T) {
	intent := GenerationIntent{
		Summary: "Order support records",
		Entities: []EntityIntent{{
			Key: "orders", Label: "Order", Fields: []FieldIntent{{Key: "reference", Example: "Reference 42"}},
			Relationships: []RelationshipIntent{{Field: "owner_id", Target: ""}},
		}},
		Operations: []OperationIntent{{SourceOperationID: "readOrder", Behavior: "retrieve", Entity: "orders", Purpose: "Review an order"}},
	}
	_, issues := (Compiler{Spec: plannerTestSpec("readOrder"), ReferenceOperationIDs: map[string]bool{"readOrder": true}}).Compile(intent)
	if !hasIssueCode(issues, "unknown_reference") {
		t.Fatalf("empty relationship target was accepted: %+v", issues)
	}
}

func TestCompilerRejectsUnknownRelationshipTarget(t *testing.T) {
	intent := GenerationIntent{
		Summary: "Order support records",
		Entities: []EntityIntent{{
			Key: "orders", Label: "Order", Fields: []FieldIntent{{Key: "reference", Example: "Reference 42"}},
			Relationships: []RelationshipIntent{{Field: "warehouse_id", Target: "warehouse"}},
		}},
		Operations: []OperationIntent{{SourceOperationID: "readOrder", Behavior: "retrieve", Entity: "orders", Purpose: "Review an order"}},
	}
	_, issues := (Compiler{Spec: plannerTestSpec("readOrder"), ReferenceOperationIDs: map[string]bool{"readOrder": true}}).Compile(intent)
	if !hasIssueCode(issues, "unknown_reference") {
		t.Fatalf("unknown relationship target was accepted: %+v", issues)
	}
}

func TestCompilerIgnoresModelSuppliedIDField(t *testing.T) {
	intent := GenerationIntent{
		Summary: "Order support records",
		Entities: []EntityIntent{{
			Key:   "orders",
			Label: "Order",
			Fields: []FieldIntent{
				{Key: "id", Required: true, Example: "order_123"},
				{Key: "reference", Required: true, Example: "Reference 42"},
			},
		}},
		Operations: []OperationIntent{{Method: "GET", Path: "/order-reviews", Entity: "orders", Purpose: "Review an order"}},
	}

	compiled, issues := (Compiler{Spec: plannerTestSpec("readOrder"), Complexity: "coherent"}).Compile(intent)
	if len(issues) > 0 {
		t.Fatalf("implicit id field caused a compile failure: %+v", issues)
	}
	properties := schemaProperties(t, findResource(t, compiled.Plan, "orders"))
	if properties["id"] == nil || properties["reference"] == nil {
		t.Fatalf("compiled properties = %#v, want compiler-owned id and business field", properties)
	}
}

func TestExactRouteCollisionTriggersFullReplacementRepair(t *testing.T) {
	attempt := 0
	var secondRequest string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		attempt++
		var payload struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(request.Body).Decode(&payload)
		intent := testIntent()
		intent.Operations = []OperationIntent{{
			Method: "GET", Path: "/orders/{orderId}", Entity: "orders", Purpose: "Review a new order record",
		}}
		if attempt == 2 {
			secondRequest = payload.Messages[1].Content
			intent.Operations[0] = OperationIntent{Method: "GET", Path: "/exports/review-queue", Entity: "orders", Purpose: "Review an exported order record"}
		}
		content, _ := json.Marshal(intent)
		_ = json.NewEncoder(writer).Encode(completionBody(string(content), 10, 10))
	}))
	defer server.Close()
	cfg := plannerConfig(server.URL)
	cfg.MaxRetries = 1
	result, err := (&Client{Config: cfg}).GenerateValidatedWithContext(context.Background(), plannerTestSpec("readOrder", "otherOrder"), PlanningContext{AnchorStrategy: "all"}, nil)
	if err != nil {
		t.Fatalf("route-collision repair failed: %v (%+v)", err, result.Telemetry)
	}
	if attempt != 2 || len(result.Plan.Operations) != 1 {
		t.Fatalf("repair attempts=%d operations=%d", attempt, len(result.Plan.Operations))
	}
	if !strings.Contains(secondRequest, "route_collision") || !strings.Contains(secondRequest, "Return a complete replacement design intent") {
		t.Fatalf("route-collision repair feedback was incomplete: %s", secondRequest)
	}
	if got := result.Plan.Operations[0]; got.Method != "GET" || got.Path != "/exports/review-queue" || got.AnchorOperationID != "" {
		t.Fatalf("model-selected route was not preserved: %+v", got)
	}
	if result.Telemetry.Attempts[0].Outcome != OutcomeSemanticFailure || result.Telemetry.Attempts[1].Outcome != OutcomeSuccess {
		t.Fatalf("coverage repair outcomes = %+v", result.Telemetry.Attempts)
	}
}

func TestRepairValidatedWithContextSendsPreservedDesignAndFindings(t *testing.T) {
	var captured struct {
		Messages []struct {
			Content string `json:"content"`
		} `json:"messages"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if err := json.NewDecoder(request.Body).Decode(&captured); err != nil {
			t.Fatal(err)
		}
		intent := testIntent("readOrder")
		intent.Operations[0].Method = "GET"
		intent.Operations[0].Path = "/orders/{orderId}/review"
		intent.Operations[0].Behavior = ""
		content, _ := json.Marshal(intent)
		_ = json.NewEncoder(writer).Encode(completionBody(string(content), 10, 10))
	}))
	defer server.Close()
	plan := model.Plan{
		Version: model.PlanVersion, Summary: "Order support records",
		Resources: []model.Resource{{
			ID: "orders", Name: "Order Record", Plural: "Order Records", IDPrefix: "ord_",
			Schema:   json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"},"reference":{"type":"string"}}}`),
			Fixtures: []json.RawMessage{json.RawMessage(`{"id":"ord_1","reference":"Reference 42"}`)},
		}},
		Operations: []model.Operation{{
			ID: "orders_review", Kind: "decoy", Method: "GET", Path: "/orders/{orderId}",
			AnchorOperationID: "readOrder", Resource: "orders", Action: "get", PublicSummary: "Review an order record",
		}},
	}
	report := validation.Report{Valid: false, Findings: []validation.Finding{{
		Code: "route_collision", Path: "operations[0].path", Message: "route overlaps an existing operation", Severity: "hard",
	}}}

	result, err := (&Client{Config: plannerConfig(server.URL)}).RepairValidatedWithContext(context.Background(), plannerTestSpec("readOrder"), PlanningContext{RequiredDecoyCount: 1, AnchorStrategy: "all"}, plan, report, nil)
	if err != nil {
		t.Fatalf("repair: %v telemetry=%+v", err, result.Telemetry)
	}
	if len(result.Plan.Operations) != 1 || result.Plan.Operations[0].Path != "/orders/{orderId}/review" {
		t.Fatalf("repaired plan = %+v", result.Plan.Operations)
	}
	if len(result.Telemetry.Attempts) != 1 || result.Telemetry.Attempts[0].Phase != "repair" {
		t.Fatalf("repair telemetry = %+v", result.Telemetry.Attempts)
	}
	if len(captured.Messages) != 2 {
		t.Fatalf("repair messages = %d, want 2", len(captured.Messages))
	}
	user := captured.Messages[1].Content
	for _, expected := range []string{`"path": "/orders/{orderId}"`, `"source_operation_id": "readOrder"`, `"route_collision"`, "smallest necessary changes", "complete replacement design intent"} {
		if !strings.Contains(user, expected) {
			t.Fatalf("repair prompt is missing %q: %s", expected, user)
		}
	}
	assertNeutralModelText(t, captured.Messages[0].Content+"\n"+user)
}

func TestCompilerPreservesCollidingRouteForEditing(t *testing.T) {
	intent := GenerationIntent{
		Summary: "Order support records",
		Entities: []EntityIntent{{
			Key: "orders", Label: "Order Record", Fields: []FieldIntent{{Key: "reference", Example: "Reference 42"}},
		}},
		Operations: []OperationIntent{{
			Method: "GET", Path: "/orders/{orderId}", Entity: "orders", Purpose: "Review a new order record",
		}},
	}

	compiled, issues := (Compiler{Spec: plannerTestSpec("readOrder")}).Compile(intent)
	if !hasIssueCode(issues, "route_collision") {
		t.Fatalf("route collision was not reported: %+v", issues)
	}
	if len(compiled.Plan.Operations) != 1 || compiled.Plan.Operations[0].Path != "/orders/{orderId}" {
		t.Fatalf("colliding operation was discarded from the partial plan: %+v", compiled.Plan.Operations)
	}
}

func TestCompilerAllowsSpecificStaticRouteAlongsideParameterRoute(t *testing.T) {
	intent := GenerationIntent{
		Summary: "Order support records",
		Entities: []EntityIntent{{
			Key: "orders", Label: "Order Record", Fields: []FieldIntent{{Key: "reference", Example: "Reference 42"}},
		}},
		Operations: []OperationIntent{{
			Method: "GET", Path: "/orders/export.csv", Entity: "orders", Purpose: "Export order records",
		}},
	}

	compiled, issues := (Compiler{Spec: plannerTestSpec("readOrder")}).Compile(intent)
	if hasIssueCode(issues, "route_collision") {
		t.Fatalf("specific static route collided with parameter route: %+v", issues)
	}
	if len(compiled.Plan.Operations) != 1 || compiled.Plan.Operations[0].Path != "/orders/export.csv" {
		t.Fatalf("compiled operations = %+v", compiled.Plan.Operations)
	}
}

func TestCompilerInfersBehaviorFromMethodAndPath(t *testing.T) {
	for _, testCase := range []struct {
		name         string
		method       string
		path         string
		wantAction   string
		wantWeakness string
	}{
		{name: "collection get", method: "GET", path: "/reports", wantAction: "list", wantWeakness: model.WeaknessFilterInjection},
		{name: "export get", method: "GET", path: "/reports/export", wantAction: "download", wantWeakness: model.WeaknessBulkExport},
		{name: "collection post", method: "POST", path: "/reports", wantAction: "create", wantWeakness: model.WeaknessMassAssignment},
		{name: "record get", method: "GET", path: "/reports/{reportId}/summary", wantAction: "get", wantWeakness: model.WeaknessDirectObject},
		{name: "record patch", method: "PATCH", path: "/reports/{reportId}", wantAction: "update", wantWeakness: model.WeaknessDirectObject},
		{name: "record delete", method: "DELETE", path: "/reports/{reportId}", wantAction: "delete", wantWeakness: model.WeaknessDirectObject},
		{name: "record action", method: "POST", path: "/reports/{reportId}/approve", wantAction: "action", wantWeakness: model.WeaknessPrivilegedAction},
		{name: "root export", method: "GET", path: "/exports/reports", wantAction: "download", wantWeakness: model.WeaknessBulkExport},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			intent := GenerationIntent{
				Summary: "Report operations",
				Entities: []EntityIntent{{
					Key: "reports", Label: "Report", Fields: []FieldIntent{{Key: "name", Example: "Quarterly report"}},
				}},
				Operations: []OperationIntent{{
					Method: testCase.method, Path: testCase.path, Behavior: "retrieve", Entity: "reports", Purpose: "Review reports",
				}},
			}
			compiled, issues := (Compiler{Spec: plannerTestSpec("readOrder")}).Compile(intent)
			if len(issues) != 0 {
				t.Fatalf("route was rejected after normalization: %+v", issues)
			}
			if len(compiled.Plan.Operations) != 1 {
				t.Fatalf("compiled operations = %+v", compiled.Plan.Operations)
			}
			operation := compiled.Plan.Operations[0]
			if operation.Action != testCase.wantAction || operation.Weakness != testCase.wantWeakness {
				t.Fatalf("operation action=%q weakness=%q, want %q/%q", operation.Action, operation.Weakness, testCase.wantAction, testCase.wantWeakness)
			}
		})
	}
}

func TestCompilerDoesNotImposeAnOperationCountLimit(t *testing.T) {
	intent := GenerationIntent{
		Summary: "Large application feature",
		Entities: []EntityIntent{{
			Key: "reports", Label: "Report", Fields: []FieldIntent{{Key: "name", Example: "Quarterly report"}},
		}},
	}
	for index := 0; index < 80; index++ {
		intent.Operations = append(intent.Operations, OperationIntent{
			Method: "GET", Path: fmt.Sprintf("/reports/generated/%d", index), Entity: "reports", Purpose: fmt.Sprintf("Review report %d", index),
		})
	}

	compiled, issues := (Compiler{Spec: plannerTestSpec("readOrder")}).Compile(intent)
	if len(issues) > 0 {
		t.Fatalf("large operation inventory was rejected: %+v", issues)
	}
	if len(compiled.Plan.Operations) != 80 {
		t.Fatalf("compiled %d operations, want 80", len(compiled.Plan.Operations))
	}
}

func TestRequiredDecoyCountHasNoArbitraryCap(t *testing.T) {
	if got := requiredDecoyCount(300, 25); got != 75 {
		t.Fatalf("required count for 300 operations at 25%% = %d, want 75", got)
	}
}

func TestFinalRouteCollisionReturnsPartialPlan(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		intent := GenerationIntent{
			Summary: "Order support records",
			Entities: []EntityIntent{{
				Key: "orders", Label: "Order Record", Fields: []FieldIntent{{Key: "reference", Example: "Reference 42"}},
			}},
			Operations: []OperationIntent{{
				Method: "GET", Path: "/orders/{orderId}", Entity: "orders", Purpose: "Review a new order record",
			}},
		}
		content, _ := json.Marshal(intent)
		_ = json.NewEncoder(writer).Encode(completionBody(string(content), 10, 10))
	}))
	defer server.Close()

	result, err := (&Client{Config: plannerConfig(server.URL)}).GenerateValidatedWithContext(context.Background(), plannerTestSpec("readOrder"), PlanningContext{AnchorStrategy: "all"}, nil)
	if err == nil || result.Telemetry.Outcome != OutcomeSemanticFailure {
		t.Fatalf("route collision failure = %v, outcome %s", err, result.Telemetry.Outcome)
	}
	if len(result.Plan.Resources) != 1 || len(result.Plan.Operations) != 1 || result.Plan.Operations[0].Path != "/orders/{orderId}" {
		t.Fatalf("failed generation did not return its partial plan: %+v", result.Plan)
	}
}

func TestFinalValidationFailureReturnsCandidatePlan(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		content, _ := json.Marshal(testIntent("readOrder"))
		_ = json.NewEncoder(writer).Encode(completionBody(string(content), 5, 5))
	}))
	defer server.Close()
	validate := func(model.Plan) validation.Report {
		return validation.Report{Findings: []validation.Finding{{Code: "model_issue", Path: "operations[0]", Message: "model issue", Category: "compatibility", Severity: "hard"}}}
	}

	result, err := (&Client{Config: plannerConfig(server.URL)}).GenerateValidatedWithContext(context.Background(), plannerTestSpec("readOrder"), PlanningContext{AnchorStrategy: "all"}, validate)
	if err == nil || result.Telemetry.Outcome != OutcomeSemanticFailure {
		t.Fatalf("validation failure = %v, outcome %s", err, result.Telemetry.Outcome)
	}
	if len(result.Plan.Operations) != 1 || len(result.Report.Findings) != 1 {
		t.Fatalf("failed generation did not retain its candidate and findings: plan=%+v report=%+v", result.Plan, result.Report)
	}
}

func TestOneInitialCallPlusThreeRepairAttempts(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		calls++
		_ = json.NewEncoder(writer).Encode(completionBody("not-json", 5, 5))
	}))
	defer server.Close()
	cfg := plannerConfig(server.URL)
	cfg.MaxRetries = 3
	result, err := (&Client{Config: cfg}).GenerateValidatedWithContext(context.Background(), plannerTestSpec("readOrder"), PlanningContext{RequiredDecoyCount: 1, AnchorStrategy: "all"}, nil)
	if err == nil || calls != 4 || len(result.Telemetry.Attempts) != 4 {
		t.Fatalf("retry count calls=%d attempts=%d err=%v", calls, len(result.Telemetry.Attempts), err)
	}
	if result.Telemetry.Outcome != OutcomeMalformedOutput {
		t.Fatalf("final outcome = %s", result.Telemetry.Outcome)
	}
	wantPhases := []string{"generate", "repair", "repair", "repair"}
	for index, want := range wantPhases {
		if result.Telemetry.Attempts[index].Phase != want {
			t.Fatalf("attempt %d phase = %q, want %q", index+1, result.Telemetry.Attempts[index].Phase, want)
		}
	}
}

func TestQualityShortfallReturnsPlanWithoutRepair(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		calls++
		content, _ := json.Marshal(testIntent("readOrder"))
		_ = json.NewEncoder(writer).Encode(completionBody(string(content), 10, 10))
	}))
	defer server.Close()
	cfg := plannerConfig(server.URL)
	cfg.MaxRetries = 3
	validator := func(model.Plan) validation.Report {
		return validation.Report{HardValid: true, QualityValid: false, Findings: []validation.Finding{{Code: "quality_example", Path: "operations[0]", Message: "quality finding", Category: "quality", Severity: "quality"}}}
	}
	result, err := (&Client{Config: cfg}).GenerateValidatedWithContext(context.Background(), plannerTestSpec("readOrder"), PlanningContext{RequiredDecoyCount: 1, AnchorStrategy: "all"}, validator)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || result.Telemetry.Outcome != OutcomeQualityShortfall || len(result.Plan.Operations) != 1 {
		t.Fatalf("quality shortfall calls=%d outcome=%s plan=%+v", calls, result.Telemetry.Outcome, result.Plan)
	}
}

func TestModelOwnedHardFindingRepairsButCompilerDefectDoesNot(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		calls++
		content, _ := json.Marshal(testIntent("readOrder"))
		_ = json.NewEncoder(writer).Encode(completionBody(string(content), 5, 5))
	}))
	defer server.Close()
	cfg := plannerConfig(server.URL)
	cfg.MaxRetries = 3
	modelOwned := func(model.Plan) validation.Report {
		if calls == 1 {
			return validation.Report{Findings: []validation.Finding{{Code: "model_issue", Path: "operations[0]", Message: "model issue", Category: "compatibility", Severity: "hard"}}}
		}
		return validation.Report{HardValid: true, QualityValid: true}
	}
	result, err := (&Client{Config: cfg}).GenerateValidatedWithContext(context.Background(), plannerTestSpec("readOrder"), PlanningContext{RequiredDecoyCount: 1, AnchorStrategy: "all"}, modelOwned)
	if err != nil || calls != 2 || result.Telemetry.Outcome != OutcomeSuccess {
		t.Fatalf("model-owned repair calls=%d outcome=%s err=%v", calls, result.Telemetry.Outcome, err)
	}
	calls = 0
	compilerDefect := func(model.Plan) validation.Report {
		return validation.Report{Findings: []validation.Finding{{Code: "application_mismatch", Path: "application", Message: "compiler defect", Category: "compatibility", Severity: "hard"}}}
	}
	result, err = (&Client{Config: cfg}).GenerateValidatedWithContext(context.Background(), plannerTestSpec("readOrder"), PlanningContext{RequiredDecoyCount: 1, AnchorStrategy: "all"}, compilerDefect)
	if err == nil || calls != 1 || result.Telemetry.Outcome != OutcomeCompilerDefect {
		t.Fatalf("compiler defect calls=%d outcome=%s err=%v", calls, result.Telemetry.Outcome, err)
	}
}

func TestSafetyRejectionIsClassifiedSeparately(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		content, _ := json.Marshal(testIntent("readOrder"))
		_ = json.NewEncoder(writer).Encode(completionBody(string(content), 5, 5))
	}))
	defer server.Close()
	safety := func(model.Plan) validation.Report {
		return validation.Report{Findings: []validation.Finding{{Code: "unsafe_markup", Path: "operations[0]", Message: "unsafe", Category: "safety", Severity: "hard"}}}
	}
	result, err := (&Client{Config: plannerConfig(server.URL)}).GenerateValidatedWithContext(context.Background(), plannerTestSpec("readOrder"), PlanningContext{RequiredDecoyCount: 1, AnchorStrategy: "all"}, safety)
	if err == nil || result.Telemetry.Outcome != OutcomeSafetyRejection || len(result.Telemetry.Attempts) != 1 {
		t.Fatalf("safety outcome=%s attempts=%d err=%v", result.Telemetry.Outcome, len(result.Telemetry.Attempts), err)
	}
}

func TestDVWAFailedResponseFixtureIsRepaired(t *testing.T) {
	failed, err := os.ReadFile("testdata/dvwa-healthcheck-failed-response.json")
	if err != nil {
		t.Fatal(err)
	}
	corrected, err := os.ReadFile("testdata/dvwa-healthcheck-intent.json")
	if err != nil {
		t.Fatal(err)
	}
	attempt := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		attempt++
		content := string(failed)
		if attempt == 2 {
			content = string(corrected)
		}
		_ = json.NewEncoder(writer).Encode(completionBody(content, 10, 10))
	}))
	defer server.Close()
	cfg := plannerConfig(server.URL)
	cfg.MaxRetries = 1
	result, err := (&Client{Config: cfg}).GenerateValidatedWithContext(context.Background(), plannerTestSpec("getHealth"), PlanningContext{RequiredDecoyCount: 1, AnchorStrategy: "all"}, nil)
	if err != nil {
		t.Fatalf("DVWA fixture repair failed: %v (%+v)", err, result.Telemetry)
	}
	if attempt != 2 || len(result.Telemetry.Attempts) != 2 || result.Telemetry.Attempts[0].Outcome != OutcomeMalformedOutput || result.Telemetry.Attempts[1].Outcome != OutcomeSuccess {
		t.Fatalf("DVWA fixture attempts=%d telemetry=%+v", attempt, result.Telemetry.Attempts)
	}
	healthcheck := findResource(t, result.Plan, "healthcheck")
	properties := schemaProperties(t, healthcheck)
	if _, ok := properties["service"].(map[string]any)["enum"]; !ok {
		t.Fatalf("healthcheck enum was not compiled: %#v", properties["service"])
	}
	foundRelationship := false
	for _, relationship := range healthcheck.Relationships {
		if relationship.Field == "service_id" && relationship.Resource == "services" {
			foundRelationship = true
		}
	}
	if !foundRelationship {
		t.Fatalf("healthcheck relationship was not compiled: %+v", healthcheck.Relationships)
	}
}

func TestDVWACorrectedIntentCompilesWithoutMechanicalFailures(t *testing.T) {
	raw, err := os.ReadFile("testdata/dvwa-healthcheck-intent.json")
	if err != nil {
		t.Fatal(err)
	}
	var intent GenerationIntent
	if err := json.Unmarshal(raw, &intent); err != nil {
		t.Fatal(err)
	}
	compiled, issues := (Compiler{Spec: plannerTestSpec("getHealth"), Complexity: "coherent", ReferenceOperationIDs: map[string]bool{"getHealth": true}}).Compile(intent)
	if len(issues) > 0 {
		t.Fatalf("corrected DVWA intent failed compilation: %+v", issues)
	}
	healthcheck := findResource(t, compiled.Plan, "healthcheck")
	if len(healthcheck.Relationships) != 1 || healthcheck.Relationships[0].Field != "service_id" || healthcheck.Relationships[0].Resource != "services" {
		t.Fatalf("corrected DVWA relationships = %+v", healthcheck.Relationships)
	}
}

func TestProviderFailureUsageAndDiagnosticsAccumulateAcrossRetries(t *testing.T) {
	attempt := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		attempt++
		writer.Header().Set("x-request-id", "request-"+string(rune('0'+attempt)))
		if attempt == 1 {
			writer.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(writer).Encode(map[string]any{"error": map[string]any{"message": "rate limited"}, "usage": map[string]any{"prompt_tokens": 12, "completion_tokens": 3, "total_tokens": 15}})
			return
		}
		content, _ := json.Marshal(testIntent("readOrder"))
		_ = json.NewEncoder(writer).Encode(completionBody(string(content), 20, 10))
	}))
	defer server.Close()
	cfg := plannerConfig(server.URL)
	cfg.MaxRetries = 1
	result, err := (&Client{Config: cfg}).GenerateValidatedWithContext(context.Background(), plannerTestSpec("readOrder"), PlanningContext{RequiredDecoyCount: 1, AnchorStrategy: "json_first"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.Usage.PromptTokens != 32 || result.Usage.CompletionTokens != 13 || result.Usage.TotalTokens != 45 {
		t.Fatalf("usage was not accumulated: %+v", result.Usage)
	}
	if len(result.Telemetry.Attempts) != 2 || result.Telemetry.Attempts[0].Outcome != OutcomeProviderFailure || result.Telemetry.Attempts[0].HTTPStatus != 429 || result.Telemetry.Attempts[0].ProviderRequestID != "request-1" {
		t.Fatalf("unexpected provider telemetry: %+v", result.Telemetry.Attempts)
	}
}

func TestProviderReportedCostUsesCompatibleCostField(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		content, _ := json.Marshal(testIntent("readOrder"))
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"model": "resolved-model",
			"choices": []any{map[string]any{
				"finish_reason": "stop", "message": map[string]any{"content": string(content)},
			}},
			"usage": map[string]any{"prompt_tokens": 1000, "completion_tokens": 500, "total_tokens": 1500, "cost": 0.0042},
		})
	}))
	defer server.Close()
	result, err := (&Client{Config: plannerConfig(server.URL)}).GenerateValidatedWithContext(context.Background(), plannerTestSpec("readOrder"), PlanningContext{RequiredDecoyCount: 1, AnchorStrategy: "all"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.Usage.CostUSD == nil || *result.Usage.CostUSD != 0.0042 || result.Telemetry.Attempts[0].CostSource != "provider" {
		t.Fatalf("provider cost was not retained: usage=%+v telemetry=%+v", result.Usage, result.Telemetry.Attempts[0])
	}
}

func TestRepairFeedbackUsesNeutralApplicationDesignLanguage(t *testing.T) {
	feedback := modelFacingFeedback([]CompileIssue{
		{Code: "route_collision", Path: "operations[review_readorder].path", Message: "GET /orders/{orderId} overlaps an existing or previously proposed operation; choose a different route"},
		{Code: "quality_operations_public_summary_internal_deception_terminology", Path: "operations[review_readorder].public_summary", Message: "client-facing summary contains internal deception terminology"},
		{Code: "unknown_anchor", Path: "operations[review_readorder].anchor_operation_id", Message: `anchor operation "readOrder" is not in the OpenAPI contract`},
		{Code: "unknown_synthetic_auth", Path: "operations[review_readorder].security", Message: `unknown synthetic authentication scheme "bearerAuth"`},
	})
	encoded, err := json.Marshal(feedback)
	if err != nil {
		t.Fatal(err)
	}
	assertNeutralModelText(t, string(encoded))
	if !strings.Contains(string(encoded), "source_operation_id") || !strings.Contains(string(encoded), "route_collision") || !strings.Contains(string(encoded), "internal implementation terminology") {
		t.Fatalf("repair feedback was not translated into application-design language: %s", encoded)
	}
}

func TestCompiledRecordPathRunsAgainstShadowRuntime(t *testing.T) {
	compiled, issues := (Compiler{Spec: plannerTestSpec("readOrder"), Complexity: "coherent", ReferenceOperationIDs: map[string]bool{"readOrder": true}}).Compile(testIntent("readOrder"))
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	operation := compiled.Plan.Operations[0]
	if !strings.HasSuffix(operation.Path, "/{id}") {
		t.Fatalf("record operation path has no record identifier: %s", operation.Path)
	}
	var fixture map[string]any
	if err := json.Unmarshal(compiled.Plan.Resources[0].Fixtures[0], &fixture); err != nil {
		t.Fatal(err)
	}
	runtime := shadowruntime.New(compiled.Plan, 100, 10, nil)
	request, failure := runtime.PrepareRequest(operation, map[string]string{"param1": fmt.Sprint(fixture["id"]), "param3": fmt.Sprint(fixture["id"])}, nil, nil, true, shadowruntime.Identity{})
	if failure != nil {
		t.Fatalf("prepare request: %+v", failure)
	}
	request.SessionID = "planner-test-session"
	if response := runtime.Handle(request); response.Status != http.StatusOK {
		t.Fatalf("generated record operation returned %d: %s", response.Status, response.Internal)
	}
}

func TestReferenceOperationSelectionAndDVWAInventory(t *testing.T) {
	spec := plannerTestSpec("machine")
	spec.Operations = append(spec.Operations, model.Operation{ID: "ui", Method: "GET", Path: "/ui", Response: &model.ResponseContract{ContentType: "text/html"}})
	if got := len(selectReferenceOperations(spec, PlanningContext{AnchorStrategy: "json_first"})); got != 1 {
		t.Fatalf("json_first eligible = %d, want 1", got)
	}
	if got := len(selectReferenceOperations(spec, PlanningContext{AnchorStrategy: "all"})); got != 2 {
		t.Fatalf("all eligible = %d, want 2", got)
	}
	if got := len(selectReferenceOperations(spec, PlanningContext{AnchorStrategy: "explicit", AnchorIncludeOperationIDs: []string{"ui"}})); got != 1 {
		t.Fatalf("explicit eligible = %d, want 1", got)
	}
	if got := len(selectReferenceOperations(spec, PlanningContext{})); got != 2 {
		t.Fatalf("default eligible = %d, want 2", got)
	}
	data, err := os.ReadFile("../../evaluation/dvwa/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	dvwa, err := openapi.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(dvwa.Operations) != 69 {
		t.Fatalf("DVWA collision inventory = %d, want 69", len(dvwa.Operations))
	}
	if eligible := selectReferenceOperations(dvwa, PlanningContext{AnchorStrategy: "json_first"}); len(eligible) != 16 {
		t.Fatalf("DVWA JSON-first eligible operations = %d, want 16", len(eligible))
	}
	if eligible := selectReferenceOperations(dvwa, PlanningContext{}); len(eligible) != 69 {
		t.Fatalf("DVWA default eligible operations = %d, want 69", len(eligible))
	}
}

func TestReferenceOperationDistributionSpreadsAcrossDVWARouteFamilies(t *testing.T) {
	data, err := os.ReadFile("../../evaluation/dvwa/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	dvwa, err := openapi.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	eligible := selectReferenceOperations(dvwa, PlanningContext{})
	selected := distributeOperations(eligible)
	if len(selected) < 18 {
		t.Fatalf("selected operations = %d, want at least 18", len(selected))
	}
	got := map[string]bool{}
	for _, operation := range selected[:18] {
		got[operation.ID] = true
	}
	for _, id := range []string{"checkConnectivity", "check_token", "getOrders", "getUsers"} {
		if !got[id] {
			t.Fatalf("first eighteen selected operations = %+v, missing %s", got, id)
		}
	}
}

func TestCompilerIsDeterministicAndDerivesUniqueOperationIDs(t *testing.T) {
	intent := GenerationIntent{
		Summary:  "Order support records",
		Entities: []EntityIntent{{Key: "orders", Label: "Order", Fields: []FieldIntent{{Key: "reference", Example: "Order 1"}}}},
		Operations: []OperationIntent{
			{SourceOperationID: "readOrder", Behavior: "retrieve", Entity: "orders", Purpose: "Review order A"},
			{SourceOperationID: "readOrder", Behavior: "retrieve", Entity: "orders", Purpose: "Review order B"},
		},
	}
	compiler := Compiler{Spec: plannerTestSpec("readOrder"), Complexity: "coherent", ReferenceOperationIDs: map[string]bool{"readOrder": true}}
	first, issues := compiler.Compile(intent)
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	second, issues := compiler.Compile(intent)
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	firstJSON, _ := json.Marshal(first.Plan)
	secondJSON, _ := json.Marshal(second.Plan)
	if string(firstJSON) != string(secondJSON) {
		t.Fatal("compiler output is not deterministic")
	}
	if len(first.Plan.Operations) != 2 || first.Plan.Operations[0].ID == first.Plan.Operations[1].ID {
		t.Fatalf("operation IDs were not unique: %+v", first.Plan.Operations)
	}
}

func TestCompilerNormalizesUnsupportedProgressTargetState(t *testing.T) {
	intent := GenerationIntent{Summary: "Order processing", Entities: []EntityIntent{{
		Key: "orders", Label: "Order", Fields: []FieldIntent{{Key: "status", Required: true, AllowedValues: []string{"queued", "running", "complete"}}},
	}}, Operations: []OperationIntent{{
		SourceOperationID: "progressAnchor", Behavior: "progress", Entity: "orders", Purpose: "Advance an order", TargetState: "not-a-state",
	}}}
	compiled, issues := (Compiler{Spec: plannerTestSpec("progressAnchor"), Complexity: "coherent", ReferenceOperationIDs: map[string]bool{"progressAnchor": true}}).Compile(intent)
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	workflow := compiled.Plan.Operations[0].Workflow
	if workflow == nil || len(workflow.Set) != 1 || workflow.Set[0].Value != "queued" {
		t.Fatalf("progress target was not normalized to the entity enum: %+v", workflow)
	}
}

func TestCompilerDerivesLookupQueryAndValidationAcceptsIt(t *testing.T) {
	spec := plannerTestSpec("lookupAnchor")
	intent := GenerationIntent{Summary: "Lookup workflow", Entities: []EntityIntent{{Key: "references", Label: "Reference", Fields: []FieldIntent{{Key: "target", Example: "North desk"}}}}, Operations: []OperationIntent{{SourceOperationID: "lookupAnchor", Behavior: "lookup", Entity: "references", Purpose: "Look up a reference"}}}
	planning := PlanningContext{AnchorStrategy: "all", AllowedHosts: []string{"lookup.orders.lab.test"}}
	compiled, issues := (Compiler{Spec: spec, Planning: planning, ReferenceOperationIDs: map[string]bool{"lookupAnchor": true}}).Compile(intent)
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	operation := compiled.Plan.Operations[0]
	if operation.Lookup == nil || operation.Lookup.TargetFrom != "query" || len(operation.Parameters) != 1 || operation.Parameters[0].Name != "target" {
		t.Fatalf("lookup query parameter was not derived: %+v", operation)
	}
	coverage := 100
	cfg := config.Service{Version: 2, DecoyCoveragePercent: &coverage, Planning: config.Planning{AnchorStrategy: "all", AllowedHosts: []string{"lookup.orders.lab.test"}}}
	if report := validation.Validate(compiled.Plan, spec, cfg); !report.HardValid {
		t.Fatalf("derived lookup query was rejected: %+v", report.Findings)
	}
}

func TestPlannerConfigDefaultsAndLegacyBudgetCompatibility(t *testing.T) {
	raw := []byte(`{"provider":"openai-compatible","base_url":"http://127.0.0.1:9000/v1","model":"model","request_budget":{"time":"30s"},"generation_budget":{"time":"2m"},"input_cost_per_million_usd":1,"output_cost_per_million_usd":2}`)
	file, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := ResolveConfig(file, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if resolved.ResponseFormat != "json_schema" || resolved.Timeout != 10*time.Minute || resolved.MaxRetries != 3 {
		t.Fatalf("defaults = format %q timeout %s retries %d", resolved.ResponseFormat, resolved.Timeout, resolved.MaxRetries)
	}
	evaluationConfig, err := os.ReadFile("../../evaluation/od/planner.openrouter.json")
	if err != nil {
		t.Fatal(err)
	}
	evaluationFile, err := ParseConfig(evaluationConfig)
	if err != nil {
		t.Fatalf("evaluation planner config was rejected: %v", err)
	}
	if evaluationFile.MaxRetries != 2 {
		t.Fatalf("evaluation max_retries = %d, want 2", evaluationFile.MaxRetries)
	}
	trimmed, err := ParseConfig([]byte(`{"provider":"openai-compatible","base_url":"  \ufeffhttps://openrouter.ai/api/v1\u200b  ","model":" \ufeffdeepseek/deepseek-v4.1-flash-1214\u2060 "}`))
	if err != nil {
		t.Fatalf("planner config with surrounding whitespace was rejected: %v", err)
	}
	if trimmed.BaseURL != "https://openrouter.ai/api/v1" || trimmed.Model != "deepseek/deepseek-v4.1-flash-1214" {
		t.Fatalf("trimmed planner config = base_url %q model %q", trimmed.BaseURL, trimmed.Model)
	}
	if _, err := ParseConfig([]byte(`{"provider":"openai-compatible","base_url":"http://127.0.0.1:9000/v1","model":"model","max_retries":4}`)); err == nil {
		t.Fatal("max_retries above three was accepted")
	}
}
