package discovery

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/lixiannn/otterly-deceptive/internal/model"
	"github.com/lixiannn/otterly-deceptive/internal/openapi"
)

const discoverySpec = `{
  "openapi":"3.0.3",
  "info":{"title":"Orders","version":"1","description":"Authoritative contract for the isolated OtterlyDeceptive demonstration."},
  "servers":[{"url":"https://production.example.invalid"}],
  "tags":[{"name":"orders","description":"Order workflows"}],
  "paths":{
    "/orders":{"get":{"operationId":"listOrders","summary":"List orders","tags":["orders"],"responses":{"200":{"description":"Order collection","content":{"application/json":{"schema":{"type":"array","items":{"$ref":"#/components/schemas/Order"}}}}}}}},
    "/orders/{orderId}":{"get":{"operationId":"getOrder"}}
  },
  "components":{"schemas":{"Order":{"type":"object","properties":{"id":{"type":"string"},"status":{"type":"string"}}}}}
}`

func discoveryPlan() model.Plan {
	return model.Plan{
		Version: model.PlanVersion,
		Summary: "Orders",
		Resources: []model.Resource{{
			ID: "orders", Name: "Order", Plural: "Orders", IDPrefix: "ord_",
			Schema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"},"status":{"type":"string"}}}`),
		}},
		Operations: []model.Operation{
			{ID: "list_orders", Kind: "genuine_shadow", Method: "GET", Path: "/orders", Resource: "orders", Action: "list"},
			{ID: "decoy_audit", Kind: "decoy", Method: "GET", Path: "/internal/orders/{batchId}/audit", AnchorOperationID: "listOrders", Resource: "orders", Action: "list", Description: "secret decoy description", Rationale: "secret rationale", Parameters: []model.Parameter{{Name: "status", In: "query", Schema: json.RawMessage(`{"type":"string"}`)}}},
		},
	}
}

func TestBuildAugmentsDiscoveryWithoutRevealingDecoys(t *testing.T) {
	spec, err := openapi.Parse([]byte(discoverySpec))
	if err != nil {
		t.Fatal(err)
	}
	document, err := Build(spec, discoveryPlan())
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	text := string(document)
	if strings.Contains(strings.ToLower(text), "decoy") || strings.Contains(text, "anchor_operation_id") || strings.Contains(text, "secret rationale") || strings.Contains(text, "production.example.invalid") {
		t.Fatalf("discovery document reveals deception metadata: %s", text)
	}
	var decoded map[string]any
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatal(err)
	}
	paths := decoded["paths"].(map[string]any)
	audit := paths["/internal/orders/{batchId}/audit"].(map[string]any)["get"].(map[string]any)
	tags, ok := audit["tags"].([]any)
	if !ok || len(tags) != 1 || tags[0] != "orders" {
		t.Fatalf("decoy tags did not inherit from anchor: %#v", audit["tags"])
	}
	parameters := audit["parameters"].([]any)
	if len(parameters) != 2 {
		t.Fatalf("generated parameters = %#v", parameters)
	}
	pathParam := parameters[0].(map[string]any)
	if pathParam["name"] != "batchId" || pathParam["in"] != "path" {
		t.Fatalf("generated path parameter = %#v", pathParam)
	}
	if security, ok := audit["security"].([]any); !ok || len(security) != 0 {
		t.Fatalf("generated public operation security = %#v", audit["security"])
	}
	if paths["/orders"].(map[string]any)["get"].(map[string]any)["operationId"] != "listOrders" {
		t.Fatal("genuine operation was modified")
	}
}

func TestBuildDocumentsFollowUpLinks(t *testing.T) {
	spec, err := openapi.Parse([]byte(discoverySpec))
	if err != nil {
		t.Fatal(err)
	}
	plan := discoveryPlan()
	plan.Application.Collection = model.CollectionConvention{ItemsField: "items"}
	item := model.Operation{
		ID: "decoy_audit_item", Kind: "decoy", Method: "GET", Path: "/internal/orders/{orderId}",
		AnchorOperationID: "listOrders", Resource: "orders", Action: "get", Description: "Review order audit",
	}
	plan.Operations[1].FollowUps = []model.OperationLink{{Relation: "item", OperationID: item.ID}}
	plan.Operations = append(plan.Operations, item)
	document, err := Build(spec, plan)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if strings.Contains(string(document), item.ID) {
		t.Fatalf("discovery leaked internal operation ID: %s", document)
	}
	var decoded map[string]any
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatal(err)
	}
	listEntry := decoded["paths"].(map[string]any)["/internal/orders/{batchId}/audit"].(map[string]any)["get"].(map[string]any)
	schema := listEntry["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	items := schema["properties"].(map[string]any)["items"].(map[string]any)
	links := items["items"].(map[string]any)["properties"].(map[string]any)["links"].(map[string]any)
	if links["type"] != "object" || links["additionalProperties"].(map[string]any)["type"] != "string" {
		t.Fatalf("follow-up link schema = %#v", links)
	}
}

func TestBuildUsesConsistentClientRepresentationWithoutMutatingSource(t *testing.T) {
	spec, err := openapi.Parse([]byte(discoverySpec))
	if err != nil {
		t.Fatal(err)
	}
	sourceDescription := spec.Raw["info"].(map[string]any)["description"]
	first, err := Build(spec, discoveryPlan())
	if err != nil {
		t.Fatal(err)
	}
	second, err := Build(spec, discoveryPlan())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("discovery output is not deterministic")
	}
	if spec.Raw["info"].(map[string]any)["description"] != sourceDescription {
		t.Fatal("Build() mutated the authoritative OpenAPI document")
	}
	lower := strings.ToLower(string(first))
	for _, marker := range []string{"otterly", "deception", "decoy", "shadow", "canary", "synthetic", "honeypot"} {
		if strings.Contains(lower, marker) {
			t.Fatalf("client discovery contains marker %q: %s", marker, first)
		}
	}
	var document map[string]any
	if err := json.Unmarshal(first, &document); err != nil {
		t.Fatal(err)
	}
	paths := document["paths"].(map[string]any)
	genuine := paths["/orders"].(map[string]any)["get"].(map[string]any)
	decoy := paths["/internal/orders/{batchId}/audit"].(map[string]any)["get"].(map[string]any)
	if decoy["operationId"] != "listInternalOrdersAudit" || strings.Contains(decoy["operationId"].(string), "_") {
		t.Fatalf("generated operationId does not match client naming conventions: %#v", decoy["operationId"])
	}
	if decoy["summary"] != "List orders" || genuine["summary"] != "List orders" {
		t.Fatalf("summary conventions differ: genuine=%#v decoy=%#v", genuine["summary"], decoy["summary"])
	}
	genuineResponse := genuine["responses"].(map[string]any)["200"].(map[string]any)
	decoyResponse := decoy["responses"].(map[string]any)["200"].(map[string]any)
	if genuineResponse["description"] != decoyResponse["description"] {
		t.Fatalf("response descriptions differ: genuine=%#v decoy=%#v", genuineResponse["description"], decoyResponse["description"])
	}
	genuineSchema := genuineResponse["content"].(map[string]any)["application/json"].(map[string]any)["schema"]
	decoySchema := decoyResponse["content"].(map[string]any)["application/json"].(map[string]any)["schema"]
	if !reflect.DeepEqual(genuineSchema, decoySchema) {
		t.Fatalf("response schema conventions differ: genuine=%#v decoy=%#v", genuineSchema, decoySchema)
	}
}

func TestBuildDisambiguatesGeneratedOperationIDCollision(t *testing.T) {
	spec, err := openapi.Parse([]byte(discoverySpec))
	if err != nil {
		t.Fatal(err)
	}
	plan := discoveryPlan()
	resource := plan.Resources[0]
	collision := publicOperationID(plan.Operations[1], resource)
	paths := spec.Raw["paths"].(map[string]any)
	paths["/orders"].(map[string]any)["get"].(map[string]any)["operationId"] = collision
	document, err := Build(spec, plan)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatal(err)
	}
	generated := decoded["paths"].(map[string]any)["/internal/orders/{batchId}/audit"].(map[string]any)["get"].(map[string]any)
	if generated["operationId"] != collision+"2" {
		t.Fatalf("generated operationId = %#v, want %q", generated["operationId"], collision+"2")
	}
	if decoded["paths"].(map[string]any)["/orders"].(map[string]any)["get"].(map[string]any)["operationId"] != collision {
		t.Fatal("existing operationId was modified")
	}
}

func TestBuildRejectsExplicitOperationIDCollision(t *testing.T) {
	spec, err := openapi.Parse([]byte(discoverySpec))
	if err != nil {
		t.Fatal(err)
	}
	plan := discoveryPlan()
	plan.Operations[1].PublicOperationID = "listOrders"
	if _, err := Build(spec, plan); err == nil {
		t.Fatal("Build() accepted an explicit operationId collision")
	}
}
