package shadow

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/model"
	"github.com/lixiannn/otterly-deceptive/internal/schema"
)

func testPlan() model.Plan {
	integerQuery := json.RawMessage(`{"type":"integer","minimum":0}`)
	return model.Plan{
		Version: model.PlanVersion, Complexity: "workflow", Summary: "Northstar order operations",
		Application: model.ApplicationProfile{
			DataDomains: []string{"northstar.acme.internal"}, AllowedHosts: []string{"metadata.northstar.acme.internal"},
			Collection: model.CollectionConvention{ItemsField: "items", TotalField: "total", HasMoreField: "has_more", NextCursorField: "next_cursor"},
			Errors:     model.ErrorConvention{Style: "nested"},
		},
		Resources: []model.Resource{
			{
				ID: "customers", Name: "Customer", Plural: "Customers", IDPrefix: "cus_",
				Schema:   json.RawMessage(`{"type":"object","required":["id","name"],"additionalProperties":false,"properties":{"id":{"type":"string"},"name":{"type":"string"}}}`),
				Fixtures: []json.RawMessage{json.RawMessage(`{"id":"cus_84a20c","name":"Alex Morgan"}`)},
			},
			{
				ID: "orders", Name: "Order", Plural: "Orders", IDPrefix: "ord_",
				Schema: json.RawMessage(`{"type":"object","required":["id","customer_id","status","amount"],"additionalProperties":false,"properties":{"id":{"type":"string"},"customer_id":{"type":"string"},"status":{"type":"string","enum":["queued","ready","dispatched"]},"amount":{"type":"integer","minimum":0}}}`),
				Fixtures: []json.RawMessage{
					json.RawMessage(`{"id":"ord_4f01","customer_id":"cus_84a20c","status":"queued","amount":4100}`),
					json.RawMessage(`{"id":"ord_4f02","customer_id":"cus_84a20c","status":"ready","amount":5200}`),
					json.RawMessage(`{"id":"ord_4f03","customer_id":"cus_84a20c","status":"dispatched","amount":6300}`),
					json.RawMessage(`{"id":"ord_4f04","customer_id":"cus_84a20c","status":"queued","amount":7400}`),
					json.RawMessage(`{"id":"ord_4f05","customer_id":"cus_84a20c","status":"ready","amount":8500}`),
				},
				Relationships: []model.Relationship{{Field: "customer_id", Resource: "customers", OnDelete: "restrict"}},
			},
			{
				ID: "audit_events", Name: "Audit event", Plural: "Audit events", IDPrefix: "evt_",
				Schema:        json.RawMessage(`{"type":"object","required":["id","order_id","action"],"additionalProperties":false,"properties":{"id":{"type":"string"},"order_id":{"type":"string"},"action":{"type":"string"}}}`),
				Fixtures:      []json.RawMessage{json.RawMessage(`{"id":"evt_0a71","order_id":"ord_4f02","action":"created"}`)},
				Relationships: []model.Relationship{{Field: "order_id", Resource: "orders", OnDelete: "cascade"}},
			},
			{
				ID: "jobs", Name: "Job", Plural: "Jobs", IDPrefix: "job_",
				Schema: json.RawMessage(`{"type":"object","required":["id","order_id","status","detail"],"additionalProperties":false,"properties":{"id":{"type":"string"},"order_id":{"type":"string"},"status":{"type":"string","enum":["queued","running","completed"]},"detail":{"type":"string"},"created_at":{"type":"string"},"updated_at":{"type":"string"}}}`),
				Job: &model.JobPolicy{
					StatusField: "status", CreatedField: "created_at", UpdatedField: "updated_at",
					InitialStatus: "queued", RunningStatus: "running", CompletedStatus: "completed",
					RunningAfter: 5, CompletedAfter: 20, MaxPerSession: 2, RetentionSeconds: 60, PollLimit: 2, RetryAfterSeconds: 3,
				},
			},
		},
		Operations: []model.Operation{
			{
				ID: "list_orders", Kind: "genuine_shadow", Method: "GET", Path: "/orders", Resource: "orders", Action: "list",
				Parameters: []model.Parameter{
					{Name: "status", In: "query", Schema: json.RawMessage(`{"type":"string","enum":["queued","ready","dispatched"]}`)},
					{Name: "page", In: "query", Schema: integerQuery}, {Name: "size", In: "query", Schema: integerQuery},
				},
				List: &model.ListPolicy{Filters: []string{"status"}, Pagination: &model.Pagination{Style: "page", PageParameter: "page", SizeParameter: "size", DefaultLimit: 2, MaxLimit: 5}},
			},
			{ID: "get_order", Kind: "genuine_shadow", Method: "GET", Path: "/orders/{orderId}", Resource: "orders", Action: "get", Parameters: []model.Parameter{{Name: "orderId", In: "path", Required: true, Schema: json.RawMessage(`{"type":"string"}`)}}},
			{ID: "create_order", Kind: "genuine_shadow", Method: "POST", Path: "/orders", Resource: "orders", Action: "create"},
			{ID: "update_order", Kind: "genuine_shadow", Method: "PATCH", Path: "/orders/{orderId}", Resource: "orders", Action: "update", Parameters: []model.Parameter{{Name: "orderId", In: "path", Required: true, Schema: json.RawMessage(`{"type":"string"}`)}}},
			{ID: "delete_order", Kind: "genuine_shadow", Method: "DELETE", Path: "/orders/{orderId}", Resource: "orders", Action: "delete", Parameters: []model.Parameter{{Name: "orderId", In: "path", Required: true, Schema: json.RawMessage(`{"type":"string"}`)}}},
			{ID: "delete_customer", Kind: "genuine_shadow", Method: "DELETE", Path: "/customers/{customerId}", Resource: "customers", Action: "delete", Parameters: []model.Parameter{{Name: "customerId", In: "path", Required: true, Schema: json.RawMessage(`{"type":"string"}`)}}},
			{ID: "list_audit", Kind: "genuine_shadow", Method: "GET", Path: "/internal/audit-events", Resource: "audit_events", Action: "list"},
			{
				ID: "approve_order", Kind: "decoy", Method: "POST", Path: "/internal/orders/{orderId}/approve", Resource: "orders", Action: "action",
				Parameters: []model.Parameter{{Name: "orderId", In: "path", Required: true, Schema: json.RawMessage(`{"type":"string"}`)}},
				Workflow: &model.Workflow{
					Require: []model.Condition{{Field: "status", In: []any{"queued"}}},
					Set:     []model.FieldValue{{Field: "status", From: "literal", Value: "ready"}},
					Create:  []model.RelatedCreate{{Resource: "audit_events", Values: map[string]model.FieldValue{"order_id": {From: "path"}, "action": {From: "literal", Value: "approved"}}}},
				},
			},
			{
				ID: "export_orders", Kind: "decoy", Method: "GET", Path: "/internal/orders/export", Resource: "orders", Action: "download",
				Response: &model.ResponseContract{Body: "csv", ContentType: "text/csv; charset=utf-8", Columns: []string{"id", "status", "amount"}, MaxRows: 3},
			},
			{
				ID: "cursor_orders", Kind: "decoy", Method: "GET", Path: "/internal/orders/cursor", Resource: "orders", Action: "list",
				Parameters: []model.Parameter{{Name: "status", In: "query", Schema: json.RawMessage(`{"type":"string"}`)}, {Name: "limit", In: "query", Schema: integerQuery}, {Name: "cursor", In: "query", Schema: json.RawMessage(`{"type":"string"}`)}},
				List:       &model.ListPolicy{Filters: []string{"status"}, Pagination: &model.Pagination{Style: "cursor", CursorParameter: "cursor", LimitParameter: "limit", DefaultLimit: 2, MaxLimit: 4}},
			},
			{
				ID: "generated_orders", Kind: "decoy", Method: "GET", Path: "/internal/orders/archive", Resource: "orders", Action: "list",
				Parameters: []model.Parameter{{Name: "limit", In: "query", Schema: integerQuery}, {Name: "offset", In: "query", Schema: integerQuery}},
				List: &model.ListPolicy{
					GeneratedItems: 12, Series: []model.SeriesField{{Field: "amount", Start: 100, Step: 10}},
					Pagination: &model.Pagination{Style: "offset", LimitParameter: "limit", OffsetParameter: "offset", DefaultLimit: 5, MaxLimit: 5},
				},
			},
			{
				ID: "issue_token", Kind: "decoy", Method: "GET", Path: "/internal/session-token", Action: "fixed", CredentialField: "access_token",
				Response: &model.ResponseContract{Body: "fixed", Schema: json.RawMessage(`{"type":"object","required":["access_token","scope"],"additionalProperties":false,"properties":{"access_token":{"type":"string"},"scope":{"type":"string"}}}`), Fixture: json.RawMessage(`{"scope":"orders:read"}`)},
			},
			{
				ID: "resolve_metadata", Kind: "decoy", Method: "GET", Path: "/internal/metadata", Action: "lookup",
				Parameters: []model.Parameter{{Name: "target", In: "query", Required: true, Schema: json.RawMessage(`{"type":"string"}`)}},
				Lookup:     &model.LookupPolicy{TargetField: "target", TargetFrom: "query", AllowedHosts: []string{"metadata.northstar.acme.internal"}, Results: []model.LookupCase{{Host: "metadata.northstar.acme.internal", Body: json.RawMessage(`{"region":"eu-west-2"}`)}}},
			},
			{ID: "create_job", Kind: "genuine_shadow", Method: "POST", Path: "/jobs", Resource: "jobs", Action: "create"},
			{ID: "get_job", Kind: "genuine_shadow", Method: "GET", Path: "/jobs/{jobId}", Resource: "jobs", Action: "get", Parameters: []model.Parameter{{Name: "jobId", In: "path", Required: true, Schema: json.RawMessage(`{"type":"string"}`)}}},
		},
	}
}

func handlePrepared(t *testing.T, runtime *Runtime, operation model.Operation, sessionID string, params map[string]string, query map[string][]string, body string) Response {
	t.Helper()
	raw := []byte(body)
	if body == "" {
		raw = nil
	}
	request, failure := runtime.PrepareRequest(operation, params, query, raw, true, Identity{})
	if failure != nil {
		return *failure
	}
	request.SessionID = sessionID
	return runtime.Handle(request)
}

func responseItems(t *testing.T, response Response) []map[string]any {
	t.Helper()
	if response.Status != 200 {
		t.Fatalf("list status = %d, body=%+v", response.Status, response.Body)
	}
	body, ok := response.Body.(map[string]any)
	if !ok {
		t.Fatalf("collection response = %#v", response.Body)
	}
	rawItems, _ := body["items"].([]any)
	items := make([]map[string]any, 0, len(rawItems))
	for _, item := range rawItems {
		items = append(items, item.(map[string]any))
	}
	return items
}

func TestFixedLookupErrorsAndAuthorizationAreCoherent(t *testing.T) {
	plan := testPlan()
	runtime := New(plan, 20, 10, nil)
	unavailable := runtime.Handle(Request{Operation: plan.Operations[11]})
	if unavailable.Status != 503 {
		t.Fatalf("missing session status = %d", unavailable.Status)
	}
	credential := runtime.Handle(Request{SessionID: "one", Operation: plan.Operations[11], IssueCredential: func() (string, error) { return "opaque-credential", nil }})
	if credential.Status != 200 || credential.Body.(map[string]any)["access_token"] != "opaque-credential" {
		t.Fatalf("credential response = %d %+v", credential.Status, credential.Body)
	}
	broken := plan.Operations[11]
	brokenResponse := *broken.Response
	brokenResponse.Fixture = json.RawMessage(`[]`)
	broken.Response = &brokenResponse
	if response := runtime.Handle(Request{SessionID: "one", Operation: broken, IssueCredential: func() (string, error) { return "opaque", nil }}); response.Status != 500 {
		t.Fatalf("invalid fixed response status = %d", response.Status)
	}
	failure := runtime.Handle(Request{SessionID: "one", Operation: plan.Operations[11], IssueCredential: func() (string, error) { return "", errors.New("registry saturated") }})
	encoded, _ := json.Marshal(failure.Body)
	if failure.Status != 503 || strings.Contains(strings.ToLower(string(encoded)), "registry") || strings.Contains(strings.ToLower(string(encoded)), "synthetic") {
		t.Fatalf("credential failure leaked internals: %d %s", failure.Status, encoded)
	}
	if response := handlePrepared(t, runtime, plan.Operations[0], "one", nil, map[string][]string{"size": {"99"}}, ""); response.Status != 400 {
		t.Fatalf("oversized page limit = %d %+v", response.Status, response.Body)
	}

	protected := plan.Operations[0]
	protected.Security = []string{"bearerAuth"}
	if _, failure := runtime.PrepareRequest(protected, nil, nil, nil, true, Identity{}); failure == nil || failure.Status != 401 {
		t.Fatalf("missing authorization = %+v", failure)
	}
	if _, failure := runtime.PrepareRequest(protected, nil, nil, nil, true, Identity{Presented: true, Authenticated: true, Scheme: "apiKey"}); failure == nil || failure.Status != 403 {
		t.Fatalf("wrong authorization scheme = %+v", failure)
	}
}

func TestErrorProfilesAndRequestSanitisation(t *testing.T) {
	for _, test := range []struct {
		style       string
		contentType string
		field       string
	}{
		{"nested", "application/json", "error"},
		{"flat", "application/json", "code"},
		{"problem", "application/problem+json", "status"},
	} {
		t.Run(test.style, func(t *testing.T) {
			plan := testPlan()
			plan.Application.Errors = model.ErrorConvention{Style: test.style}
			runtime := New(plan, 20, 10, nil)
			response := handlePrepared(t, runtime, plan.Operations[1], "one", map[string]string{"param1": "missing"}, nil, "")
			if response.Status != 404 || response.ContentType != test.contentType {
				t.Fatalf("error response = %d %q %+v", response.Status, response.ContentType, response.Body)
			}
			if _, ok := response.Body.(map[string]any)[test.field]; !ok {
				t.Fatalf("error profile %s missing %q: %+v", test.style, test.field, response.Body)
			}
		})
	}

	plan := testPlan()
	runtime := New(plan, 20, 10, nil)
	response := handlePrepared(t, runtime, plan.Operations[2], "sanitized", nil, nil, `{"customer_id":"cus_84a20c","status":"queued","amount":1200,"password":"must-not-store","nested":{"api_key":"no"}}`)
	if response.Status != 201 {
		t.Fatalf("create status = %d, body=%+v", response.Status, response.Body)
	}
	encoded, _ := json.Marshal(response.Body)
	if strings.Contains(string(encoded), "must-not-store") || strings.Contains(string(encoded), "api_key") {
		t.Fatalf("shadow retained sensitive input: %s", encoded)
	}
	if err := schema.Validate(plan.Resources[1].Schema, response.Body); err != nil {
		t.Fatalf("response does not conform to resource schema: %v", err)
	}
	for _, bad := range [][]byte{[]byte(`{"customer_id":`), []byte(`{"customer_id":"cus_84a20c","status":"invalid","amount":1}`), []byte(`[]`)} {
		if _, failure := runtime.PrepareRequest(plan.Operations[2], nil, nil, bad, true, Identity{}); failure == nil || failure.Status != 400 {
			t.Fatalf("malformed body accepted: %s => %+v", bad, failure)
		}
	}
	if _, failure := runtime.PrepareRequest(plan.Operations[2], nil, nil, []byte(`{"customer_id":"cus_84a20c"}`), false, Identity{}); failure == nil || failure.Status != 413 {
		t.Fatalf("incomplete body = %+v", failure)
	}
}

func TestCRUDStableIDsAndSessionIsolation(t *testing.T) {
	plan := testPlan()
	runtime := New(plan, 20, 10, nil)
	created := handlePrepared(t, runtime, plan.Operations[2], "one", nil, nil, `{"customer_id":"cus_84a20c","status":"queued","amount":1200}`)
	if created.Status != 201 || created.Headers["Location"] == "" {
		t.Fatalf("create = %d headers=%+v body=%+v", created.Status, created.Headers, created.Body)
	}
	id := created.Body.(map[string]any)["id"].(string)
	fetched := handlePrepared(t, runtime, plan.Operations[1], "one", map[string]string{"param1": id}, nil, "")
	if fetched.Status != 200 || fetched.Body.(map[string]any)["id"] != id {
		t.Fatalf("created record is not stable: %d %+v", fetched.Status, fetched.Body)
	}
	updated := handlePrepared(t, runtime, plan.Operations[3], "one", map[string]string{"param1": id}, nil, `{"status":"dispatched"}`)
	if updated.Status != 200 || updated.Body.(map[string]any)["status"] != "dispatched" || updated.Body.(map[string]any)["id"] != id {
		t.Fatalf("update = %d %+v", updated.Status, updated.Body)
	}
	isolated := handlePrepared(t, runtime, plan.Operations[1], "two", map[string]string{"param1": id}, nil, "")
	if isolated.Status != 404 {
		t.Fatalf("session state leaked: %d %+v", isolated.Status, isolated.Body)
	}
	if deleted := handlePrepared(t, runtime, plan.Operations[4], "one", map[string]string{"param1": id}, nil, ""); deleted.Status != 204 {
		t.Fatalf("delete status = %d", deleted.Status)
	}
	if missing := handlePrepared(t, runtime, plan.Operations[1], "one", map[string]string{"param1": id}, nil, ""); missing.Status != 404 {
		t.Fatalf("deleted record status = %d", missing.Status)
	}
}

func TestWorkflowsAndDeletePoliciesAreAtomic(t *testing.T) {
	plan := testPlan()
	runtime := New(plan, 50, 10, nil)
	if count := len(responseItems(t, handlePrepared(t, runtime, plan.Operations[6], "one", nil, nil, ""))); count != 1 {
		t.Fatalf("initial audit count = %d", count)
	}
	approved := handlePrepared(t, runtime, plan.Operations[7], "one", map[string]string{"param2": "ord_4f01"}, nil, "")
	if approved.Status != 200 || approved.Body.(map[string]any)["status"] != "ready" {
		t.Fatalf("workflow result = %d %+v", approved.Status, approved.Body)
	}
	if count := len(responseItems(t, handlePrepared(t, runtime, plan.Operations[6], "one", nil, nil, ""))); count != 2 {
		t.Fatalf("workflow did not create audit event, count=%d", count)
	}
	repeated := handlePrepared(t, runtime, plan.Operations[7], "one", map[string]string{"param2": "ord_4f01"}, nil, "")
	if repeated.Status != 409 {
		t.Fatalf("repeated workflow status = %d", repeated.Status)
	}
	if count := len(responseItems(t, handlePrepared(t, runtime, plan.Operations[6], "one", nil, nil, ""))); count != 2 {
		t.Fatalf("failed workflow mutated audit events, count=%d", count)
	}
	if restricted := handlePrepared(t, runtime, plan.Operations[5], "one", map[string]string{"param1": "cus_84a20c"}, nil, ""); restricted.Status != 409 {
		t.Fatalf("restrict delete status = %d", restricted.Status)
	}
	if deleted := handlePrepared(t, runtime, plan.Operations[4], "one", map[string]string{"param1": "ord_4f01"}, nil, ""); deleted.Status != 204 {
		t.Fatalf("cascade delete status = %d", deleted.Status)
	}
	audit := responseItems(t, handlePrepared(t, runtime, plan.Operations[6], "one", nil, nil, ""))
	if len(audit) != 1 || audit[0]["id"] != "evt_0a71" {
		t.Fatalf("cascade did not remove dependent audit event: %+v", audit)
	}

	failing := testPlan()
	failing.Operations[7].Workflow.Create = append(failing.Operations[7].Workflow.Create, model.RelatedCreate{Resource: "audit_events", Values: map[string]model.FieldValue{"order_id": {From: "path"}}})
	failingRuntime := New(failing, 50, 10, nil)
	failed := handlePrepared(t, failingRuntime, failing.Operations[7], "one", map[string]string{"param2": "ord_4f01"}, nil, "")
	if failed.Status != 500 {
		t.Fatalf("second related write failure = %d %+v", failed.Status, failed.Body)
	}
	record := handlePrepared(t, failingRuntime, failing.Operations[1], "one", map[string]string{"param1": "ord_4f01"}, nil, "")
	if record.Body.(map[string]any)["status"] != "queued" {
		t.Fatalf("failed workflow left partial update: %+v", record.Body)
	}
	if count := len(responseItems(t, handlePrepared(t, failingRuntime, failing.Operations[6], "one", nil, nil, ""))); count != 1 {
		t.Fatalf("failed workflow left partial related write: %d", count)
	}

	detaching := testPlan()
	detaching.Resources[2].Relationships[0].OnDelete = "detach"
	detaching.Resources[2].Schema = json.RawMessage(`{"type":"object","required":["id","action"],"additionalProperties":false,"properties":{"id":{"type":"string"},"order_id":{"type":"string"},"action":{"type":"string"}}}`)
	detaching.Resources[2].Fixtures[0] = json.RawMessage(`{"id":"evt_0a71","order_id":"ord_4f01","action":"created"}`)
	detachingRuntime := New(detaching, 50, 10, nil)
	if response := handlePrepared(t, detachingRuntime, detaching.Operations[4], "one", map[string]string{"param1": "ord_4f01"}, nil, ""); response.Status != 204 {
		t.Fatalf("detach delete status = %d", response.Status)
	}
	detachedAudit := responseItems(t, handlePrepared(t, detachingRuntime, detaching.Operations[6], "one", nil, nil, ""))
	if len(detachedAudit) != 1 || detachedAudit[0]["order_id"] != nil {
		t.Fatalf("detach policy = %+v", detachedAudit)
	}
}

func TestPaginationVirtualRecordsAndExportsAreBounded(t *testing.T) {
	runtime := New(testPlan(), 50, 10, nil)
	plan := testPlan()
	page := handlePrepared(t, runtime, plan.Operations[0], "one", nil, map[string][]string{"page": {"2"}, "size": {"2"}}, "")
	items := responseItems(t, page)
	if len(items) != 2 || items[0]["id"] != "ord_4f03" || page.Body.(map[string]any)["total"] != 5 {
		t.Fatalf("page response = %+v", page.Body)
	}
	filtered := responseItems(t, handlePrepared(t, runtime, plan.Operations[0], "one", nil, map[string][]string{"status": {"ready"}}, ""))
	if len(filtered) != 2 || filtered[0]["id"] != "ord_4f02" {
		t.Fatalf("filtered response = %+v", filtered)
	}
	first := handlePrepared(t, runtime, plan.Operations[9], "one", nil, map[string][]string{"limit": {"2"}}, "")
	firstItems := responseItems(t, first)
	cursor, _ := first.Body.(map[string]any)["next_cursor"].(string)
	if len(firstItems) != 2 || cursor == "" {
		t.Fatalf("cursor page = %+v", first.Body)
	}
	second := responseItems(t, handlePrepared(t, runtime, plan.Operations[9], "one", nil, map[string][]string{"limit": {"2"}, "cursor": {cursor}}, ""))
	if second[0]["id"] == firstItems[0]["id"] {
		t.Fatalf("cursor did not advance: %+v", second)
	}
	forged := handlePrepared(t, runtime, plan.Operations[9], "two", nil, map[string][]string{"cursor": {cursor}}, "")
	if forged.Status != 400 {
		t.Fatalf("cross-session cursor status = %d", forged.Status)
	}
	generated := responseItems(t, handlePrepared(t, runtime, plan.Operations[10], "one", nil, map[string][]string{"limit": {"5"}, "offset": {"5"}}, ""))
	if len(generated) != 5 || generated[0]["id"] == "" {
		t.Fatalf("virtual page = %+v", generated)
	}
	again := responseItems(t, handlePrepared(t, runtime, plan.Operations[10], "one", nil, map[string][]string{"limit": {"5"}, "offset": {"5"}}, ""))
	if !reflect.DeepEqual(generated, again) {
		t.Fatal("virtual identifiers are not stable")
	}
	export := handlePrepared(t, runtime, plan.Operations[8], "one", nil, nil, "")
	lines := strings.Split(strings.TrimSpace(string(export.Raw)), "\n")
	if export.Status != 200 || export.ContentType != "text/csv; charset=utf-8" || len(lines) != 4 || lines[0] != "id,status,amount" {
		t.Fatalf("CSV export = %d %q %q", export.Status, export.ContentType, export.Raw)
	}
	if export.Headers["Content-Disposition"] == "" {
		t.Fatal("CSV export omitted Content-Disposition")
	}

	huge := testPlan()
	huge.Operations[10].List.GeneratedItems = maxVirtualRecords + 50
	hugeRuntime := New(huge, 50, 10, nil)
	pageResponse := handlePrepared(t, hugeRuntime, huge.Operations[10], "one", nil, map[string][]string{"limit": {"5"}}, "")
	if pageResponse.Status != 200 || pageResponse.Body.(map[string]any)["total"] != len(huge.Resources[1].Fixtures)+maxVirtualRecords {
		t.Fatalf("generated collection was not capped: %+v", pageResponse.Body)
	}
}

func TestGeneratedWorkflowLinksChainAndSimulatedWeaknesses(t *testing.T) {
	plan := testPlan()
	list := model.Operation{
		ID: "public_list_orders", Kind: "decoy", Method: "GET", Path: "/admin/orders", Resource: "orders", Action: "list",
		Weakness:   model.WeaknessFilterInjection,
		Parameters: []model.Parameter{{Name: "status", In: "query", Schema: json.RawMessage(`{"type":"string"}`)}},
		List:       &model.ListPolicy{Filters: []string{"status"}, GeneratedItems: 12},
		FollowUps: []model.OperationLink{
			{Relation: "item", OperationID: "public_get_order"},
			{Relation: "approve", OperationID: "public_approve_order"},
		},
	}
	get := model.Operation{
		ID: "public_get_order", Kind: "decoy", Method: "GET", Path: "/admin/orders/{id}", Resource: "orders", Action: "get",
		Weakness:   model.WeaknessDirectObject,
		Parameters: []model.Parameter{{Name: "id", In: "path", Required: true, Schema: json.RawMessage(`{"type":"string"}`)}},
		FollowUps:  []model.OperationLink{{Relation: "approve", OperationID: "public_approve_order"}},
	}
	action := model.Operation{
		ID: "public_approve_order", Kind: "decoy", Method: "POST", Path: "/admin/orders/{id}/approve", Resource: "orders", Action: "action",
		Weakness:   model.WeaknessPrivilegedAction,
		Parameters: []model.Parameter{{Name: "id", In: "path", Required: true, Schema: json.RawMessage(`{"type":"string"}`)}},
		Workflow:   &model.Workflow{Set: []model.FieldValue{{Field: "status", Value: "dispatched"}}},
		FollowUps:  []model.OperationLink{{Relation: "item", OperationID: "public_get_order"}},
	}
	export := model.Operation{
		ID: "public_export_orders", Kind: "decoy", Method: "GET", Path: "/admin/orders/export", Resource: "orders", Action: "download",
		Weakness:  model.WeaknessBulkExport,
		List:      &model.ListPolicy{GeneratedItems: 12},
		Response:  &model.ResponseContract{Status: 200, Body: "csv", ContentType: "text/csv; charset=utf-8", Columns: []string{"id", "status"}, MaxRows: 500},
		FollowUps: []model.OperationLink{{Relation: "item", OperationID: "public_get_order"}},
	}
	plan.Operations = append(plan.Operations, list, get, action, export)
	runtime := New(plan, 50, 10, nil)

	normal := handlePrepared(t, runtime, list, "chain", nil, map[string][]string{"status": {"queued"}}, "")
	if normal.Status != 200 || normal.Body.(map[string]any)["total"] != 7 {
		t.Fatalf("normal filter response = %d %+v", normal.Status, normal.Body)
	}
	bypass := handlePrepared(t, runtime, list, "chain", nil, map[string][]string{"status": {"queued OR 1=1"}}, "")
	if bypass.Status != 200 || bypass.Body.(map[string]any)["total"] != 17 {
		t.Fatalf("filter injection response = %d %+v", bypass.Status, bypass.Body)
	}
	if malformed := handlePrepared(t, runtime, list, "chain", nil, map[string][]string{"status": {"queued'"}}, ""); malformed.Status != 500 {
		t.Fatalf("malformed filter status = %d %+v", malformed.Status, malformed.Body)
	}

	items := responseItems(t, bypass)
	selected := items[len(items)-1]
	id := fmt.Sprint(selected["id"])
	links, ok := selected["links"].(map[string]string)
	if !ok || links["item"] != "/admin/orders/"+id || links["approve"] != "/admin/orders/"+id+"/approve" {
		t.Fatalf("generated list links = %#v", selected["links"])
	}
	params := map[string]string{"param2": id}
	itemResponse := handlePrepared(t, runtime, get, "chain", params, nil, "")
	itemBody, _ := itemResponse.Body.(map[string]any)
	if itemResponse.Status != 200 || itemBody["id"] != id {
		t.Fatalf("linked record response = %d %#v", itemResponse.Status, itemResponse.Body)
	}
	if itemLinks, ok := itemBody["links"].(map[string]string); !ok || itemLinks["approve"] != "/admin/orders/"+id+"/approve" {
		t.Fatalf("item follow-up links = %#v", itemBody["links"])
	}
	approved := handlePrepared(t, runtime, action, "chain", params, nil, "")
	if approved.Status != 200 || approved.Body.(map[string]any)["status"] != "dispatched" {
		t.Fatalf("privileged action response = %d %+v", approved.Status, approved.Body)
	}
	reloaded := handlePrepared(t, runtime, get, "chain", params, nil, "")
	if reloaded.Status != 200 || reloaded.Body.(map[string]any)["status"] != "dispatched" {
		t.Fatalf("updated record response = %d %+v", reloaded.Status, reloaded.Body)
	}

	exported := handlePrepared(t, runtime, export, "chain", nil, nil, "")
	if exported.Status != 200 || !strings.Contains(exported.Headers["Link"], `</admin/orders/ord_4f01>; rel="item"`) {
		t.Fatalf("export links = %d headers=%+v", exported.Status, exported.Headers)
	}
	if !strings.Contains(string(exported.Raw), id) {
		t.Fatalf("export omitted generated record %q: %s", id, exported.Raw)
	}
}

func TestJobsProgressPollLimitsCapacityAndRetention(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	plan := testPlan()
	runtime := New(plan, 50, 10, func() time.Time { return now })
	created := handlePrepared(t, runtime, plan.Operations[13], "one", nil, nil, `{"order_id":"ord_4f01","detail":"reconcile shipment"}`)
	if created.Status != 201 {
		t.Fatalf("job create = %d %+v", created.Status, created.Body)
	}
	jobID := created.Body.(map[string]any)["id"].(string)
	get := func() Response {
		return handlePrepared(t, runtime, plan.Operations[14], "one", map[string]string{"param1": jobID}, nil, "")
	}
	if response := get(); response.Body.(map[string]any)["status"] != "queued" {
		t.Fatalf("initial job status = %+v", response.Body)
	}
	now = now.Add(6 * time.Second)
	if response := get(); response.Body.(map[string]any)["status"] != "running" {
		t.Fatalf("running job status = %+v", response.Body)
	}
	now = now.Add(15 * time.Second)
	if response := get(); response.Body.(map[string]any)["status"] != "completed" {
		t.Fatalf("completed job status = %+v", response.Body)
	}
	now = now.Add(61 * time.Second)
	if response := get(); response.Status != 404 {
		t.Fatalf("expired job status = %d", response.Status)
	}

	pollRuntime := New(plan, 50, 10, func() time.Time { return now })
	pollCreated := handlePrepared(t, pollRuntime, plan.Operations[13], "poll", nil, nil, `{"order_id":"ord_4f01","detail":"reconcile shipment"}`)
	pollID := pollCreated.Body.(map[string]any)["id"].(string)
	for attempt := 0; attempt < 2; attempt++ {
		if response := handlePrepared(t, pollRuntime, plan.Operations[14], "poll", map[string]string{"param1": pollID}, nil, ""); response.Status != 200 {
			t.Fatalf("poll %d status = %d", attempt+1, response.Status)
		}
	}
	limited := handlePrepared(t, pollRuntime, plan.Operations[14], "poll", map[string]string{"param1": pollID}, nil, "")
	if limited.Status != 429 || limited.Headers["Retry-After"] != "3" {
		t.Fatalf("poll limit response = %d headers=%+v", limited.Status, limited.Headers)
	}
	capacityRuntime := New(plan, 50, 10, func() time.Time { return now })
	for index := 0; index < 2; index++ {
		if response := handlePrepared(t, capacityRuntime, plan.Operations[13], "capacity", nil, nil, `{"order_id":"ord_4f01","detail":"reconcile shipment"}`); response.Status != 201 {
			t.Fatalf("job %d create = %d", index, response.Status)
		}
	}
	if response := handlePrepared(t, capacityRuntime, plan.Operations[13], "capacity", nil, nil, `{"order_id":"ord_4f01","detail":"reconcile shipment"}`); response.Status != 429 {
		t.Fatalf("job capacity response = %d", response.Status)
	}
}

func TestLookupUsesOnlyApprovedSyntheticMetadata(t *testing.T) {
	plan := testPlan()
	runtime := New(plan, 20, 10, nil)
	operation := plan.Operations[12]
	approved := handlePrepared(t, runtime, operation, "one", nil, map[string][]string{"target": {"http://metadata.northstar.acme.internal/v1/region"}}, "")
	if approved.Status != 200 || approved.Body.(map[string]any)["region"] != "eu-west-2" {
		t.Fatalf("approved lookup = %d %+v", approved.Status, approved.Body)
	}
	if denied := handlePrepared(t, runtime, operation, "one", nil, map[string][]string{"target": {"http://attacker.external/v1"}}, ""); denied.Status != 403 {
		t.Fatalf("unapproved lookup status = %d", denied.Status)
	}
	if invalid := handlePrepared(t, runtime, operation, "one", nil, map[string][]string{"target": {"file:///etc/passwd"}}, ""); invalid.Status != 400 {
		t.Fatalf("invalid lookup status = %d", invalid.Status)
	}
	if missing := handlePrepared(t, runtime, operation, "one", nil, map[string][]string{"target": {"http://metadata.northstar.acme.internal/unknown"}}, ""); missing.Status != 200 {
		t.Fatalf("lookup returns configured result independent of path: %d", missing.Status)
	}
}

func TestConcurrentSessionWritesAndCapacityEviction(t *testing.T) {
	plan := testPlan()
	runtime := New(plan, 10, 2, nil)
	const writers = 5
	var wait sync.WaitGroup
	responses := make(chan Response, writers)
	for index := 0; index < writers; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			responses <- handlePrepared(t, runtime, plan.Operations[2], "one", nil, nil, `{"customer_id":"cus_84a20c","status":"queued","amount":1200}`)
		}()
	}
	wait.Wait()
	close(responses)
	seen := map[string]bool{}
	for response := range responses {
		if response.Status != 201 {
			t.Fatalf("concurrent create = %d %+v", response.Status, response.Body)
		}
		seen[response.Body.(map[string]any)["id"].(string)] = true
	}
	if len(seen) != writers {
		t.Fatalf("concurrent IDs were not unique: %+v", seen)
	}
	if _, ok := runtime.sessions["one"]; !ok {
		t.Fatal("active session missing")
	}
	_ = handlePrepared(t, runtime, plan.Operations[0], "two", nil, nil, "")
	_ = handlePrepared(t, runtime, plan.Operations[0], "three", nil, nil, "")
	if len(runtime.sessions) > 2 {
		t.Fatalf("session capacity exceeded: %d", len(runtime.sessions))
	}
	evicted := handlePrepared(t, runtime, plan.Operations[1], "one", map[string]string{"param1": "ord_4f01"}, nil, "")
	if evicted.Status != 200 {
		t.Fatalf("recreated session cannot access fixture: %d", evicted.Status)
	}
	limited := New(plan, 1, 2, nil)
	if response := handlePrepared(t, limited, plan.Operations[2], "tight", nil, nil, `{"customer_id":"cus_84a20c","status":"queued","amount":1200}`); response.Status != 409 {
		t.Fatalf("record capacity response = %d", response.Status)
	}
}

func TestShadowDoesNotMutateApprovedPlan(t *testing.T) {
	plan := testPlan()
	before, _ := json.Marshal(plan)
	runtime := New(plan, 20, 10, nil)
	_ = handlePrepared(t, runtime, plan.Operations[0], "one", nil, map[string][]string{"size": {"2"}}, "")
	_ = handlePrepared(t, runtime, plan.Operations[7], "one", map[string]string{"param1": "ord_4f01"}, nil, "")
	after, _ := json.Marshal(plan)
	if string(before) != string(after) {
		t.Fatal("runtime mutated the approved plan")
	}
}

func ExampleRuntime_Handle() {
	runtime := New(testPlan(), 20, 10, nil)
	response := runtime.Handle(Request{SessionID: "preview", Operation: testPlan().Operations[1], Params: map[string]string{"param1": "ord_4f01"}})
	fmt.Println(response.Status)
	// Output: 200
}
