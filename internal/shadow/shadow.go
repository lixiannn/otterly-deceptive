package shadow

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/model"
	"github.com/lixiannn/otterly-deceptive/internal/schema"
)

const maxExportBytes = 2 << 20
const maxVirtualRecords = 10000

type Identity struct {
	Presented     bool
	Authenticated bool
	Scheme        string
	Session       string
	CredentialID  string
}

type Request struct {
	SessionID       string
	Operation       model.Operation
	Params          map[string]string
	Query           map[string][]string
	Body            any
	Identity        Identity
	IssueCredential func() (string, error)
}

type Response struct {
	Status      int
	Body        any
	Raw         []byte
	ContentType string
	Headers     map[string]string
	Internal    string
}

type jobState struct {
	started    time.Time
	expires    time.Time
	resourceID string
	polls      int
}

type sessionState struct {
	mu          sync.Mutex
	sessionID   string
	lastSeen    time.Time
	collections map[string][]map[string]any
	generated   map[string][]map[string]any
	nextID      map[string]int
	jobs        map[string]jobState
}

type Runtime struct {
	mu          sync.Mutex
	plan        model.Plan
	resources   map[string]model.Resource
	operations  map[string]model.Operation
	sessions    map[string]*sessionState
	maxRecords  int
	maxSessions int
	now         func() time.Time
	cursorKey   [32]byte
}

func New(plan model.Plan, maxRecords, maxSessions int, now func() time.Time) *Runtime {
	if now == nil {
		now = time.Now
	}
	runtime := &Runtime{
		plan: plan, resources: map[string]model.Resource{}, operations: map[string]model.Operation{},
		sessions: map[string]*sessionState{}, maxRecords: maxRecords, maxSessions: maxSessions, now: now,
	}
	for _, resource := range plan.Resources {
		runtime.resources[resource.ID] = resource
	}
	for _, operation := range plan.Operations {
		runtime.operations[operation.ID] = operation
	}
	if _, err := rand.Read(runtime.cursorKey[:]); err != nil {
		digest := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d", plan.Summary, now().UnixNano())))
		runtime.cursorKey = digest
	}
	return runtime
}

func (r *Runtime) PrepareRequest(operation model.Operation, params map[string]string, query map[string][]string, rawBody []byte, bodyComplete bool, identity Identity) (Request, *Response) {
	if failure := r.authorize(operation, identity); failure != nil {
		return Request{}, failure
	}
	if failure := r.validateParameters(operation, params, query); failure != nil {
		return Request{}, failure
	}
	body, failure := r.prepareBody(operation, rawBody, bodyComplete)
	if failure != nil {
		return Request{}, failure
	}
	return Request{Operation: operation, Params: cloneStringMap(params), Query: cloneQuery(query), Body: body, Identity: identity}, nil
}

func (r *Runtime) validateParameters(operation model.Operation, params map[string]string, query map[string][]string) *Response {
	for _, parameter := range operation.Parameters {
		spec, err := schema.Parse(parameter.Schema)
		if err != nil {
			spec = map[string]any{"type": "string"}
		}
		switch parameter.In {
		case "path":
			value, exists := params[pathParameterKey(operation.Path, parameter.Name)]
			if !exists && parameter.Required {
				return r.failure(400, "invalid_request", "request parameters are invalid", "required path parameter missing")
			}
			if exists {
				coerced, err := coerceParameter(value, spec)
				if err != nil || schema.ValidateMap(spec, coerced) != nil {
					return r.failure(400, "invalid_request", "request parameters are invalid", "invalid path parameter")
				}
			}
		case "query":
			values := query[parameter.Name]
			if len(values) == 0 {
				if parameter.Required {
					return r.failure(400, "invalid_request", "request parameters are invalid", "required query parameter missing")
				}
				continue
			}
			for _, value := range values {
				coerced, err := coerceParameter(value, spec)
				if err != nil || schema.ValidateMap(spec, coerced) != nil {
					return r.failure(400, "invalid_request", "request parameters are invalid", "invalid query parameter")
				}
			}
		}
	}
	return nil
}

func pathParameterKey(path, name string) string {
	for index, segment := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if segment == "{"+name+"}" {
			return fmt.Sprintf("param%d", index)
		}
	}
	return ""
}

func coerceParameter(value string, spec map[string]any) (any, error) {
	kind, _ := spec["type"].(string)
	switch kind {
	case "integer", "number":
		_, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return nil, err
		}
		return json.Number(value), nil
	case "boolean":
		if strings.EqualFold(value, "true") {
			return true, nil
		}
		if strings.EqualFold(value, "false") {
			return false, nil
		}
		return nil, fmt.Errorf("invalid boolean")
	default:
		return value, nil
	}
}

func (r *Runtime) prepareBody(operation model.Operation, rawBody []byte, complete bool) (any, *Response) {
	requiresBody := operation.Action == "create" || operation.Action == "update" || len(operation.RequestSchema) > 0
	if !requiresBody {
		return nil, nil
	}
	if !complete {
		return nil, r.failure(413, "request_too_large", "request body cannot be processed", "incomplete request body")
	}
	if len(bytes.TrimSpace(rawBody)) == 0 {
		return nil, r.failure(400, "invalid_request", "request body is required", "empty request body")
	}
	if len(rawBody) > 1<<20 {
		return nil, r.failure(413, "request_too_large", "request body cannot be processed", "request body exceeds plan limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(rawBody))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, r.failure(400, "invalid_request", "request body is malformed", "decode request body")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, r.failure(400, "invalid_request", "request body is malformed", "trailing request body content")
	}
	rawSchema := operation.RequestSchema
	if len(rawSchema) == 0 && operation.Resource != "" {
		if resource, ok := r.resources[operation.Resource]; ok {
			rawSchema = inputResourceSchema(resource, operation.Action)
		}
	}
	if len(rawSchema) > 0 {
		restricted, err := schema.Restrict(rawSchema, value)
		if err != nil {
			return nil, r.failure(400, "invalid_request", "request body is invalid", err.Error())
		}
		if err := schema.Validate(rawSchema, restricted); err != nil {
			return nil, r.failure(400, "invalid_request", "request body is invalid", err.Error())
		}
		value = restricted
	}
	return value, nil
}

func inputResourceSchema(resource model.Resource, action string) json.RawMessage {
	spec, err := schema.Parse(resource.Schema)
	if err != nil {
		return resource.Schema
	}
	managed := map[string]bool{"id": true}
	if resource.Job != nil {
		for _, name := range []string{resource.Job.StatusField, resource.Job.CreatedField, resource.Job.UpdatedField} {
			if name != "" {
				managed[name] = true
			}
		}
	}
	if properties, ok := spec["properties"].(map[string]any); ok {
		for name := range managed {
			delete(properties, name)
		}
	}
	required, _ := spec["required"].([]any)
	filtered := make([]any, 0, len(required))
	for _, name := range required {
		if managed[fmt.Sprint(name)] || action == "update" {
			continue
		}
		filtered = append(filtered, name)
	}
	if len(filtered) > 0 {
		spec["required"] = filtered
	} else {
		delete(spec, "required")
	}
	encoded, err := json.Marshal(spec)
	if err != nil {
		return resource.Schema
	}
	return encoded
}

func (r *Runtime) Handle(request Request) Response {
	if request.SessionID == "" {
		return *r.failure(503, "service_unavailable", "service is temporarily unavailable", "shadow session unavailable")
	}
	state := r.session(request.SessionID)
	if state == nil {
		return *r.failure(503, "service_unavailable", "service is temporarily unavailable", "shadow session unavailable")
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if failure := r.authorize(request.Operation, request.Identity); failure != nil {
		return *failure
	}
	operation := request.Operation
	switch operation.Action {
	case "fixed":
		return r.handleFixed(operation, state, request)
	case "lookup":
		return r.handleLookup(operation, state, request)
	case "download":
		return r.handleDownload(operation, state, request)
	default:
		return r.handleResource(operation, state, request)
	}
}

func (r *Runtime) handleFixed(operation model.Operation, state *sessionState, request Request) Response {
	value, err := r.fixedResponse(operation, state)
	if err != nil {
		return *r.failure(500, "request_failed", "request could not be completed", err.Error())
	}
	if operation.CredentialField != "" {
		object, ok := value.(map[string]any)
		if !ok {
			return *r.failure(500, "request_failed", "request could not be completed", "credential response is not an object")
		}
		if request.IssueCredential == nil {
			return *r.failure(503, "service_unavailable", "service is temporarily unavailable", "credential issuer unavailable")
		}
		token, issueErr := request.IssueCredential()
		if issueErr != nil {
			return *r.failure(503, "service_unavailable", "service is temporarily unavailable", issueErr.Error())
		}
		object[operation.CredentialField] = token
		value = object
	}
	if failure := r.validateResponse(contractSchema(operation), value); failure != nil {
		return *failure
	}
	status := operationStatus(operation, 200)
	return r.successResponse(status, value, operation, nil)
}

func (r *Runtime) handleResource(operation model.Operation, state *sessionState, request Request) Response {
	resource, exists := r.resources[operation.Resource]
	if !exists {
		return *r.failure(500, "request_failed", "request could not be completed", "shadow resource is missing")
	}
	records := state.collections[operation.Resource]
	resourceID := lastPathValue(request.Params)
	switch operation.Action {
	case "list":
		all := r.materializeVirtual(resource, operation, records, state)
		bypass, invalid := filterInjectionBypass(operation, request.Query)
		if invalid && !bypass {
			return *r.failure(500, "request_failed", "request could not be completed", "filter expression could not be evaluated")
		}
		filtered := all
		if !bypass {
			filtered = filterRecords(all, operation, request.Query)
		}
		page, failure := r.pageRecords(operation, resource, filtered, len(filtered), request.SessionID, request.Query)
		if failure != nil {
			return *failure
		}
		for _, record := range page.Items {
			if failure := r.validateResourceResponse(resource.Schema, record); failure != nil {
				return *failure
			}
		}
		body := r.collectionResponse(collectionBody(r.plan.Application.Collection, page, operation), operation)
		if failure := r.validateResponse(contractSchema(operation), body); failure != nil {
			return *failure
		}
		return r.successResponse(operationStatus(operation, 200), body, operation, nil)
	case "get":
		if record := findRecord(allSessionRecords(state, operation.Resource), resourceID); record != nil {
			if resource.Job != nil {
				if failure := r.advanceJob(resource, record, state, resourceID); failure != nil {
					return *failure
				}
			}
			if failure := r.validateResourceResponse(resource.Schema, record); failure != nil {
				return *failure
			}
			return r.successResponse(operationStatus(operation, 200), r.recordResponse(cloneMap(record), operation), operation, nil)
		}
		return *r.failure(404, "not_found", "resource not found", "record not found")
	case "create":
		return r.createRecord(operation, resource, state, request)
	case "update", "action":
		return r.mutateRecord(operation, resource, state, request, resourceID)
	case "delete":
		return r.deleteRecord(operation, resource, state, resourceID)
	default:
		return *r.failure(405, "method_not_allowed", "request method is not supported", "unsupported shadow action")
	}
}

func (r *Runtime) createRecord(operation model.Operation, resource model.Resource, state *sessionState, request Request) Response {
	working := cloneWorld(state)
	record := map[string]any{}
	if request.Body != nil {
		body, ok := request.Body.(map[string]any)
		if !ok {
			return *r.failure(400, "invalid_request", "request body is invalid", "create payload is not an object")
		}
		record = cloneMap(body)
	}
	if resource.Job != nil {
		if failure := r.startJob(resource, record, working); failure != nil {
			return *failure
		}
	} else {
		record["id"] = r.nextRecordID(resource, working)
	}
	if relationFailure := r.validateRelationships(resource, record, working); relationFailure != nil {
		return *relationFailure
	}
	if failure := r.validateResourceResponse(resource.Schema, record); failure != nil {
		return *failure
	}
	records := working.collections[resource.ID]
	if len(records) >= r.maxRecords {
		return *r.failure(409, "storage_limit_reached", "resource cannot accept additional records", "resource capacity reached")
	}
	working.collections[resource.ID] = append(records, cloneMap(record))
	commitWorld(state, working)
	status := operationStatus(operation, 201)
	headers := map[string]string{}
	if id := fmt.Sprint(record["id"]); id != "" && (status == 201 || status == 202) {
		headers["Location"] = strings.TrimSuffix(operation.Path, "/") + "/" + id
	}
	responseValue := any(cloneMap(record))
	if contract := operation.Response; contract != nil && contract.Body == "fixed" {
		value, err := decodeFixture(contract.Fixture)
		if err != nil {
			return *r.failure(500, "request_failed", "request could not be completed", "fixed response fixture is invalid")
		}
		responseValue = value
	}
	if failure := r.validateResponse(contractSchema(operation), responseValue); failure != nil {
		return *failure
	}
	return r.successResponse(status, r.recordResponse(responseValue, operation), operation, headers)
}

func (r *Runtime) mutateRecord(operation model.Operation, resource model.Resource, state *sessionState, request Request, resourceID string) Response {
	original := state.collections[operation.Resource]
	index := -1
	for candidateIndex, record := range original {
		if fmt.Sprint(record["id"]) == resourceID {
			index = candidateIndex
			break
		}
	}
	generatedIndex := -1
	if index < 0 {
		for candidateIndex, record := range state.generated[operation.Resource] {
			if fmt.Sprint(record["id"]) == resourceID {
				generatedIndex = candidateIndex
				break
			}
		}
	}
	if index < 0 && generatedIndex < 0 {
		return *r.failure(404, "not_found", "resource not found", "record not found")
	}
	working := cloneWorld(state)
	var records []map[string]any
	var updated map[string]any
	if index >= 0 {
		records = working.collections[operation.Resource]
		updated = cloneMap(records[index])
	} else {
		records = working.generated[operation.Resource]
		updated = cloneMap(records[generatedIndex])
	}
	if operation.Action == "update" {
		patch, _ := request.Body.(map[string]any)
		for key, value := range cloneMap(patch) {
			if key != "id" {
				updated[key] = value
			}
		}
	}
	if operation.Workflow != nil {
		next, failure := r.applyWorkflow(operation.Workflow, resource, updated, working, request)
		if failure != nil {
			return *failure
		}
		updated = next
	}
	if failure := r.validateRelationships(resource, updated, working); failure != nil {
		return *failure
	}
	if failure := r.validateResourceResponse(resource.Schema, updated); failure != nil {
		return *failure
	}
	if index >= 0 {
		records[index] = updated
		working.collections[operation.Resource] = records
	} else {
		records[generatedIndex] = updated
		working.generated[operation.Resource] = records
	}
	commitWorld(state, working)
	responseValue := any(cloneMap(updated))
	if contract := operation.Response; contract != nil && contract.Body == "fixed" {
		value, err := decodeFixture(contract.Fixture)
		if err != nil {
			return *r.failure(500, "request_failed", "request could not be completed", "fixed response fixture is invalid")
		}
		responseValue = value
	}
	if failure := r.validateResponse(contractSchema(operation), responseValue); failure != nil {
		return *failure
	}
	return r.successResponse(operationStatus(operation, 200), r.recordResponse(responseValue, operation), operation, nil)
}

func (r *Runtime) deleteRecord(operation model.Operation, resource model.Resource, state *sessionState, resourceID string) Response {
	records := state.collections[operation.Resource]
	for index, record := range records {
		if fmt.Sprint(record["id"]) != resourceID {
			continue
		}
		working := cloneWorld(state)
		if failure := r.deleteWithPolicy(resource.ID, resourceID, working, map[string]bool{}); failure != nil {
			return *failure
		}
		_ = index
		commitWorld(state, working)
		return r.successResponse(operationStatus(operation, 204), nil, operation, nil)
	}
	for index, record := range state.generated[operation.Resource] {
		if fmt.Sprint(record["id"]) != resourceID {
			continue
		}
		working := cloneWorld(state)
		generated := working.generated[operation.Resource]
		working.generated[operation.Resource] = append(generated[:index], generated[index+1:]...)
		commitWorld(state, working)
		return r.successResponse(operationStatus(operation, 204), nil, operation, nil)
	}
	return *r.failure(404, "not_found", "resource not found", "record not found")
}

func (r *Runtime) fixedResponse(operation model.Operation, state *sessionState) (any, error) {
	if operation.Response == nil || len(operation.Response.Fixture) == 0 {
		return nil, fmt.Errorf("fixed response fixture is missing")
	}
	return decodeFixture(operation.Response.Fixture)
}

func (r *Runtime) session(id string) *sessionState {
	r.mu.Lock()
	defer r.mu.Unlock()
	if state, ok := r.sessions[id]; ok {
		state.lastSeen = r.now()
		return state
	}
	for len(r.sessions) >= r.maxSessions {
		var oldestID string
		var oldest time.Time
		for candidateID, candidate := range r.sessions {
			if oldestID == "" || candidate.lastSeen.Before(oldest) {
				oldestID, oldest = candidateID, candidate.lastSeen
			}
		}
		delete(r.sessions, oldestID)
	}
	state := &sessionState{sessionID: id, lastSeen: r.now(), collections: map[string][]map[string]any{}, generated: map[string][]map[string]any{}, nextID: map[string]int{}, jobs: map[string]jobState{}}
	for _, resource := range r.plan.Resources {
		records := make([]map[string]any, 0, len(resource.Fixtures))
		for _, fixture := range resource.Fixtures {
			var record map[string]any
			decoder := json.NewDecoder(bytes.NewReader(fixture))
			decoder.UseNumber()
			if decoder.Decode(&record) != nil || record == nil {
				continue
			}
			if record["id"] == nil || fmt.Sprint(record["id"]) == "" {
				state.nextID[resource.ID]++
				record["id"] = syntheticID(resource.IDPrefix, resource.ID, id, state.nextID[resource.ID])
			}
			records = append(records, record)
		}
		state.collections[resource.ID] = records
		if len(records) > state.nextID[resource.ID] {
			state.nextID[resource.ID] = len(records)
		}
	}
	r.sessions[id] = state
	return state
}

func (r *Runtime) nextRecordID(resource model.Resource, state *sessionState) string {
	for {
		state.nextID[resource.ID]++
		id := syntheticID(resource.IDPrefix, resource.ID, state.sessionID, state.nextID[resource.ID])
		if findRecord(state.collections[resource.ID], id) == nil {
			return id
		}
	}
}

func (r *Runtime) validateRelationships(resource model.Resource, record map[string]any, state *sessionState) *Response {
	for _, relationship := range resource.Relationships {
		value, exists := record[relationship.Field]
		if !exists || value == nil {
			continue
		}
		targets := allSessionRecords(state, relationship.Resource)
		if relationship.Many {
			values, ok := value.([]any)
			if !ok {
				return r.failure(400, "invalid_request", "request body is invalid", "relationship field must be an array")
			}
			for _, item := range values {
				if findRecord(targets, fmt.Sprint(item)) == nil {
					return r.failure(409, "conflict", "related resource does not exist", "missing related record")
				}
			}
		} else if findRecord(targets, fmt.Sprint(value)) == nil {
			return r.failure(409, "conflict", "related resource does not exist", "missing related record")
		}
	}
	return nil
}

func (r *Runtime) deleteWithPolicy(resourceID, recordID string, state *sessionState, visited map[string]bool) *Response {
	key := resourceID + "\x00" + recordID
	if visited[key] {
		return r.failure(409, "conflict", "resource cannot be deleted", "cyclic relationship")
	}
	visited[key] = true
	for _, resource := range r.plan.Resources {
		for _, relationship := range resource.Relationships {
			if relationship.Resource != resourceID {
				continue
			}
			for index, candidate := range state.collections[resource.ID] {
				if !recordReference(candidate[relationship.Field], relationship.Many, recordID) {
					continue
				}
				switch relationship.OnDelete {
				case "cascade":
					if failure := r.deleteWithPolicy(resource.ID, fmt.Sprint(candidate["id"]), state, visited); failure != nil {
						return failure
					}
				case "detach":
					if relationship.Many {
						values, _ := candidate[relationship.Field].([]any)
						kept := make([]any, 0, len(values))
						for _, value := range values {
							if fmt.Sprint(value) != recordID {
								kept = append(kept, value)
							}
						}
						candidate[relationship.Field] = kept
					} else {
						delete(candidate, relationship.Field)
					}
					state.collections[resource.ID][index] = candidate
				default:
					return r.failure(409, "conflict", "resource is still in use", "record has dependent resources")
				}
			}
		}
	}
	records := state.collections[resourceID]
	for index, record := range records {
		if fmt.Sprint(record["id"]) == recordID {
			state.collections[resourceID] = append(records[:index], records[index+1:]...)
			return nil
		}
	}
	return r.failure(404, "not_found", "resource not found", "record not found")
}

func (r *Runtime) materializeVirtual(resource model.Resource, operation model.Operation, records []map[string]any, state *sessionState) []map[string]any {
	out := cloneRecords(records)
	if operation.List == nil || operation.List.GeneratedItems <= 0 || len(resource.Fixtures) == 0 {
		return out
	}
	count := operation.List.GeneratedItems
	if count > maxVirtualRecords {
		count = maxVirtualRecords
	}
	generated := ensureGeneratedRecords(resource, operation, state, count)
	if len(generated) < count {
		count = len(generated)
	}
	out = append(out, cloneRecords(generated[:count])...)
	return out
}

func ensureGeneratedRecords(resource model.Resource, operation model.Operation, state *sessionState, count int) []map[string]any {
	generated := state.generated[resource.ID]
	if generated == nil {
		generated = make([]map[string]any, 0, count)
	}
	for index := len(generated); index < count; index++ {
		var record map[string]any
		_ = json.Unmarshal(resource.Fixtures[index%len(resource.Fixtures)], &record)
		if record == nil {
			continue
		}
		record["id"] = syntheticID(resource.IDPrefix, resource.ID+":virtual", state.sessionID, index+1)
		for _, series := range operation.List.Series {
			record[series.Field] = json.Number(strconv.FormatInt(series.Start+int64(index)*series.Step, 10))
		}
		generated = append(generated, record)
	}
	state.generated[resource.ID] = generated
	return generated
}

func allSessionRecords(state *sessionState, resourceID string) []map[string]any {
	base := state.collections[resourceID]
	generated := state.generated[resourceID]
	if len(generated) == 0 {
		return base
	}
	out := make([]map[string]any, 0, len(base)+len(generated))
	out = append(out, base...)
	return append(out, generated...)
}

func (r *Runtime) authorize(operation model.Operation, identity Identity) *Response {
	if len(operation.Security) == 0 {
		return nil
	}
	if !identity.Authenticated {
		return r.failure(401, "unauthorized", "authentication is required", "synthetic credential missing or invalid")
	}
	for _, allowed := range operation.Security {
		if allowed == identity.Scheme {
			return nil
		}
	}
	return r.failure(403, "forbidden", "request is not permitted", "synthetic credential lacks an allowed scheme")
}

func (r *Runtime) validateResponse(raw json.RawMessage, value any) *Response {
	if len(raw) == 0 {
		return nil
	}
	if err := schema.Validate(raw, value); err != nil {
		return r.failure(500, "request_failed", "request could not be completed", "response schema mismatch: "+err.Error())
	}
	return nil
}

func (r *Runtime) validateResourceResponse(raw json.RawMessage, value any) *Response {
	if err := schema.Validate(raw, value); err != nil {
		return r.failure(500, "request_failed", "request could not be completed", "response schema mismatch: "+err.Error())
	}
	return nil
}

func (r *Runtime) successResponse(status int, body any, operation model.Operation, headers map[string]string) Response {
	contentType := "application/json"
	if operation.Response != nil && operation.Response.ContentType != "" {
		contentType = operation.Response.ContentType
	}
	return Response{Status: status, Body: body, ContentType: contentType, Headers: headers}
}

func contractSchema(operation model.Operation) json.RawMessage {
	if operation.Response == nil {
		return nil
	}
	return operation.Response.Schema
}

func operationStatus(operation model.Operation, fallback int) int {
	if operation.Response != nil && operation.Response.Status != 0 {
		return operation.Response.Status
	}
	return fallback
}

func decodeFixture(raw json.RawMessage) (any, error) {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	return value, nil
}

func syntheticID(prefix, resourceID, sessionID string, sequence int) string {
	if prefix == "" {
		prefix = strings.Trim(resourceID, "_") + "_"
	}
	digest := sha256.Sum256([]byte(sessionID + "\x00" + resourceID + "\x00" + strconv.Itoa(sequence)))
	return prefix + hex.EncodeToString(digest[:6])
}

func lastPathValue(params map[string]string) string {
	indexes := make([]int, 0, len(params))
	values := map[int]string{}
	for key, value := range params {
		if strings.HasPrefix(key, "param") {
			index, err := strconv.Atoi(strings.TrimPrefix(key, "param"))
			if err == nil {
				indexes = append(indexes, index)
				values[index] = value
			}
		}
	}
	if len(indexes) == 0 {
		return ""
	}
	sort.Ints(indexes)
	return values[indexes[len(indexes)-1]]
}

func findRecord(records []map[string]any, id string) map[string]any {
	for _, record := range records {
		if fmt.Sprint(record["id"]) == id {
			return record
		}
	}
	return nil
}

func recordReference(value any, many bool, id string) bool {
	if many {
		values, _ := value.([]any)
		for _, item := range values {
			if fmt.Sprint(item) == id {
				return true
			}
		}
		return false
	}
	return value != nil && fmt.Sprint(value) == id
}

func cloneRecords(records []map[string]any) []map[string]any {
	out := make([]map[string]any, len(records))
	for index, record := range records {
		out[index] = cloneMap(record)
	}
	return out
}

func cloneMap(value map[string]any) map[string]any {
	out := make(map[string]any, len(value))
	for key, child := range value {
		out[key] = cloneValue(child)
	}
	return out
}

func cloneValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		return cloneMap(typed)
	case []any:
		out := make([]any, len(typed))
		for index, child := range typed {
			out[index] = cloneValue(child)
		}
		return out
	default:
		return value
	}
}

func cloneStringMap(value map[string]string) map[string]string {
	out := make(map[string]string, len(value))
	for key, child := range value {
		out[key] = child
	}
	return out
}

func cloneQuery(value map[string][]string) map[string][]string {
	out := make(map[string][]string, len(value))
	for key, child := range value {
		out[key] = append([]string(nil), child...)
	}
	return out
}

func (r *Runtime) failure(status int, code, message, internal string) *Response {
	response := ErrorResponse(r.plan.Application, status, code, message, internal)
	return &response
}
