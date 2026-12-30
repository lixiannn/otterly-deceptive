package shadow

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/model"
	"github.com/lixiannn/otterly-deceptive/internal/schema"
)

type pageResult struct {
	Items      []map[string]any
	Total      int
	Offset     int
	Limit      int
	Page       int
	HasMore    bool
	NextCursor string
}

func ErrorResponse(application model.ApplicationProfile, status int, code, message, internal string) Response {
	style := application.Errors.Style
	if style == "" {
		style = "nested"
	}
	contentType := "application/json"
	var body any
	switch style {
	case "flat":
		codeField := application.Errors.CodeField
		if codeField == "" {
			codeField = "code"
		}
		messageField := application.Errors.MessageField
		if messageField == "" {
			messageField = "message"
		}
		body = map[string]any{codeField: code, messageField: message}
	case "problem":
		contentType = "application/problem+json"
		body = map[string]any{
			"type": "about:blank", "title": http.StatusText(status), "status": status, "detail": message,
		}
	default:
		codeField := application.Errors.CodeField
		if codeField == "" {
			codeField = "code"
		}
		messageField := application.Errors.MessageField
		if messageField == "" {
			messageField = "message"
		}
		body = map[string]any{"error": map[string]any{codeField: code, messageField: message}}
	}
	return Response{Status: status, Body: body, ContentType: contentType, Internal: internal}
}

func filterRecords(records []map[string]any, operation model.Operation, query map[string][]string) []map[string]any {
	filters := map[string]bool{}
	if operation.List != nil {
		for _, name := range operation.List.Filters {
			filters[name] = true
		}
	}
	out := make([]map[string]any, 0, len(records))
	for _, record := range records {
		matches := true
		for name, values := range query {
			if !filters[name] || len(values) == 0 {
				continue
			}
			if _, exists := record[name]; !exists {
				continue
			}
			matched := false
			for _, value := range values {
				if fmt.Sprint(record[name]) == value {
					matched = true
					break
				}
			}
			if !matched {
				matches = false
				break
			}
		}
		if matches {
			out = append(out, record)
		}
	}
	return out
}

func filterInjectionBypass(operation model.Operation, query map[string][]string) (bool, bool) {
	if operation.Weakness != model.WeaknessFilterInjection || operation.List == nil {
		return false, false
	}
	bypass := false
	invalid := false
	for _, field := range operation.List.Filters {
		for _, value := range query[field] {
			lower := strings.ToLower(strings.TrimSpace(value))
			if containsFilterTautology(lower) {
				bypass = true
				continue
			}
			if strings.ContainsAny(lower, "'\"") || strings.Contains(lower, "--") || strings.Contains(lower, "/*") || strings.Contains(lower, "*/") || strings.Contains(lower, ";") {
				invalid = true
			}
		}
	}
	return bypass, invalid
}

func containsFilterTautology(value string) bool {
	compact := strings.Join(strings.Fields(value), " ")
	for _, candidate := range []string{
		"or 1=1", "or true", "or '1'='1", "or \"1\"=\"1\"", "or 'a'='a", "or \"a\"=\"a\"", "or 2>1",
	} {
		if strings.Contains(compact, candidate) {
			return true
		}
	}
	return false
}

func (r *Runtime) pageRecords(operation model.Operation, resource model.Resource, records []map[string]any, total int, sessionID string, query map[string][]string) (pageResult, *Response) {
	result := pageResult{Items: records, Total: total, Limit: len(records), Page: 1}
	if operation.List == nil || operation.List.Pagination == nil {
		if operation.List != nil && operation.List.GeneratedItems > 0 {
			if len(result.Items) > 100 {
				result.Items = result.Items[:100]
			}
			result.HasMore = len(result.Items) < total
		}
		return result, nil
	}
	policy := *operation.List.Pagination
	limit := policy.DefaultLimit
	if limit <= 0 {
		limit = 20
	}
	maxLimit := policy.MaxLimit
	if maxLimit <= 0 {
		maxLimit = 100
	}
	limitParameter := policy.LimitParameter
	if policy.Style == "page" {
		limitParameter = policy.SizeParameter
	}
	if value := firstQuery(query, limitParameter); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > maxLimit {
			return result, r.failure(400, "invalid_request", "request parameters are invalid", "invalid limit")
		}
		limit = parsed
	}
	result.Limit = limit
	var filters []string
	if operation.List != nil {
		filters = operation.List.Filters
	}
	filterHash := queryDigest(query, filters)
	offset := 0
	switch policy.Style {
	case "cursor":
		parameter := policy.CursorParameter
		if parameter == "" {
			parameter = "cursor"
		}
		if token := firstQuery(query, parameter); token != "" {
			decoded, err := r.decodeCursor(token)
			if err != nil || decoded.session != digestString(sessionID) || decoded.resource != digestString(resource.ID) || decoded.filters != filterHash {
				return result, r.failure(400, "invalid_request", "request parameters are invalid", "invalid pagination cursor")
			}
			offset = decoded.offset
		}
	case "page":
		page := 1
		if value := firstQuery(query, policy.PageParameter); value != "" {
			parsed, err := strconv.Atoi(value)
			if err != nil || parsed < 1 {
				return result, r.failure(400, "invalid_request", "request parameters are invalid", "invalid page")
			}
			page = parsed
		}
		result.Page = page
		offset = (page - 1) * limit
	case "offset":
		if value := firstQuery(query, policy.OffsetParameter); value != "" {
			parsed, err := strconv.Atoi(value)
			if err != nil || parsed < 0 {
				return result, r.failure(400, "invalid_request", "request parameters are invalid", "invalid offset")
			}
			offset = parsed
		}
	default:
		return result, r.failure(500, "request_failed", "request could not be completed", "unsupported pagination policy")
	}
	if offset > len(records) {
		offset = len(records)
	}
	result.Offset = offset
	end := offset + limit
	if end > len(records) {
		end = len(records)
	}
	result.Items = records[offset:end]
	result.HasMore = end < len(records)
	if policy.Style == "cursor" && result.HasMore {
		result.NextCursor = r.encodeCursor(cursorClaims{session: digestString(sessionID), resource: digestString(resource.ID), filters: filterHash, offset: end})
	}
	return result, nil
}

func collectionBody(convention model.CollectionConvention, page pageResult, operation model.Operation) any {
	if convention.ItemsField == "" {
		return cloneRecords(page.Items)
	}
	items := make([]any, len(page.Items))
	for index, record := range page.Items {
		items[index] = cloneMap(record)
	}
	body := map[string]any{convention.ItemsField: items}
	if convention.TotalField != "" {
		body[convention.TotalField] = page.Total
	}
	if convention.PageField != "" {
		body[convention.PageField] = page.Page
	}
	if convention.PageSizeField != "" {
		body[convention.PageSizeField] = page.Limit
	}
	if convention.OffsetField != "" {
		body[convention.OffsetField] = page.Offset
	}
	if convention.LimitField != "" {
		body[convention.LimitField] = page.Limit
	}
	if convention.HasMoreField != "" {
		body[convention.HasMoreField] = page.HasMore
	}
	if convention.NextCursorField != "" && page.NextCursor != "" {
		body[convention.NextCursorField] = page.NextCursor
	}
	return body
}

func (r *Runtime) collectionResponse(body any, operation model.Operation) any {
	if len(operation.FollowUps) == 0 {
		return body
	}
	decorate := func(items []any) {
		for index, item := range items {
			record, ok := item.(map[string]any)
			if !ok {
				continue
			}
			items[index] = r.recordResponse(record, operation)
		}
	}
	switch typed := body.(type) {
	case map[string]any:
		field := r.plan.Application.Collection.ItemsField
		if field == "" {
			return body
		}
		items, _ := typed[field].([]any)
		decorate(items)
		typed[field] = items
	case []any:
		decorate(typed)
	}
	return body
}

func (r *Runtime) recordResponse(value any, operation model.Operation) any {
	if len(operation.FollowUps) == 0 {
		return value
	}
	record, ok := value.(map[string]any)
	if !ok {
		return value
	}
	id, _ := record["id"].(string)
	if id == "" {
		id = fmt.Sprint(record["id"])
	}
	links := r.followUpLinks(operation, id)
	if len(links) > 0 {
		record["links"] = links
	}
	return record
}

func (r *Runtime) followUpLinks(operation model.Operation, recordID string) map[string]string {
	if recordID == "" || recordID == "<nil>" {
		return nil
	}
	links := map[string]string{}
	for _, followUp := range operation.FollowUps {
		target, exists := r.operations[followUp.OperationID]
		if !exists || followUp.Relation == "" || target.Path == "" {
			continue
		}
		links[followUp.Relation] = resolveRecordPath(target.Path, recordID)
	}
	return links
}

func resolveRecordPath(path, recordID string) string {
	segments := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for index, segment := range segments {
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			segments[index] = url.PathEscape(recordID)
		}
	}
	return "/" + strings.Join(segments, "/")
}

func linkHeader(links map[string]string) string {
	if len(links) == 0 {
		return ""
	}
	relations := make([]string, 0, len(links))
	for relation := range links {
		relations = append(relations, relation)
	}
	sort.Strings(relations)
	values := make([]string, 0, len(relations))
	for _, relation := range relations {
		values = append(values, "<"+links[relation]+">; rel=\""+relation+"\"")
	}
	return strings.Join(values, ", ")
}

type cursorClaims struct {
	session  [32]byte
	resource [32]byte
	filters  [32]byte
	offset   int
}

func (r *Runtime) encodeCursor(claims cursorClaims) string {
	payload := make([]byte, 32*3+8)
	copy(payload[0:32], claims.session[:])
	copy(payload[32:64], claims.resource[:])
	copy(payload[64:96], claims.filters[:])
	binary.BigEndian.PutUint64(payload[96:], uint64(claims.offset))
	mac := hmac.New(sha256.New, r.cursorKey[:])
	_, _ = mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(append(payload, mac.Sum(nil)...))
}

func (r *Runtime) decodeCursor(token string) (cursorClaims, error) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != 32*4+8 {
		return cursorClaims{}, fmt.Errorf("invalid cursor")
	}
	payload, signature := raw[:len(raw)-32], raw[len(raw)-32:]
	mac := hmac.New(sha256.New, r.cursorKey[:])
	_, _ = mac.Write(payload)
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return cursorClaims{}, fmt.Errorf("invalid cursor signature")
	}
	var claims cursorClaims
	copy(claims.session[:], payload[0:32])
	copy(claims.resource[:], payload[32:64])
	copy(claims.filters[:], payload[64:96])
	offset := binary.BigEndian.Uint64(payload[96:104])
	if offset > maxVirtualRecords {
		return cursorClaims{}, fmt.Errorf("cursor offset out of range")
	}
	claims.offset = int(offset)
	return claims, nil
}

func queryDigest(query map[string][]string, filters []string) [32]byte {
	keys := append([]string(nil), filters...)
	sort.Strings(keys)
	hash := sha256.New()
	for _, key := range keys {
		_, _ = hash.Write([]byte(key))
		_, _ = hash.Write([]byte{0})
		for _, value := range query[key] {
			_, _ = hash.Write([]byte(value))
			_, _ = hash.Write([]byte{0})
		}
	}
	var out [32]byte
	copy(out[:], hash.Sum(nil))
	return out
}

func digestString(value string) [32]byte { return sha256.Sum256([]byte(value)) }

func firstQuery(query map[string][]string, name string) string {
	if name == "" || len(query[name]) == 0 {
		return ""
	}
	return query[name][0]
}

func (r *Runtime) handleLookup(operation model.Operation, _ *sessionState, request Request) Response {
	if operation.Lookup == nil {
		return *r.failure(500, "request_failed", "request could not be completed", "lookup policy is missing")
	}
	target := lookupTarget(operation.Lookup, request)
	parsed, err := url.Parse(target)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil {
		return *r.failure(400, "invalid_request", "request parameters are invalid", "invalid lookup target")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return *r.failure(400, "invalid_request", "request parameters are invalid", "unsupported lookup target")
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	allowed := operation.Lookup.AllowedHosts
	if len(allowed) == 0 {
		allowed = r.plan.Application.AllowedHosts
	}
	if !containsFold(allowed, host) {
		return *r.failure(403, "forbidden", "request is not permitted", "lookup host is not approved")
	}
	for _, result := range operation.Lookup.Results {
		if !strings.EqualFold(strings.TrimSuffix(result.Host, "."), host) {
			continue
		}
		value, decodeErr := decodeFixture(result.Body)
		if decodeErr != nil {
			return *r.failure(500, "request_failed", "request could not be completed", "lookup result is invalid")
		}
		if failure := r.validateResponse(result.Schema, value); failure != nil {
			return *failure
		}
		status := result.Status
		if status == 0 {
			status = 200
		}
		return r.successResponse(status, value, operation, nil)
	}
	status := operation.Lookup.DefaultStatus
	if status == 0 {
		status = 404
	}
	return *r.failure(status, "not_found", "requested resource was not found", "lookup result not found")
}

func lookupTarget(policy *model.LookupPolicy, request Request) string {
	switch policy.TargetFrom {
	case "query":
		return firstQuery(request.Query, policy.TargetField)
	case "path":
		return lastPathValue(request.Params)
	case "body":
		if body, ok := request.Body.(map[string]any); ok {
			return fmt.Sprint(body[policy.TargetField])
		}
	}
	if value := firstQuery(request.Query, policy.TargetField); value != "" {
		return value
	}
	if body, ok := request.Body.(map[string]any); ok {
		return fmt.Sprint(body[policy.TargetField])
	}
	return ""
}

func containsFold(values []string, target string) bool {
	for _, value := range values {
		if strings.EqualFold(strings.TrimSuffix(value, "."), target) {
			return true
		}
	}
	return false
}

func (r *Runtime) handleDownload(operation model.Operation, state *sessionState, request Request) Response {
	resource, ok := r.resources[operation.Resource]
	if !ok || operation.Response == nil || len(operation.Response.Columns) == 0 {
		return *r.failure(500, "request_failed", "request could not be completed", "download policy is incomplete")
	}
	records := r.materializeVirtual(resource, operation, state.collections[operation.Resource], state)
	bypass, invalid := filterInjectionBypass(operation, request.Query)
	if invalid && !bypass {
		return *r.failure(500, "request_failed", "request could not be completed", "filter expression could not be evaluated")
	}
	if !bypass {
		records = filterRecords(records, operation, request.Query)
	}
	limit := operation.Response.MaxRows
	if limit <= 0 || limit > 5000 {
		limit = 5000
	}
	if len(records) > limit {
		records = records[:limit]
	}
	var buffer bytes.Buffer
	writer := csv.NewWriter(&buffer)
	if err := writer.Write(operation.Response.Columns); err != nil {
		return *r.failure(500, "request_failed", "request could not be completed", "export could not be created")
	}
	for _, record := range records {
		row := make([]string, len(operation.Response.Columns))
		for index, column := range operation.Response.Columns {
			row[index] = csvValue(record[column])
		}
		if err := writer.Write(row); err != nil {
			return *r.failure(500, "request_failed", "request could not be completed", "export could not be created")
		}
	}
	writer.Flush()
	if writer.Error() != nil || buffer.Len() > maxExportBytes {
		return *r.failure(500, "request_failed", "request could not be completed", "export limit exceeded")
	}
	contentType := operation.Response.ContentType
	if contentType == "" {
		contentType = "text/csv; charset=utf-8"
	}
	headers := map[string]string{"Content-Disposition": `attachment; filename="` + resource.ID + `-export.csv"`}
	if len(records) > 0 {
		if links := r.followUpLinks(operation, fmt.Sprint(records[0]["id"])); len(links) > 0 {
			headers["Link"] = linkHeader(links)
		}
	}
	return Response{
		Status: operationStatus(operation, 200), Raw: append([]byte(nil), buffer.Bytes()...), ContentType: contentType,
		Headers: headers,
	}
}

func csvValue(value any) string {
	switch typed := value.(type) {
	case nil:
		return ""
	case string:
		return typed
	case json.Number:
		return typed.String()
	default:
		if encoded, err := json.Marshal(typed); err == nil {
			return string(encoded)
		}
		return fmt.Sprint(typed)
	}
}

func (r *Runtime) startJob(resource model.Resource, record map[string]any, state *sessionState) *Response {
	policy := resource.Job
	now := r.now().UTC()
	for id, job := range state.jobs {
		if !job.expires.IsZero() && now.After(job.expires) {
			delete(state.jobs, id)
		}
	}
	maxJobs := policy.MaxPerSession
	if maxJobs <= 0 {
		maxJobs = 4
	}
	activeJobs := 0
	for _, job := range state.jobs {
		if job.resourceID == resource.ID {
			activeJobs++
		}
	}
	if activeJobs >= maxJobs {
		response := r.failure(429, "rate_limited", "too many active operations", "job capacity reached")
		response.Headers = map[string]string{"Retry-After": strconv.Itoa(defaultInt(policy.RetryAfterSeconds, 5))}
		return response
	}
	id := r.nextRecordID(resource, state)
	record["id"] = id
	record[policy.StatusField] = policy.InitialStatus
	if policy.CreatedField != "" {
		record[policy.CreatedField] = now.Format(time.RFC3339)
	}
	if policy.UpdatedField != "" {
		record[policy.UpdatedField] = now.Format(time.RFC3339)
	}
	completedAfter := time.Duration(defaultInt(policy.CompletedAfter, 60)) * time.Second
	retention := time.Duration(defaultInt(policy.RetentionSeconds, 1800)) * time.Second
	state.jobs[id] = jobState{started: now, expires: now.Add(completedAfter + retention), resourceID: resource.ID}
	return nil
}

func (r *Runtime) advanceJob(resource model.Resource, record map[string]any, state *sessionState, id string) *Response {
	policy := resource.Job
	job, exists := state.jobs[id]
	if !exists {
		return nil
	}
	elapsed := r.now().UTC().Sub(job.started)
	completedAfter := time.Duration(defaultInt(policy.CompletedAfter, 60)) * time.Second
	if !job.expires.IsZero() && r.now().UTC().After(job.expires) {
		delete(state.jobs, id)
		return r.failure(404, "not_found", "resource not found", "job expired")
	}
	if elapsed < completedAfter {
		job.polls++
		state.jobs[id] = job
		if policy.PollLimit > 0 && job.polls > policy.PollLimit {
			response := r.failure(429, "rate_limited", "too many status requests", "job poll limit reached")
			response.Headers = map[string]string{"Retry-After": strconv.Itoa(defaultInt(policy.RetryAfterSeconds, 5))}
			return response
		}
	}
	status := policy.InitialStatus
	if elapsed >= time.Duration(defaultInt(policy.RunningAfter, 5))*time.Second {
		status = policy.RunningStatus
	}
	if elapsed >= completedAfter {
		status = policy.CompletedStatus
	}
	if fmt.Sprint(record[policy.StatusField]) != status {
		record[policy.StatusField] = status
		if policy.UpdatedField != "" {
			record[policy.UpdatedField] = r.now().UTC().Format(time.RFC3339)
		}
	}
	return nil
}

func defaultInt(value, fallback int) int {
	if value <= 0 {
		return fallback
	}
	return value
}

func (r *Runtime) applyWorkflow(workflow *model.Workflow, resource model.Resource, record map[string]any, state *sessionState, request Request) (map[string]any, *Response) {
	for _, condition := range workflow.Require {
		value, exists := record[condition.Field]
		if !exists {
			if condition.OnMissing == "allow" {
				continue
			}
			return nil, r.failure(409, "invalid_state", "operation cannot be completed in the current state", "required field is missing")
		}
		matched := false
		for _, allowed := range condition.In {
			if sameJSON(value, allowed) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, r.failure(409, "invalid_state", "operation cannot be completed in the current state", "workflow precondition failed")
		}
	}
	updated := cloneMap(record)
	for _, assignment := range workflow.Set {
		value, ok := resolveValue(assignment, assignment.Field, updated, request)
		if !ok {
			return nil, r.failure(400, "invalid_request", "required operation input is missing", "workflow value is unavailable")
		}
		updated[assignment.Field] = value
	}
	for _, related := range workflow.Create {
		target, exists := r.resources[related.Resource]
		if !exists {
			return nil, r.failure(500, "request_failed", "request could not be completed", "workflow target resource is missing")
		}
		create := map[string]any{}
		for field, source := range related.Values {
			value, ok := resolveValue(source, field, updated, request)
			if !ok {
				return nil, r.failure(400, "invalid_request", "required operation input is missing", "related value is unavailable")
			}
			create[field] = value
		}
		create["id"] = r.nextRecordID(target, state)
		if failure := r.validateRelationships(target, create, state); failure != nil {
			return nil, failure
		}
		if failure := r.validateResourceResponse(target.Schema, create); failure != nil {
			return nil, failure
		}
		records := state.collections[target.ID]
		if len(records) >= r.maxRecords {
			return nil, r.failure(409, "storage_limit_reached", "resource cannot accept additional records", "related resource capacity reached")
		}
		state.collections[target.ID] = append(records, create)
	}
	return updated, nil
}

func resolveValue(source model.FieldValue, field string, record map[string]any, request Request) (any, bool) {
	name := source.Name
	if name == "" {
		name = field
	}
	switch source.From {
	case "body":
		if body, ok := request.Body.(map[string]any); ok {
			value, exists := body[name]
			return cloneValue(value), exists
		}
		return nil, false
	case "query":
		values := request.Query[name]
		if len(values) == 0 {
			return nil, false
		}
		return values[0], true
	case "path":
		if value := lastPathValue(request.Params); value != "" {
			return value, true
		}
		return nil, false
	case "record":
		value, exists := record[name]
		return cloneValue(value), exists
	case "", "literal":
		return cloneValue(source.Value), true
	default:
		return nil, false
	}
}

func sameJSON(left, right any) bool {
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftJSON, rightJSON) || fmt.Sprint(left) == fmt.Sprint(right)
}

func cloneWorld(state *sessionState) *sessionState {
	out := &sessionState{sessionID: state.sessionID, collections: map[string][]map[string]any{}, generated: map[string][]map[string]any{}, nextID: map[string]int{}, jobs: map[string]jobState{}}
	for resource, records := range state.collections {
		out.collections[resource] = cloneRecords(records)
	}
	for resource, records := range state.generated {
		out.generated[resource] = cloneRecords(records)
	}
	for resource, sequence := range state.nextID {
		out.nextID[resource] = sequence
	}
	for id, job := range state.jobs {
		out.jobs[id] = job
	}
	return out
}

func commitWorld(state *sessionState, world *sessionState) {
	state.collections = world.collections
	state.generated = world.generated
	state.nextID = world.nextID
	state.jobs = world.jobs
}

func validateDownloadSchema(operation model.Operation) error {
	if operation.Response == nil {
		return fmt.Errorf("download response contract is missing")
	}
	if len(operation.Response.Columns) == 0 {
		return fmt.Errorf("download columns are required")
	}
	for _, column := range operation.Response.Columns {
		if strings.TrimSpace(column) == "" {
			return fmt.Errorf("download column names must not be empty")
		}
	}
	return nil
}

func ValidateLookupSchema(policy *model.LookupPolicy) error {
	if policy == nil {
		return fmt.Errorf("lookup policy is missing")
	}
	seen := map[string]bool{}
	for _, result := range policy.Results {
		host := strings.ToLower(strings.TrimSuffix(result.Host, "."))
		if host == "" || seen[host] {
			return fmt.Errorf("lookup result hosts must be unique and non-empty")
		}
		seen[host] = true
		var value any
		if len(result.Body) == 0 || json.Unmarshal(result.Body, &value) != nil {
			return fmt.Errorf("lookup result %q has an invalid JSON body", result.Host)
		}
		if len(result.Schema) > 0 {
			if err := schema.Validate(result.Schema, value); err != nil {
				return fmt.Errorf("lookup result %q: %w", result.Host, err)
			}
		}
	}
	return nil
}
