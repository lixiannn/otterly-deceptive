package planner

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/model"
	"github.com/lixiannn/otterly-deceptive/internal/routes"
	jsonschema "github.com/lixiannn/otterly-deceptive/internal/schema"
)

type CompileIssue struct {
	Code    string `json:"code"`
	Path    string `json:"path"`
	Message string `json:"message"`
}

type CompiledPlan struct {
	Intent GenerationIntent
	Plan   model.Plan
}

type collisionRoute struct {
	method   string
	template routes.Template
}

type Compiler struct {
	Spec                  model.Spec
	Planning              PlanningContext
	Complexity            string
	ReferenceOperationIDs map[string]bool
}

type compiledField struct {
	Key       string
	Type      string
	Required  bool
	Example   any
	Options   []string
	Reference string
}

func (c Compiler) Compile(intent GenerationIntent) (CompiledPlan, []CompileIssue) {
	intent = intent.clone()
	intent.normalizeIntentKeys()
	issues := validateIntentShape(intent, c.Spec)
	progressEntities := map[string]bool{}
	for _, operation := range intent.Operations {
		if operationBehavior(operation) == "progress" {
			progressEntities[normalizeSemanticKey(operation.Entity)] = true
		}
	}
	entities := append([]EntityIntent(nil), intent.Entities...)
	sort.Slice(entities, func(left, right int) bool { return entities[left].Key < entities[right].Key })
	resources := make([]model.Resource, 0, len(entities))
	resourceByKey := map[string]model.Resource{}
	fieldsByEntity := map[string][]compiledField{}
	proposedEntityKeys := map[string]bool{}
	for _, entity := range entities {
		proposedEntityKeys[entity.Key] = true
	}
	for _, entity := range entities {
		fields := prepareFields(entity, proposedEntityKeys)
		fieldsByEntity[entity.Key] = fields
		resource := compileEntity(entity, fields, progressEntities[entity.Key])
		resources = append(resources, resource)
		resourceByKey[entity.Key] = resource
	}
	for index := range resources {
		fillResourceFixtures(&resources[index], fieldsByEntity[resources[index].ID], resourceByKey, c.Planning)
	}

	operations := append([]OperationIntent(nil), intent.Operations...)
	sort.SliceStable(operations, func(left, right int) bool {
		if operations[left].SourceOperationID != operations[right].SourceOperationID {
			return operations[left].SourceOperationID < operations[right].SourceOperationID
		}
		if operations[left].Behavior != operations[right].Behavior {
			return operations[left].Behavior < operations[right].Behavior
		}
		if operations[left].Entity != operations[right].Entity {
			return operations[left].Entity < operations[right].Entity
		}
		return operations[left].Purpose < operations[right].Purpose
	})
	compiledOperations := make([]model.Operation, 0, len(operations))
	occupied := existingCollisionRoutes(c.Spec)
	if c.Planning.DiscoveryPath != "" {
		if template, err := routes.Parse(c.Planning.DiscoveryPath); err == nil {
			occupied = append(occupied, collisionRoute{method: "GET", template: template})
		}
	}
	sourceOperations := operationIndex(c.Spec.Operations)
	usedIDs := map[string]bool{}
	for index, semantic := range operations {
		operation, issue, ok := compileOperation(semantic, index, resourceByKey, sourceOperations, c.Planning, occupied, usedIDs)
		if issue != nil {
			issues = append(issues, *issue)
		}
		if !ok {
			if issue == nil {
				issues = append(issues, CompileIssue{Code: "lookup_host_unavailable", Path: fmt.Sprintf("operations[%d]", index), Message: "lookup requires at least one explicitly configured allowed host"})
			}
			continue
		}
		compiledOperations = append(compiledOperations, operation)
		occupied = append(occupied, collisionRoute{method: operation.Method, template: mustRoute(operation.Path)})
	}
	linkOperations(compiledOperations)
	application := model.ApplicationProfile{
		Locale: c.Planning.Locale, Timezone: c.Planning.Timezone, Currency: c.Planning.Currency,
		DataDomains: append([]string(nil), c.Planning.AllowedDataDomains...), AllowedHosts: append([]string(nil), c.Planning.AllowedHosts...),
		Collection: model.CollectionConvention{ItemsField: "items", TotalField: "total", PageField: "page", PageSizeField: "page_size", HasMoreField: "has_more"},
		Errors:     model.ErrorConvention{Style: "nested", CodeField: "code", MessageField: "message"},
	}
	if application.Locale == "" {
		application.Locale = "en"
	}
	if application.Timezone == "" {
		application.Timezone = "UTC"
	}
	if application.Currency == "" {
		application.Currency = "USD"
	}
	complexity := c.Complexity
	if complexity == "" {
		complexity = "coherent"
	}
	plan := model.Plan{Version: model.PlanVersion, Summary: strings.TrimSpace(intent.Summary), Complexity: complexity, Application: application, Resources: resources, Operations: compiledOperations}
	return CompiledPlan{Intent: intent, Plan: plan}, issues
}

func validateIntentShape(intent GenerationIntent, spec model.Spec) []CompileIssue {
	issues := make([]CompileIssue, 0)
	if strings.TrimSpace(intent.Summary) == "" {
		issues = append(issues, CompileIssue{Code: "summary_required", Path: "summary", Message: "summary is required"})
	}
	if len(intent.Summary) > 2048 {
		issues = append(issues, CompileIssue{Code: "summary_too_long", Path: "summary", Message: "summary exceeds 2048 characters"})
	}
	knownSourceOperations := operationIndex(spec.Operations)
	applicationResources := sourceResourceAliases(spec)
	entities := map[string]bool{}
	for _, entity := range intent.Entities {
		path := fmt.Sprintf("entities[%s]", entity.Key)
		if entity.Key == "" || len(entity.Key) > 64 || entities[entity.Key] {
			issues = append(issues, CompileIssue{Code: "duplicate_entity_key", Path: path, Message: "entity keys must be non-empty, at most 64 characters, and unique"})
		}
		entities[entity.Key] = true
		if strings.TrimSpace(entity.Label) == "" {
			issues = append(issues, CompileIssue{Code: "entity_label_required", Path: path + ".label", Message: "entity label is required"})
		}
		if len(entity.Label) > 64 {
			issues = append(issues, CompileIssue{Code: "entity_label_too_long", Path: path + ".label", Message: "entity label exceeds 64 characters"})
		}
		if len(entity.Fields) == 0 {
			issues = append(issues, CompileIssue{Code: "entity_fields_required", Path: path + ".fields", Message: "entity requires at least one business field"})
		}
		fields := map[string]bool{}
		for fieldIndex, field := range entity.Fields {
			fieldPath := fmt.Sprintf("%s.fields[%d]", path, fieldIndex)
			if field.Key == "" || len(field.Key) > 64 || fields[field.Key] {
				issues = append(issues, CompileIssue{Code: "invalid_field_key", Path: fieldPath, Message: "field keys must be non-empty, at most 64 characters, and unique"})
			}
			fields[field.Key] = true
			for valueIndex, value := range field.AllowedValues {
				if len(value) > 64 {
					issues = append(issues, CompileIssue{Code: "field_limits_exceeded", Path: fmt.Sprintf("%s.allowed_values[%d]", fieldPath, valueIndex), Message: "allowed value exceeds 64 characters"})
				}
			}
			if field.Example != nil && !isScalarExample(field.Example) {
				issues = append(issues, CompileIssue{Code: "invalid_field_example", Path: fieldPath + ".example", Message: "field example must be a scalar string, number, or boolean"})
			}
		}
	}
	for _, entity := range intent.Entities {
		path := fmt.Sprintf("entities[%s]", entity.Key)
		relationshipFields := map[string]bool{}
		for relationshipIndex, relationship := range entity.Relationships {
			relationshipPath := fmt.Sprintf("%s.relationships[%d]", path, relationshipIndex)
			if relationship.Field == "" || len(relationship.Field) > 64 || relationship.Field == "id" || relationshipFields[relationship.Field] {
				issues = append(issues, CompileIssue{Code: "invalid_relationship_field", Path: relationshipPath + ".field", Message: "relationship fields must be non-empty, at most 64 characters, unique, and not id"})
			}
			relationshipFields[relationship.Field] = true
			if relationship.Target == "" || len(relationship.Target) > 64 || !entities[normalizeSemanticKey(relationship.Target)] && !applicationResources[normalizeSemanticKey(relationship.Target)] {
				issues = append(issues, CompileIssue{Code: "unknown_reference", Path: relationshipPath + ".target", Message: fmt.Sprintf("relationship target must name a proposed entity key or an existing application resource; got %q", relationship.Target)})
			}
			if field, exists := findField(entity, relationship.Field); exists && len(field.AllowedValues) > 0 {
				issues = append(issues, CompileIssue{Code: "relationship_enum_conflict", Path: relationshipPath, Message: fmt.Sprintf("relationship field %q cannot also declare allowed_values", relationship.Field)})
			}
		}
	}
	for index, operation := range intent.Operations {
		path := fmt.Sprintf("operations[%d]", index)
		exactRoute := strings.TrimSpace(operation.Path) != "" || strings.TrimSpace(operation.Method) != ""
		if operation.SourceOperationID != "" {
			if _, exists := knownSourceOperations[operation.SourceOperationID]; !exists {
				issues = append(issues, CompileIssue{Code: "unknown_source_operation", Path: path + ".source_operation_id", Message: fmt.Sprintf("source operation %q is not in the OpenAPI contract", operation.SourceOperationID)})
			}
		} else if !exactRoute {
			issues = append(issues, CompileIssue{Code: "route_required", Path: path, Message: "set an exact path and method for the proposed operation"})
		}
		if exactRoute {
			if strings.TrimSpace(operation.Path) == "" {
				issues = append(issues, CompileIssue{Code: "path_required", Path: path + ".path", Message: "path is required when method is set"})
			} else if _, err := routes.Parse(operation.Path); err != nil {
				issues = append(issues, CompileIssue{Code: "invalid_path", Path: path + ".path", Message: err.Error()})
			}
			switch strings.ToUpper(strings.TrimSpace(operation.Method)) {
			case "GET", "POST", "PATCH", "DELETE":
			default:
				issues = append(issues, CompileIssue{Code: "unsupported_method", Path: path + ".method", Message: "method must be GET, POST, PATCH, or DELETE"})
			}
		}
		if operation.Entity == "" || len(operation.Entity) > 64 || !entities[normalizeSemanticKey(operation.Entity)] {
			issues = append(issues, CompileIssue{Code: "unknown_entity", Path: path + ".entity", Message: fmt.Sprintf("unknown entity %q", operation.Entity)})
		}
		if strings.TrimSpace(operation.Path) == "" && operation.Behavior != "" && !supportedBehavior(operation.Behavior) {
			issues = append(issues, CompileIssue{Code: "unsupported_behavior", Path: path + ".behavior", Message: fmt.Sprintf("unsupported behavior %q", operation.Behavior)})
		} else if operation.Behavior == "" && !exactRoute {
			issues = append(issues, CompileIssue{Code: "behavior_required", Path: path + ".behavior", Message: "behavior is required when path and method are omitted"})
		}
		if strings.TrimSpace(operation.Purpose) == "" {
			issues = append(issues, CompileIssue{Code: "operation_purpose_required", Path: path + ".purpose", Message: "operation purpose is required"})
		}
		if len(operation.Purpose) > 512 || len(operation.Path) > 256 || len(operation.RouteHint) > 64 || len(operation.TargetState) > 64 {
			issues = append(issues, CompileIssue{Code: "operation_limits_exceeded", Path: path, Message: "operation purpose, path, route hint, or target state exceeds semantic limits"})
		}
	}
	return issues
}

func findField(entity EntityIntent, key string) (FieldIntent, bool) {
	for _, field := range entity.Fields {
		if normalizeSemanticKey(field.Key) == normalizeSemanticKey(key) {
			return field, true
		}
	}
	return FieldIntent{}, false
}

func isScalarExample(value any) bool {
	switch value.(type) {
	case nil, string, bool, json.Number, float32, float64, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return true
	default:
		return false
	}
}

func prepareFields(entity EntityIntent, proposedEntityKeys map[string]bool) []compiledField {
	relationshipTargets := map[string]string{}
	for _, relationship := range entity.Relationships {
		relationshipTargets[normalizeSemanticKey(relationship.Field)] = normalizeSemanticKey(relationship.Target)
	}
	fields := make([]compiledField, 0, len(entity.Fields)+len(entity.Relationships))
	seen := map[string]bool{}
	for _, field := range entity.Fields {
		key := normalizeSemanticKey(field.Key)
		if key == "id" || seen[key] {
			continue
		}
		seen[key] = true
		if target, exists := relationshipTargets[key]; exists {
			fields = append(fields, compiledRelationshipField(key, field.Required, target, proposedEntityKeys))
			continue
		}
		options := normalizeAllowedValues(field.AllowedValues)
		if len(options) > 0 {
			fields = append(fields, compiledField{Key: key, Type: "enum", Required: field.Required, Options: options})
			continue
		}
		fields = append(fields, compiledField{Key: key, Type: inferFieldType(field.Example), Required: field.Required, Example: field.Example})
	}
	for _, relationship := range entity.Relationships {
		key := normalizeSemanticKey(relationship.Field)
		if seen[key] {
			continue
		}
		fields = append(fields, compiledRelationshipField(key, false, normalizeSemanticKey(relationship.Target), proposedEntityKeys))
	}
	return fields
}

func compiledRelationshipField(key string, required bool, target string, proposedEntityKeys map[string]bool) compiledField {
	if proposedEntityKeys[target] {
		return compiledField{Key: key, Type: "reference", Required: required, Reference: target}
	}
	return compiledField{Key: key, Type: "external_reference", Required: required, Reference: target}
}

func normalizeAllowedValues(values []string) []string {
	out := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

func inferFieldType(example any) string {
	switch value := example.(type) {
	case nil:
		return "text"
	case bool:
		return "boolean"
	case json.Number:
		text := value.String()
		if strings.ContainsAny(text, ".eE") {
			return "decimal"
		}
		if _, err := strconv.ParseInt(text, 10, 64); err == nil {
			return "integer"
		}
		return "decimal"
	case float64:
		if math.Trunc(value) == value {
			return "integer"
		}
		return "decimal"
	case float32:
		if math.Trunc(float64(value)) == float64(value) {
			return "integer"
		}
		return "decimal"
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return "integer"
	case string:
		if _, err := time.Parse(time.RFC3339, value); err == nil {
			return "timestamp"
		}
		if _, err := time.Parse("2006-01-02", value); err == nil {
			return "date"
		}
		return "text"
	default:
		return "text"
	}
}

func compileEntity(entity EntityIntent, fields []compiledField, hasProgress bool) model.Resource {
	properties := map[string]any{"id": map[string]any{"type": "string", "minLength": 1, "maxLength": 64}}
	required := []any{"id"}
	relationships := make([]model.Relationship, 0)
	hasStatus := false
	for _, field := range fields {
		if field.Key == "status" {
			hasStatus = true
		}
		properties[field.Key] = fieldSchema(field)
		if field.Required {
			required = append(required, field.Key)
		}
		if field.Type == "reference" {
			relationships = append(relationships, model.Relationship{Field: field.Key, Resource: field.Reference, OnDelete: "restrict"})
		}
	}
	if hasProgress && !hasStatus {
		properties["status"] = map[string]any{"type": "string", "enum": []string{"ready", "in_progress", "complete"}}
		required = append(required, "status")
	}
	schema, _ := json.Marshal(map[string]any{"type": "object", "required": required, "additionalProperties": false, "properties": properties})
	label := cleanLabel(entity.Label, entity.Key)
	return model.Resource{ID: entity.Key, Name: label, Plural: pluralLabel(label), IDPrefix: idPrefix(entity.Key), Schema: schema, Relationships: relationships}
}

func fieldSchema(field compiledField) map[string]any {
	switch field.Type {
	case "integer":
		return map[string]any{"type": "integer", "minimum": 0}
	case "decimal":
		return map[string]any{"type": "number", "minimum": 0}
	case "boolean":
		return map[string]any{"type": "boolean"}
	case "date":
		return map[string]any{"type": "string", "format": "date"}
	case "timestamp":
		return map[string]any{"type": "string", "format": "date-time"}
	case "enum":
		options := make([]any, 0, len(field.Options))
		for _, option := range field.Options {
			options = append(options, option)
		}
		return map[string]any{"type": "string", "enum": options}
	case "reference", "external_reference":
		return map[string]any{"type": "string", "minLength": 1, "maxLength": 64}
	default:
		return map[string]any{"type": "string", "minLength": 1, "maxLength": 128}
	}
}

func fillResourceFixtures(resource *model.Resource, fields []compiledField, resources map[string]model.Resource, planning PlanningContext) {
	fixtureCount := 3
	resource.Fixtures = make([]json.RawMessage, 0, fixtureCount)
	for index := 0; index < fixtureCount; index++ {
		record := map[string]any{"id": fixtureID(resource.IDPrefix, index)}
		for _, field := range fields {
			value := field.Example
			switch field.Type {
			case "reference":
				if target, exists := resources[field.Reference]; exists {
					value = fixtureID(target.IDPrefix, index%fixtureCount)
				} else {
					value = "record"
				}
			case "external_reference":
				if value == nil {
					value = fixtureID(idPrefix(field.Reference), index)
				}
			case "enum":
				value = field.Options[index%len(field.Options)]
			}
			if value == nil {
				value = exampleValue(field, resource.Plural, index, planning)
			}
			record[field.Key] = value
		}
		if _, exists := record["status"]; !exists && schemaHasField(resource.Schema, "status") {
			record["status"] = "ready"
		}
		encoded, _ := json.Marshal(record)
		resource.Fixtures = append(resource.Fixtures, encoded)
	}
}

func schemaHasField(schema json.RawMessage, field string) bool {
	var parsed map[string]any
	if json.Unmarshal(schema, &parsed) != nil {
		return false
	}
	properties, _ := parsed["properties"].(map[string]any)
	_, exists := properties[field]
	return exists
}

func exampleValue(field compiledField, label string, index int, planning PlanningContext) any {
	switch field.Type {
	case "integer":
		return 10 + index
	case "decimal":
		return 12.5 + float64(index)
	case "boolean":
		return index%2 == 0
	case "date":
		return fmt.Sprintf("2026-01-%02d", 15+index)
	case "timestamp":
		return fmt.Sprintf("2026-01-%02dT09:30:00Z", 15+index)
	case "enum":
		if len(field.Options) > 0 {
			return field.Options[index%len(field.Options)]
		}
	case "reference", "external_reference":
		return "record"
	}
	return fmt.Sprintf("%s %d", label, index+1)
}

func compileOperation(semantic OperationIntent, index int, resources map[string]model.Resource, sourceOperations map[string]model.Operation, planning PlanningContext, occupied []collisionRoute, usedIDs map[string]bool) (model.Operation, *CompileIssue, bool) {
	sourceOperation, hasSource := sourceOperations[semantic.SourceOperationID]
	behavior := normalizeSemanticKey(semantic.Behavior)
	resource := resources[normalizeSemanticKey(semantic.Entity)]
	operationID := deriveOperationID(semantic, index, usedIDs)
	method := strings.ToUpper(strings.TrimSpace(semantic.Method))
	path := strings.TrimSpace(semantic.Path)
	var action string
	exactRoute := path != ""
	if exactRoute {
		if method == "" {
			method, _ = operationMethodAndAction(behavior)
		}
		behavior = inferExactBehavior(method, path)
		_, action = operationMethodAndAction(behavior)
		template, err := routes.Parse(path)
		if err != nil {
			return model.Operation{}, &CompileIssue{Code: "invalid_path", Path: fmt.Sprintf("operations[%d].path", index), Message: err.Error()}, false
		}
		var collision *CompileIssue
		if routeCollides(method, template, occupied) {
			collision = &CompileIssue{Code: "route_collision", Path: fmt.Sprintf("operations[%d].path", index), Message: fmt.Sprintf("%s %s overlaps an existing or previously proposed operation; choose a different route", method, path)}
		}
		operation := model.Operation{
			ID: operationID, Kind: "decoy", Method: method, Path: path,
			Resource: resource.ID, Action: action, PublicSummary: strings.TrimSpace(semantic.Purpose),
			Description: strings.TrimSpace(semantic.Purpose), Rationale: "Application functionality proposed by the configured model",
		}
		if hasSource {
			operation.AnchorOperationID = sourceOperation.ID
			operation.Tags = append([]string(nil), sourceOperation.Tags...)
		}
		compiled, issue, ok := compileOperationBehavior(operation, behavior, resource, semantic, planning)
		if ok {
			compiled.Weakness = weaknessFor(behavior)
		}
		if collision != nil && ok && issue == nil {
			return compiled, collision, true
		}
		return compiled, issue, ok
	}
	if !hasSource {
		return model.Operation{}, &CompileIssue{Code: "route_required", Path: fmt.Sprintf("operations[%d]", index), Message: "set an exact path and method for the proposed operation"}, false
	}
	method, action = operationMethodAndAction(behavior)
	path = collisionSafePath(sourceOperation.Path, semantic.RouteHint, behavior, index, method, occupied)
	operation := model.Operation{
		ID: operationID, Kind: "decoy", Method: method, Path: path,
		AnchorOperationID: sourceOperation.ID, Tags: append([]string(nil), sourceOperation.Tags...),
		Resource: resource.ID, Action: action, PublicSummary: strings.TrimSpace(semantic.Purpose),
		Description: strings.TrimSpace(semantic.Purpose), Rationale: "Adjacent application workflow",
	}
	compiled, issue, ok := compileOperationBehavior(operation, behavior, resource, semantic, planning)
	if ok {
		compiled.Weakness = weaknessFor(behavior)
	}
	return compiled, issue, ok
}

func compileOperationBehavior(operation model.Operation, behavior string, resource model.Resource, semantic OperationIntent, planning PlanningContext) (model.Operation, *CompileIssue, bool) {
	if behavior == "lookup" {
		operation.Resource = ""
		if len(planning.AllowedHosts) == 0 {
			return model.Operation{}, nil, false
		}
		targetField := firstField(resource.Schema)
		if targetField == "" {
			targetField = "query"
		}
		body, _ := json.Marshal(map[string]any{"available": true})
		operation.Parameters = []model.Parameter{{Name: targetField, In: "query", Required: true, Schema: mustJSON(map[string]any{"type": "string", "minLength": 1})}}
		operation.Lookup = &model.LookupPolicy{TargetField: targetField, TargetFrom: "query", AllowedHosts: append([]string(nil), planning.AllowedHosts...), DefaultStatus: 404, Results: []model.LookupCase{{Host: planning.AllowedHosts[0], Status: 200, Body: body}}}
		return operation, nil, true
	}
	switch behavior {
	case "browse":
		operation.Parameters = []model.Parameter{
			{Name: "page", In: "query", Schema: mustJSON(map[string]any{"type": "integer", "minimum": 1})},
			{Name: "page_size", In: "query", Schema: mustJSON(map[string]any{"type": "integer", "minimum": 1, "maximum": 100})},
		}
		operation.Response = &model.ResponseContract{Status: 200, Body: "collection", ContentType: "application/json"}
		operation.List = &model.ListPolicy{Pagination: &model.Pagination{Style: "page", PageParameter: "page", SizeParameter: "page_size", DefaultLimit: 20, MaxLimit: 100}, GeneratedItems: 120}
		if field := filterField(resource.Schema); field != "" {
			operation.Parameters = append(operation.Parameters, model.Parameter{Name: field, In: "query", Schema: mustJSON(map[string]any{"type": "string", "maxLength": 128})})
			operation.List.Filters = []string{field}
		}
	case "create":
		operation.RequestSchema = requestSchema(resource.Schema, true)
		operation.Response = &model.ResponseContract{Status: 201, Body: "resource", ContentType: "application/json"}
	case "update":
		operation.RequestSchema = requestSchema(resource.Schema, false)
		operation.Response = &model.ResponseContract{Status: 200, Body: "resource", ContentType: "application/json"}
	case "delete":
		operation.Response = &model.ResponseContract{Status: 204, Body: "empty"}
	case "progress":
		state := progressState(resource, semantic.TargetState)
		operation.Response = &model.ResponseContract{Status: 200, Body: "resource", ContentType: "application/json"}
		operation.Workflow = &model.Workflow{Set: []model.FieldValue{{Field: "status", Value: state}}}
	case "export":
		operation.List = &model.ListPolicy{GeneratedItems: 120}
		operation.Response = &model.ResponseContract{
			Status: 200, Body: "csv", ContentType: "text/csv; charset=utf-8",
			Columns: resourceColumns(resource.Schema), MaxRows: 500,
		}
	default:
		operation.Response = &model.ResponseContract{Status: 200, Body: "resource", ContentType: "application/json"}
	}
	return operation, nil, true
}

func inferExactBehavior(method, rawPath string) string {
	trimmed := strings.TrimRight(rawPath, "/")
	last := ""
	if index := strings.LastIndex(trimmed, "/"); index >= 0 {
		last = trimmed[index+1:]
	}
	switch strings.ToUpper(method) {
	case "GET":
		if isExportPath(rawPath) {
			return "export"
		}
		if pathContainsParameter(rawPath) {
			return "retrieve"
		}
		return "browse"
	case "POST":
		if pathContainsParameter(rawPath) && isActionSegment(last) {
			return "progress"
		}
		return "create"
	case "PATCH":
		return "update"
	case "DELETE":
		return "delete"
	default:
		return "retrieve"
	}
}

func operationBehavior(semantic OperationIntent) string {
	if strings.TrimSpace(semantic.Path) != "" {
		method := strings.ToUpper(strings.TrimSpace(semantic.Method))
		if method == "" {
			method, _ = operationMethodAndAction(normalizeSemanticKey(semantic.Behavior))
		}
		return inferExactBehavior(method, semantic.Path)
	}
	return normalizeSemanticKey(semantic.Behavior)
}

func weaknessFor(behavior string) string {
	switch behavior {
	case "browse":
		return model.WeaknessFilterInjection
	case "retrieve", "update", "delete":
		return model.WeaknessDirectObject
	case "create":
		return model.WeaknessMassAssignment
	case "progress":
		return model.WeaknessPrivilegedAction
	case "export":
		return model.WeaknessBulkExport
	default:
		return ""
	}
}

func isExportPath(rawPath string) bool {
	for _, segment := range strings.Split(strings.Trim(rawPath, "/"), "/") {
		value := normalizeSemanticKey(segment)
		switch value {
		case "export", "exports", "download", "downloads", "csv":
			return true
		}
		if strings.HasPrefix(value, "export_") || strings.HasPrefix(value, "download_") || strings.HasSuffix(value, "_csv") {
			return true
		}
	}
	return false
}

func isActionSegment(value string) bool {
	switch normalizeSemanticKey(value) {
	case "approve", "reject", "grant", "revoke", "assign", "unassign", "activate", "deactivate",
		"enable", "disable", "suspend", "restore", "cancel", "refund", "settle", "process",
		"publish", "archive", "complete", "close", "reopen", "reset", "transfer", "adjust", "bulk_update":
		return true
	default:
		return false
	}
}

func pathContainsParameter(rawPath string) bool {
	for _, segment := range strings.Split(strings.Trim(rawPath, "/"), "/") {
		if len(segment) >= 3 && segment[0] == '{' && segment[len(segment)-1] == '}' {
			return true
		}
	}
	return false
}

func deriveOperationID(semantic OperationIntent, index int, usedIDs map[string]bool) string {
	base := normalizeSemanticKey(semantic.Method + "_" + semantic.Path + "_" + semantic.Entity)
	if strings.TrimSpace(semantic.Path) == "" {
		base = normalizeSemanticKey(semantic.SourceOperationID + "_" + semantic.Behavior + "_" + semantic.Entity)
	}
	if base == "item" {
		base = "operation"
	}
	if len(base) > 64 {
		base = strings.TrimRight(base[:64], "_")
	}
	candidate := base
	for attempt := 0; usedIDs[candidate]; attempt++ {
		suffix := "_" + strconv.Itoa(index+1+attempt)
		prefix := base
		if len(prefix)+len(suffix) > 64 {
			prefix = strings.TrimRight(prefix[:64-len(suffix)], "_")
		}
		candidate = prefix + suffix
	}
	usedIDs[candidate] = true
	return candidate
}

func operationMethodAndAction(behavior string) (string, string) {
	switch behavior {
	case "browse":
		return "GET", "list"
	case "create":
		return "POST", "create"
	case "update":
		return "PATCH", "update"
	case "delete":
		return "DELETE", "delete"
	case "progress":
		return "POST", "action"
	case "lookup":
		return "GET", "lookup"
	case "export":
		return "GET", "download"
	default:
		return "GET", "get"
	}
}

func collisionSafePath(anchorPath, hint, behavior string, index int, method string, occupied []collisionRoute) string {
	base := strings.TrimSuffix(anchorPath, "/")
	if base == "" {
		base = ""
	}
	segment := cleanToken(hint)
	if segment == "" {
		segment = behavior
	}
	path := base + "/" + segment
	needsRecordID := behavior == "retrieve" || behavior == "update" || behavior == "delete" || behavior == "progress"
	withRecordID := func(candidate string) string {
		if needsRecordID {
			return candidate + "/{id}"
		}
		return candidate
	}
	for attempt := 0; attempt < 20; attempt++ {
		candidate, err := routes.Parse(withRecordID(path))
		if err == nil && !routeCollides(method, candidate, occupied) {
			return withRecordID(path)
		}
		path += "/" + collisionPathSuffix(behavior, attempt)
	}
	return withRecordID(path + "/" + strconv.Itoa(index+1))
}

func requestSchema(raw json.RawMessage, requireFields bool) json.RawMessage {
	var schema map[string]any
	if json.Unmarshal(raw, &schema) != nil {
		return nil
	}
	properties, _ := schema["properties"].(map[string]any)
	next := map[string]any{"properties": map[string]any{}}
	nextProperties := next["properties"].(map[string]any)
	required := make([]any, 0)
	existingRequired := map[string]bool{}
	if values, ok := schema["required"].([]any); ok {
		for _, value := range values {
			existingRequired[fmt.Sprint(value)] = true
		}
	}
	for name, property := range properties {
		if name == "id" {
			continue
		}
		nextProperties[name] = property
		if requireFields && existingRequired[name] && name != "id" {
			required = append(required, name)
		}
	}
	next["type"] = "object"
	next["additionalProperties"] = false
	if len(required) > 0 {
		next["required"] = required
	}
	encoded, _ := json.Marshal(next)
	return encoded
}

func progressState(resource model.Resource, requested string) string {
	requested = strings.TrimSpace(requested)
	var options []any
	var schema map[string]any
	if json.Unmarshal(resource.Schema, &schema) == nil {
		if properties, ok := schema["properties"].(map[string]any); ok {
			if status, ok := properties["status"].(map[string]any); ok {
				options, _ = status["enum"].([]any)
			}
		}
	}
	if requested != "" {
		for _, option := range options {
			if fmt.Sprint(option) == requested {
				return requested
			}
		}
		for _, option := range options {
			if normalizeSemanticKey(fmt.Sprint(option)) == normalizeSemanticKey(requested) {
				return fmt.Sprint(option)
			}
		}
		if len(options) == 0 {
			return requested
		}
	}
	preferred := map[string]bool{"in_progress": true, "running": true, "processing": true, "pending": true, "queued": true}
	first := ""
	for _, option := range options {
		value := normalizeSemanticKey(fmt.Sprint(option))
		if first == "" {
			first = value
		}
		if preferred[value] {
			return value
		}
	}
	if first != "" {
		return first
	}
	return "in_progress"
}

func existingCollisionRoutes(spec model.Spec) []collisionRoute {
	out := make([]collisionRoute, 0, len(spec.Operations))
	for _, operation := range spec.Operations {
		if template, err := routes.Parse(operation.Path); err == nil {
			out = append(out, collisionRoute{method: operation.Method, template: template})
		}
	}
	return out
}

func mustRoute(path string) routes.Template {
	template, _ := routes.Parse(path)
	return template
}

func operationIndex(operations []model.Operation) map[string]model.Operation {
	out := make(map[string]model.Operation, len(operations))
	for _, operation := range operations {
		if operation.ID != "" {
			out[operation.ID] = operation
		}
	}
	return out
}

func sourceResourceAliases(spec model.Spec) map[string]bool {
	aliases := map[string]bool{}
	add := func(value string) {
		if strings.TrimSpace(value) == "" {
			return
		}
		key := normalizeSemanticKey(value)
		aliases[key] = true
		aliases[singularSemanticKey(key)] = true
		aliases[pluralSemanticKey(key)] = true
	}
	for _, operation := range spec.Operations {
		segments := strings.Split(strings.Trim(operation.Path, "/"), "/")
		lastBeforeParameter := ""
		lastLiteral := ""
		seenParameter := false
		for _, segment := range segments {
			segment = strings.TrimSpace(segment)
			if segment == "" {
				continue
			}
			if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
				seenParameter = true
				continue
			}
			if !seenParameter {
				lastBeforeParameter = segment
			}
			lastLiteral = segment
		}
		add(lastBeforeParameter)
		add(lastLiteral)
		for _, tag := range operation.Tags {
			add(tag)
		}
	}
	return aliases
}

func linkOperations(operations []model.Operation) {
	byResource := map[string][]int{}
	for index := range operations {
		operation := &operations[index]
		operation.FollowUps = nil
		if operation.Kind == "decoy" && operation.Resource != "" {
			byResource[operation.Resource] = append(byResource[operation.Resource], index)
		}
	}
	for sourceIndex := range operations {
		source := &operations[sourceIndex]
		if source.Kind != "decoy" || source.Resource == "" {
			continue
		}
		orderedActions := followUpActions(source.Action)
		seenRelations := map[string]bool{}
		for _, wanted := range orderedActions {
			for _, targetIndex := range byResource[source.Resource] {
				if len(source.FollowUps) >= 4 {
					break
				}
				target := operations[targetIndex]
				if target.Action != wanted || target.ID == source.ID {
					continue
				}
				relation := followUpRelation(target, seenRelations)
				source.FollowUps = append(source.FollowUps, model.OperationLink{Relation: relation, OperationID: target.ID})
			}
		}
	}
}

func followUpActions(action string) []string {
	switch action {
	case "list", "download":
		return []string{"get", "action", "update", "delete"}
	case "get":
		return []string{"action", "update", "delete"}
	default:
		return []string{"get", "action", "update", "delete"}
	}
}

func followUpRelation(operation model.Operation, seen map[string]bool) string {
	relation := operation.Action
	switch operation.Action {
	case "get":
		relation = "item"
	case "action":
		relation = "action"
		for _, segment := range pathSegmentsReversed(operation.Path) {
			if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
				continue
			}
			if normalized := normalizeSemanticKey(segment); normalized != "" && normalized != "id" {
				relation = normalized
				break
			}
		}
	}
	if relation == "" {
		relation = "related"
	}
	candidate := relation
	for suffix := 2; seen[candidate]; suffix++ {
		candidate = relation + "_" + strconv.Itoa(suffix)
	}
	seen[candidate] = true
	return candidate
}

func pathSegmentsReversed(path string) []string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for left, right := 0, len(parts)-1; left < right; left, right = left+1, right-1 {
		parts[left], parts[right] = parts[right], parts[left]
	}
	return parts
}

func fixtureID(prefix string, index int) string {
	return prefix + fmt.Sprintf("%04d", index+1)
}

func idPrefix(key string) string {
	prefix := strings.ReplaceAll(normalizeSemanticKey(key), "_", "")
	if len(prefix) > 8 {
		prefix = prefix[:8]
	}
	return prefix + "_"
}

func cleanLabel(value, fallback string) string {
	words := strings.FieldsFunc(strings.TrimSpace(value), func(character rune) bool {
		return !(character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character == ' ' || character == '-')
	})
	label := strings.TrimSpace(strings.Join(words, " "))
	if label == "" {
		label = strings.ReplaceAll(fallback, "_", " ")
	}
	if len(label) > 48 {
		label = label[:48]
	}
	return strings.Title(label) //nolint:staticcheck
}

func pluralLabel(label string) string {
	lower := strings.ToLower(label)
	if strings.HasSuffix(lower, "s") || strings.HasSuffix(lower, "x") || strings.HasSuffix(lower, "z") || strings.HasSuffix(lower, "ch") || strings.HasSuffix(lower, "sh") {
		if strings.HasSuffix(lower, "s") {
			return label
		}
		return label + "es"
	}
	if strings.HasSuffix(lower, "y") && len(label) > 1 {
		previous := lower[len(lower)-2]
		if previous != 'a' && previous != 'e' && previous != 'i' && previous != 'o' && previous != 'u' {
			return label[:len(label)-1] + "ies"
		}
	}
	if strings.HasSuffix(lower, "s") {
		return label
	}
	return label + "s"
}

func cleanToken(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var out strings.Builder
	separator := false
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' {
			out.WriteRune(character)
			separator = false
		} else if out.Len() > 0 && !separator {
			out.WriteByte('-')
			separator = true
		}
	}
	result := strings.Trim(out.String(), "-")
	if len(result) > 64 {
		result = strings.TrimRight(result[:64], "-")
	}
	return result
}

func firstField(schema json.RawMessage) string {
	var parsed map[string]any
	if json.Unmarshal(schema, &parsed) != nil {
		return ""
	}
	properties, _ := parsed["properties"].(map[string]any)
	names := make([]string, 0, len(properties))
	for name := range properties {
		if name != "id" && name != "status" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return ""
	}
	return names[0]
}

func filterField(schema json.RawMessage) string {
	var parsed map[string]any
	if json.Unmarshal(schema, &parsed) != nil {
		return ""
	}
	properties, _ := parsed["properties"].(map[string]any)
	preferred := []string{"email", "account", "account_name", "customer_name", "owner", "name", "title", "reference", "role", "status", "approval_status"}
	for _, name := range preferred {
		if _, exists := properties[name]; exists && !jsonschema.SensitiveName(name) {
			return name
		}
	}
	names := make([]string, 0, len(properties))
	for name := range properties {
		if name != "id" && !jsonschema.SensitiveName(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return ""
	}
	return names[0]
}

func mustJSON(value any) json.RawMessage {
	encoded, _ := json.Marshal(value)
	return encoded
}

func supportedBehavior(value string) bool {
	switch normalizeSemanticKey(value) {
	case "browse", "retrieve", "create", "update", "delete", "progress", "lookup", "export":
		return true
	default:
		return false
	}
}

func resourceColumns(raw json.RawMessage) []string {
	var schema map[string]any
	if json.Unmarshal(raw, &schema) != nil {
		return []string{"id"}
	}
	properties, _ := schema["properties"].(map[string]any)
	columns := make([]string, 0, len(properties))
	for name := range properties {
		if !jsonschema.SensitiveName(name) {
			columns = append(columns, name)
		}
	}
	sort.Strings(columns)
	if len(columns) == 0 {
		return []string{"id"}
	}
	return columns
}
