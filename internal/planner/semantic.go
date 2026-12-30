package planner

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"

	"github.com/lixiannn/otterly-deceptive/internal/model"
)

type GenerationIntent struct {
	Summary    string            `json:"summary"`
	Entities   []EntityIntent    `json:"entities"`
	Operations []OperationIntent `json:"operations"`
}

type EntityIntent struct {
	Key           string               `json:"key"`
	Label         string               `json:"label"`
	Fields        []FieldIntent        `json:"fields"`
	Relationships []RelationshipIntent `json:"relationships,omitempty"`
}

type FieldIntent struct {
	Key           string   `json:"key"`
	Required      bool     `json:"required,omitempty"`
	Example       any      `json:"example,omitempty"`
	AllowedValues []string `json:"allowed_values,omitempty"`
}

type RelationshipIntent struct {
	Field  string `json:"field"`
	Target string `json:"target"`
}

type OperationIntent struct {
	Method            string `json:"method,omitempty"`
	Path              string `json:"path,omitempty"`
	SourceOperationID string `json:"source_operation_id,omitempty"`
	Behavior          string `json:"behavior,omitempty"`
	Entity            string `json:"entity"`
	Purpose           string `json:"purpose"`
	RouteHint         string `json:"route_hint,omitempty"`
	TargetState       string `json:"target_state,omitempty"`
}

var semanticBehaviors = []string{"browse", "retrieve", "create", "update", "delete", "progress", "lookup", "export"}

func intentResponseSchema() map[string]any {
	field := map[string]any{
		"type":                 "object",
		"description":          "A business field for the proposed entity. The compiler infers its type from the illustrative example or allowed values.",
		"additionalProperties": false,
		"required":             []string{"key"},
		"properties": map[string]any{
			"key":      map[string]any{"type": "string", "minLength": 1, "maxLength": 64, "description": "Stable snake_case field key."},
			"required": map[string]any{"type": "boolean", "description": "Whether the field is required when creating the entity."},
			"example":  map[string]any{"description": "Safe scalar illustrative value that fits the application domain; never use real or credential data.", "anyOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "number"}, map[string]any{"type": "boolean"}}},
			"allowed_values": map[string]any{
				"type":        "array",
				"description": "Optional allowed values for an enumerated field. When present, the field is an enum.",
				"items":       map[string]any{"type": "string", "maxLength": 64},
			},
		},
	}
	relationship := map[string]any{
		"type":                 "object",
		"description":          "An explicit relationship from a field on this entity to another proposed entity.",
		"additionalProperties": false,
		"required":             []string{"field", "target"},
		"properties": map[string]any{
			"field":  map[string]any{"type": "string", "minLength": 1, "maxLength": 64, "description": "Field key that stores the related entity identifier."},
			"target": map[string]any{"type": "string", "minLength": 1, "maxLength": 64, "description": "Entity key of a related proposed entity, or a resource name from the supplied application inventory."},
		},
	}
	entity := map[string]any{
		"type":                 "object",
		"description":          "A business entity involved in the proposed extensions.",
		"additionalProperties": false,
		"required":             []string{"key", "label", "fields"},
		"properties": map[string]any{
			"key":           map[string]any{"type": "string", "minLength": 1, "maxLength": 64, "description": "Stable snake_case entity key."},
			"label":         map[string]any{"type": "string", "minLength": 1, "maxLength": 64, "description": "Singular business label shown to application users."},
			"fields":        map[string]any{"type": "array", "minItems": 1, "description": "Business fields for the entity. Do not include id; the compiler generates it automatically.", "items": field},
			"relationships": map[string]any{"type": "array", "description": "Explicit relationships to other proposed entities.", "items": relationship},
		},
	}
	operation := map[string]any{
		"type":                 "object",
		"description":          "A proposed application operation. Choose a new top-level route and method that extend the existing application naturally.",
		"additionalProperties": false,
		"required":             []string{"method", "path", "entity", "purpose"},
		"properties": map[string]any{
			"method":              map[string]any{"type": "string", "enum": []string{"GET", "POST", "PATCH", "DELETE"}, "description": "HTTP method chosen for this application operation."},
			"path":                map[string]any{"type": "string", "minLength": 1, "maxLength": 256, "description": "Complete new route path beginning with /, for example /reports/exports or /reports/exports/{export_id}."},
			"source_operation_id": map[string]any{"type": "string", "minLength": 1, "description": "Optional existing operation ID that inspired this extension. Omit when no single operation is the source."},
			"behavior":            map[string]any{"type": "string", "enum": semanticBehaviors, "description": "Optional application behavior. Omit for ordinary REST operations; the compiler can infer it from method and path."},
			"entity":              map[string]any{"type": "string", "minLength": 1, "maxLength": 64, "description": "Entity key used by the proposed operation."},
			"purpose":             map[string]any{"type": "string", "minLength": 1, "maxLength": 512, "description": "Concise description of the operation in ordinary application language."},
			"route_hint":          map[string]any{"type": "string", "maxLength": 64, "description": "Legacy fallback hint. Do not use when path is supplied."},
			"target_state":        map[string]any{"type": "string", "maxLength": 64, "description": "Optional target status for a progress operation."},
		},
	}
	return map[string]any{
		"type":                 "object",
		"description":          "A minimal application design intent describing plausible extensions to the supplied application.",
		"additionalProperties": false,
		"required":             []string{"summary", "entities", "operations"},
		"properties": map[string]any{
			"summary":    map[string]any{"type": "string", "minLength": 1, "maxLength": 2048, "description": "Short description of the proposed extensions and how they fit existing workflows."},
			"entities":   map[string]any{"type": "array", "description": "Business entities used by the proposed extensions.", "items": entity},
			"operations": map[string]any{"type": "array", "description": "Proposed operations tied to supplied reference operations.", "items": operation},
		},
	}
}

func (i GenerationIntent) clone() GenerationIntent {
	raw, _ := json.Marshal(i)
	var clone GenerationIntent
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	_ = decoder.Decode(&clone)
	return clone
}

func (i *GenerationIntent) normalizeIntentKeys() {
	for index := range i.Entities {
		if strings.TrimSpace(i.Entities[index].Key) != "" {
			i.Entities[index].Key = normalizeSemanticKey(i.Entities[index].Key)
		}
		for fieldIndex := range i.Entities[index].Fields {
			if strings.TrimSpace(i.Entities[index].Fields[fieldIndex].Key) != "" {
				i.Entities[index].Fields[fieldIndex].Key = normalizeSemanticKey(i.Entities[index].Fields[fieldIndex].Key)
			}
		}
		fields := make([]FieldIntent, 0, len(i.Entities[index].Fields))
		seenFields := map[string]bool{}
		for _, field := range i.Entities[index].Fields {
			if field.Key == "id" || seenFields[field.Key] {
				continue
			}
			seenFields[field.Key] = true
			fields = append(fields, field)
		}
		i.Entities[index].Fields = fields
		for relationshipIndex := range i.Entities[index].Relationships {
			relationship := &i.Entities[index].Relationships[relationshipIndex]
			if strings.TrimSpace(relationship.Field) != "" {
				relationship.Field = normalizeSemanticKey(relationship.Field)
			}
			if strings.TrimSpace(relationship.Target) != "" {
				relationship.Target = normalizeSemanticKey(relationship.Target)
			}
		}
	}
	for index := range i.Operations {
		if strings.TrimSpace(i.Operations[index].Entity) != "" {
			i.Operations[index].Entity = normalizeSemanticKey(i.Operations[index].Entity)
		}
		if strings.TrimSpace(i.Operations[index].Behavior) != "" {
			i.Operations[index].Behavior = normalizeSemanticKey(i.Operations[index].Behavior)
		}
	}
	i.resolveEntityReferences()
}

func (i *GenerationIntent) resolveEntityReferences() {
	exact := map[string]bool{}
	aliases := map[string]map[string]bool{}
	addAlias := func(alias, key string) {
		if strings.TrimSpace(alias) == "" {
			return
		}
		alias = normalizeSemanticKey(alias)
		if aliases[alias] == nil {
			aliases[alias] = map[string]bool{}
		}
		aliases[alias][key] = true
	}
	for _, entity := range i.Entities {
		exact[entity.Key] = true
		addAlias(entity.Key, entity.Key)
		addAlias(singularSemanticKey(entity.Key), entity.Key)
		addAlias(pluralSemanticKey(entity.Key), entity.Key)
		if strings.TrimSpace(entity.Label) != "" {
			label := normalizeSemanticKey(entity.Label)
			addAlias(label, entity.Key)
			addAlias(pluralSemanticKey(label), entity.Key)
		}
	}
	resolve := func(value string) string {
		if value == "" || exact[value] {
			return value
		}
		if canonical := uniqueAliasOwner(aliases[value]); canonical != "" {
			return canonical
		}
		for _, candidate := range []string{singularSemanticKey(value), pluralSemanticKey(value)} {
			if canonical := uniqueAliasOwner(aliases[candidate]); canonical != "" {
				return canonical
			}
		}
		return value
	}
	for entityIndex := range i.Entities {
		for relationshipIndex := range i.Entities[entityIndex].Relationships {
			relationship := &i.Entities[entityIndex].Relationships[relationshipIndex]
			relationship.Target = resolve(relationship.Target)
		}
	}
	for operationIndex := range i.Operations {
		i.Operations[operationIndex].Entity = resolve(i.Operations[operationIndex].Entity)
	}
}

func uniqueAliasOwner(owners map[string]bool) string {
	if len(owners) != 1 {
		return ""
	}
	for owner := range owners {
		return owner
	}
	return ""
}

func singularSemanticKey(value string) string {
	value = normalizeSemanticKey(value)
	switch {
	case strings.HasSuffix(value, "ies") && len(value) > 3:
		return strings.TrimSuffix(value, "ies") + "y"
	case strings.HasSuffix(value, "ches"), strings.HasSuffix(value, "shes"), strings.HasSuffix(value, "ses"), strings.HasSuffix(value, "xes"), strings.HasSuffix(value, "zes"):
		return strings.TrimSuffix(value, "es")
	case strings.HasSuffix(value, "us"), strings.HasSuffix(value, "ss"):
		return value
	case strings.HasSuffix(value, "s") && !strings.HasSuffix(value, "ss"):
		return strings.TrimSuffix(value, "s")
	default:
		return value
	}
}

func pluralSemanticKey(value string) string {
	value = normalizeSemanticKey(value)
	switch {
	case strings.HasSuffix(value, "us"):
		return value + "es"
	case strings.HasSuffix(value, "s"):
		return value
	case strings.HasSuffix(value, "x"), strings.HasSuffix(value, "z"), strings.HasSuffix(value, "ch"), strings.HasSuffix(value, "sh"):
		return value + "es"
	case strings.HasSuffix(value, "y") && len(value) > 1 && !strings.ContainsRune("aeiou", rune(value[len(value)-2])):
		return strings.TrimSuffix(value, "y") + "ies"
	default:
		return value + "s"
	}
}

func normalizeSemanticKey(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var out strings.Builder
	lastSeparator := false
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' {
			out.WriteRune(character)
			lastSeparator = false
			continue
		}
		if out.Len() > 0 && !lastSeparator {
			out.WriteByte('_')
			lastSeparator = true
		}
	}
	normalized := strings.Trim(out.String(), "_")
	if normalized == "" {
		return "item"
	}
	return normalized
}

func selectReferenceOperations(spec model.Spec, planning PlanningContext) []model.Operation {
	byID := map[string]model.Operation{}
	order := make([]string, 0, len(spec.Operations))
	for _, operation := range spec.Operations {
		if operation.ID == "" {
			continue
		}
		if _, exists := byID[operation.ID]; !exists {
			order = append(order, operation.ID)
		}
		byID[operation.ID] = operation
	}
	include := setOf(planning.AnchorIncludeOperationIDs)
	exclude := setOf(planning.AnchorExcludeOperationIDs)
	selected := make([]model.Operation, 0, len(order))
	machineOperations := 0
	for _, operation := range byID {
		if jsonMachineOperation(operation) {
			machineOperations++
		}
	}
	for _, id := range order {
		operation := byID[id]
		if exclude[id] {
			continue
		}
		eligible := false
		switch planning.AnchorStrategy {
		case "json_first":
			eligible = jsonMachineOperation(operation) || include[id]
		case "explicit":
			eligible = include[id]
		default:
			eligible = true
		}
		if eligible {
			selected = append(selected, operation)
		}
	}
	if planning.AnchorStrategy != "explicit" && machineOperations == 0 && len(selected) == 0 {
		for _, id := range order {
			if !exclude[id] {
				selected = append(selected, byID[id])
			}
		}
	}
	return selected
}

func jsonMachineOperation(operation model.Operation) bool {
	for _, contentType := range operation.RequestContentTypes {
		if isJSONContentType(contentType) {
			return true
		}
	}
	for _, contentType := range operation.ResponseContentTypes {
		if isJSONContentType(contentType) {
			return true
		}
	}
	if len(operation.RequestContentTypes) == 0 && len(operation.RequestSchema) > 0 {
		return true
	}
	if operation.RequestSchema != nil {
		var schema map[string]any
		if len(operation.RequestContentTypes) == 0 && json.Unmarshal(operation.RequestSchema, &schema) == nil && len(schema) > 0 {
			return true
		}
	}
	if operation.Response != nil && len(operation.ResponseContentTypes) == 0 && len(operation.Response.Schema) > 0 {
		return true
	}
	return operation.Response != nil && len(operation.ResponseContentTypes) == 0 && isJSONContentType(operation.Response.ContentType)
}

func isJSONContentType(value string) bool {
	base := strings.ToLower(strings.TrimSpace(strings.Split(value, ";")[0]))
	return base == "application/json" || strings.HasSuffix(base, "+json")
}

func distributeOperations(operations []model.Operation) []model.Operation {
	if len(operations) == 0 {
		return nil
	}
	areas := map[string][]model.Operation{}
	areaOrder := make([]string, 0)
	for _, operation := range operations {
		area := operationAreaForPlanning(operation)
		if _, exists := areas[area]; !exists {
			areaOrder = append(areaOrder, area)
		}
		areas[area] = append(areas[area], operation)
	}
	out := make([]model.Operation, 0, len(operations))
	for index := 0; ; index++ {
		added := false
		for _, area := range areaOrder {
			if index < len(areas[area]) {
				out = append(out, areas[area][index])
				added = true
			}
		}
		if !added {
			return out
		}
	}
}

func operationAreaForPlanning(operation model.Operation) string {
	segments := routeFamilySegments(operation.Path)
	if len(segments) > 2 {
		segments = segments[:2]
	}
	routeArea := "route:root"
	if len(segments) > 0 {
		routeArea = "route:" + strings.Join(segments, "/")
	}
	if tagArea := operationTagArea(operation); tagArea != "" {
		return tagArea + "|" + routeArea
	}
	return routeArea
}

func operationTagArea(operation model.Operation) string {
	if len(operation.Tags) > 0 {
		tags := append([]string(nil), operation.Tags...)
		sort.Strings(tags)
		return "tag:" + strings.Join(tags, ",")
	}
	return ""
}

func routeSegments(path string) []string {
	parts := strings.FieldsFunc(strings.ToLower(strings.TrimSpace(path)), func(character rune) bool {
		return character == '/'
	})
	segments := make([]string, 0, len(parts))
	for _, part := range parts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			segments = append(segments, "{}")
			continue
		}
		segments = append(segments, part)
	}
	return segments
}

func routeFamilySegments(path string) []string {
	segments := routeSegments(path)
	family := make([]string, 0, len(segments))
	for _, segment := range segments {
		if segment == "{}" || segment == "api" || isVersionSegment(segment) {
			continue
		}
		family = append(family, segment)
	}
	return family
}

func isVersionSegment(segment string) bool {
	if len(segment) < 2 || segment[0] != 'v' {
		return false
	}
	for _, character := range segment[1:] {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func setOf(values []string) map[string]bool {
	out := make(map[string]bool, len(values))
	for _, value := range values {
		out[strings.TrimSpace(value)] = true
	}
	return out
}
