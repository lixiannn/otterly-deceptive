package discovery

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/lixiannn/otterly-deceptive/internal/model"
	"github.com/lixiannn/otterly-deceptive/internal/routes"
)

func Build(spec model.Spec, plan model.Plan) ([]byte, error) {
	if spec.Raw == nil {
		return nil, fmt.Errorf("normalized OpenAPI document is unavailable")
	}
	document := deepClone(spec.Raw).(map[string]any)
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("normalized OpenAPI document has no paths")
	}
	resources := map[string]model.Resource{}
	for _, resource := range plan.Resources {
		resources[resource.ID] = resource
	}
	anchors := map[string]model.Operation{}
	for _, operation := range spec.Operations {
		if operation.ID != "" {
			anchors[operation.ID] = operation
		}
	}
	usedOperationIDs := map[string]bool{}
	for _, path := range sortedMapKeys(paths) {
		item, _ := stringMap(paths[path])
		for _, method := range []string{"get", "post", "put", "patch", "delete", "head", "options"} {
			entry, _ := stringMap(item[method])
			if id, _ := entry["operationId"].(string); id != "" {
				usedOperationIDs[id] = true
			}
		}
	}

	for _, operation := range plan.Operations {
		if operation.Kind != "decoy" {
			continue
		}
		_, err := routes.Parse(operation.Path)
		if err != nil {
			return nil, err
		}
		pathItem, exists := paths[operation.Path]
		var item map[string]any
		if exists {
			item = deepClone(pathItem).(map[string]any)
		} else {
			item = map[string]any{}
		}
		resource := resources[operation.Resource]
		description, err := templatedDescription(operation, resource)
		if err != nil {
			return nil, err
		}
		operationID := publicOperationID(operation, resource)
		if usedOperationIDs[operationID] {
			if operation.PublicOperationID != "" && !containsClientMarker(operation.PublicOperationID) {
				return nil, fmt.Errorf("explicit discovery operationId %q collides with an existing operation", operationID)
			}
			operationID = uniqueGeneratedOperationID(operationID, usedOperationIDs)
		}
		usedOperationIDs[operationID] = true
		entry := map[string]any{
			"operationId": operationID,
			"summary":     description,
		}
		tags := operation.Tags
		if len(tags) == 0 {
			if anchor, exists := anchors[operation.AnchorOperationID]; exists {
				tags = anchor.Tags
			}
		}
		if safeTags := clientSafeTags(tags); len(safeTags) > 0 {
			entry["tags"] = safeTags
		}
		if len(operation.RequestSchema) > 0 {
			entry["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": schemaRepresentation(document, operation.RequestSchema)}}}
		}
		status, mediaType, responseSchema := responseContract(document, operation, resource, plan.Application)
		response := map[string]any{"description": responseDescription(operation, resource)}
		if len(responseSchema) > 0 {
			response["content"] = map[string]any{mediaType: map[string]any{"schema": responseSchema}}
		}
		if responseLinkHeader(operation) {
			response["headers"] = map[string]any{"Link": map[string]any{"schema": map[string]any{"type": "string"}}}
		}
		responses := map[string]any{status: response}
		addCommonErrorResponses(responses, operation, plan.Application)
		entry["responses"] = responses
		if params := operationParameters(operation); len(params) > 0 {
			entry["parameters"] = params
		}
		if len(operation.Security) > 0 {
			security := make([]any, 0, len(operation.Security))
			for _, name := range operation.Security {
				security = append(security, map[string]any{name: []any{}})
			}
			entry["security"] = security
		} else {
			entry["security"] = []any{}
		}
		item[strings.ToLower(operation.Method)] = entry
		paths[operation.Path] = item
	}
	document["paths"] = paths
	sanitizeClientMetadata(document)
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

func uniqueGeneratedOperationID(base string, used map[string]bool) string {
	for suffix := 2; ; suffix++ {
		candidate := base + strconv.Itoa(suffix)
		if !used[candidate] {
			return candidate
		}
	}
}

func sortedMapKeys(input map[string]any) []string {
	keys := make([]string, 0, len(input))
	for key := range input {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func clientSafeTags(values []string) []any {
	seen := map[string]bool{}
	out := make([]any, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] || containsClientMarker(value) {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

func stringMap(value any) (map[string]any, bool) {
	mapped, ok := value.(map[string]any)
	return mapped, ok
}

func templatedDescription(operation model.Operation, resource model.Resource) (string, error) {
	if operation.PublicSummary != "" && !containsClientMarker(operation.PublicSummary) {
		return operation.PublicSummary, nil
	}
	if operation.Description != "" && !containsClientMarker(operation.Description) {
		return operation.Description, nil
	}
	label := resource.Plural
	if label == "" {
		label = resource.Name
	}
	switch operation.Action {
	case "list":
		return "List " + strings.ToLower(label), nil
	case "get":
		return "Retrieve one " + strings.ToLower(resource.Name), nil
	case "create":
		return "Create a " + strings.ToLower(resource.Name), nil
	case "update":
		return "Update one " + strings.ToLower(resource.Name), nil
	case "delete":
		return "Delete one " + strings.ToLower(resource.Name), nil
	case "action":
		words := humanWords(pathWords(operation.Path))
		if words != "" {
			return "Complete " + words, nil
		}
		return "Complete an application operation", nil
	case "lookup":
		return "Resolve application metadata", nil
	case "download":
		return "Download " + strings.ToLower(label), nil
	case "fixed":
		words := pathWords(operation.Path)
		object := humanWords(words)
		switch strings.ToUpper(operation.Method) {
		case "POST":
			if object != "" {
				return "Submit " + object, nil
			}
			return "Submit an application operation", nil
		case "PUT", "PATCH":
			if object != "" {
				return "Update " + object, nil
			}
			return "Update application data", nil
		case "DELETE":
			if object != "" {
				return "Remove " + object, nil
			}
			return "Remove application data", nil
		}
		if object != "" {
			return "Retrieve " + object, nil
		}
		return "Retrieve application metadata", nil
	default:
		return "", fmt.Errorf("unsupported decoy action %q", operation.Action)
	}
}

func publicOperationID(operation model.Operation, resource model.Resource) string {
	if operation.PublicOperationID != "" && !containsClientMarker(operation.PublicOperationID) {
		return operation.PublicOperationID
	}
	verb := strings.ToLower(operation.Method)
	switch operation.Action {
	case "list":
		verb = "list"
	case "get":
		verb = "get"
	case "create":
		verb = "create"
	case "update":
		verb = "update"
	case "delete":
		verb = "delete"
	case "action":
		verb = "complete"
	case "lookup":
		verb = "resolve"
	case "download":
		verb = "download"
	case "fixed":
		switch strings.ToUpper(operation.Method) {
		case "POST":
			verb = "submit"
		case "PATCH", "PUT":
			verb = "update"
		case "DELETE":
			verb = "remove"
		default:
			verb = "get"
		}
	}
	words := pathWords(operation.Path)
	if len(words) == 0 {
		name := resource.Plural
		if name == "" {
			name = resource.Name
		}
		if name == "" {
			name = "application"
		}
		words = []string{name}
	}
	return verb + camel(words)
}

func responseContract(document map[string]any, operation model.Operation, resource model.Resource, application model.ApplicationProfile) (string, string, map[string]any) {
	status := "200"
	if operation.Action == "create" {
		status = "201"
	}
	if operation.Action == "delete" {
		status = "204"
	}
	if operation.Response != nil && operation.Response.Status != 0 {
		status = fmt.Sprint(operation.Response.Status)
	}
	if status == "204" {
		return status, "application/json", nil
	}
	bodyMode := ""
	if operation.Response != nil {
		bodyMode = operation.Response.Body
	}
	if bodyMode == "" {
		switch operation.Action {
		case "list":
			bodyMode = "collection"
		case "delete":
			bodyMode = "empty"
		case "fixed", "lookup":
			bodyMode = "fixed"
		case "download":
			bodyMode = "csv"
		default:
			bodyMode = "resource"
		}
	}
	if bodyMode == "empty" {
		return status, "application/json", nil
	}
	if bodyMode == "csv" {
		return status, "text/csv", map[string]any{"type": "string"}
	}
	operationResourceSchema := schemaRepresentation(document, resource.Schema)
	if len(operation.FollowUps) > 0 {
		operationResourceSchema = schemaWithLinks(cleanSchema(resource.Schema))
	}
	contentType := "application/json"
	if operation.Response != nil && operation.Response.ContentType != "" {
		contentType = operation.Response.ContentType
	}
	if bodyMode == "fixed" {
		if operation.Response != nil && len(operation.Response.Schema) > 0 {
			return status, contentType, schemaMap(schemaRepresentation(document, operation.Response.Schema))
		}
		if operation.Lookup != nil && len(operation.Lookup.Results) > 0 && len(operation.Lookup.Results[0].Schema) > 0 {
			return status, contentType, schemaMap(schemaRepresentation(document, operation.Lookup.Results[0].Schema))
		}
		return status, contentType, map[string]any{"type": "object", "additionalProperties": true}
	}
	if bodyMode == "collection" {
		items := operationResourceSchema
		if items == nil {
			items = map[string]any{"type": "object", "additionalProperties": true}
		}
		if application.Collection.ItemsField == "" {
			return status, "application/json", map[string]any{"type": "array", "items": items}
		}
		properties := map[string]any{application.Collection.ItemsField: map[string]any{"type": "array", "items": items}}
		if application.Collection.TotalField != "" {
			properties[application.Collection.TotalField] = map[string]any{"type": "integer"}
		}
		if application.Collection.PageField != "" {
			properties[application.Collection.PageField] = map[string]any{"type": "integer"}
		}
		if application.Collection.PageSizeField != "" {
			properties[application.Collection.PageSizeField] = map[string]any{"type": "integer"}
		}
		if application.Collection.OffsetField != "" {
			properties[application.Collection.OffsetField] = map[string]any{"type": "integer"}
		}
		if application.Collection.LimitField != "" {
			properties[application.Collection.LimitField] = map[string]any{"type": "integer"}
		}
		if application.Collection.HasMoreField != "" {
			properties[application.Collection.HasMoreField] = map[string]any{"type": "boolean"}
		}
		if application.Collection.NextCursorField != "" {
			properties[application.Collection.NextCursorField] = map[string]any{"type": "string"}
		}
		return status, contentType, map[string]any{
			"type": "object", "required": []any{application.Collection.ItemsField}, "properties": properties,
		}
	}
	if operation.Action == "get" || operation.Action == "create" || operation.Action == "update" || operation.Action == "action" {
		if resourceSchema, ok := operationResourceSchema.(map[string]any); ok {
			return status, contentType, resourceSchema
		}
	}
	if operation.Response != nil && len(operation.Response.Schema) > 0 {
		if operationSchema, ok := schemaRepresentation(document, operation.Response.Schema).(map[string]any); ok {
			return status, contentType, operationSchema
		}
	}
	return status, contentType, map[string]any{"type": "object", "additionalProperties": true}
}

func schemaWithLinks(schema any) any {
	object, ok := schema.(map[string]any)
	if !ok {
		object = map[string]any{"type": "object", "additionalProperties": true}
	}
	out := deepClone(object).(map[string]any)
	properties, _ := out["properties"].(map[string]any)
	if properties == nil {
		properties = map[string]any{}
	}
	properties["links"] = map[string]any{
		"type": "object", "additionalProperties": map[string]any{"type": "string"},
	}
	out["properties"] = properties
	return out
}

func responseLinkHeader(operation model.Operation) bool {
	return operation.Action == "download" && operation.Response != nil &&
		(operation.Response.Body == "" || operation.Response.Body == "csv") && len(operation.FollowUps) > 0
}

func schemaMap(value any) map[string]any {
	if schema, ok := value.(map[string]any); ok {
		return schema
	}
	return map[string]any{"type": "object", "additionalProperties": true}
}

func addCommonErrorResponses(responses map[string]any, operation model.Operation, application model.ApplicationProfile) {
	contentType := "application/json"
	if application.Errors.Style == "problem" {
		contentType = "application/problem+json"
	}
	errorSchema := map[string]any{"type": "object", "additionalProperties": true}
	entry := map[string]any{
		"description": "Request failed", "content": map[string]any{contentType: map[string]any{"schema": errorSchema}},
	}
	responses["default"] = entry
	if len(operation.Security) > 0 {
		responses["401"] = entry
		responses["403"] = entry
	}
	switch operation.Action {
	case "get", "update", "delete", "action":
		responses["404"] = entry
	}
}

func responseDescription(operation model.Operation, resource model.Resource) string {
	name := strings.ToLower(resource.Name)
	if name == "" {
		return "Request completed"
	}
	switch operation.Action {
	case "create":
		return "Created " + name
	case "update":
		return "Updated " + name
	case "delete":
		return capitalize(name) + " deleted"
	case "list":
		return capitalize(name) + " collection"
	default:
		return capitalize(name)
	}
}

func sanitizeClientMetadata(document map[string]any) {
	sanitizeMetadataValue(document, false)
}

func sanitizeMetadataValue(value any, informationObject bool) {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if text, ok := child.(string); ok && containsClientMarker(text) {
				switch strings.ToLower(key) {
				case "description", "summary":
					delete(typed, key)
					continue
				case "title":
					if informationObject {
						typed[key] = "API"
						continue
					}
					delete(typed, key)
					continue
				}
			}
			sanitizeMetadataValue(child, strings.EqualFold(key, "info"))
		}
	case []any:
		for _, child := range typed {
			sanitizeMetadataValue(child, false)
		}
	}
}

func schemaRepresentation(document map[string]any, raw json.RawMessage) any {
	value := cleanSchema(raw)
	components, _ := stringMap(document["components"])
	schemas, _ := stringMap(components["schemas"])
	names := sortedMapKeys(schemas)
	for _, name := range names {
		candidate := cleanSchemaFromValue(schemas[name])
		if reflect.DeepEqual(value, candidate) {
			return map[string]any{"$ref": "#/components/schemas/" + name}
		}
	}
	return value
}

func cleanSchema(raw json.RawMessage) any {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return map[string]any{"type": "object", "additionalProperties": true}
	}
	return strip(value)
}

func cleanSchemaFromValue(value any) any { return strip(deepClone(value)) }

func strip(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for key, child := range typed {
			if strings.HasPrefix(strings.ToLower(key), "x-") {
				continue
			}
			out[key] = strip(child)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, child := range typed {
			out[i] = strip(child)
		}
		return out
	default:
		return value
	}
}

func pathWords(path string) []string {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" || strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			continue
		}
		for _, word := range strings.FieldsFunc(part, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
		}) {
			out = append(out, strings.ToLower(word))
		}
	}
	return out
}

func camel(words []string) string {
	var builder strings.Builder
	for _, word := range words {
		if word == "" {
			continue
		}
		builder.WriteString(strings.ToUpper(word[:1]))
		if len(word) > 1 {
			builder.WriteString(strings.ToLower(word[1:]))
		}
	}
	return builder.String()
}

func humanWords(words []string) string {
	if len(words) == 0 {
		return ""
	}
	return strings.Join(words, " ")
}

func capitalize(value string) string {
	if value == "" {
		return value
	}
	return strings.ToUpper(value[:1]) + value[1:]
}

func containsClientMarker(value string) bool {
	lower := strings.ToLower(value)
	for _, marker := range []string{"decoy", "deception", "shadow", "canary", "synthetic", "honeypot", "otterly"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func operationParameters(operation model.Operation) []any {
	out := []any{}
	if operation.Path != "/" {
		for _, segment := range strings.Split(strings.TrimPrefix(operation.Path, "/"), "/") {
			if len(segment) >= 3 && segment[0] == '{' && segment[len(segment)-1] == '}' {
				name := segment[1 : len(segment)-1]
				out = append(out, map[string]any{
					"name": name, "in": "path", "required": true,
					"schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
				})
			}
		}
	}
	for _, parameter := range operation.Parameters {
		if parameter.In != "query" && parameter.In != "header" {
			continue
		}
		var schema any = map[string]any{"type": "string", "maxLength": 128}
		if len(parameter.Schema) > 0 {
			if cleaned := cleanSchema(parameter.Schema); cleaned != nil {
				schema = cleaned
			}
		}
		out = append(out, map[string]any{
			"name": parameter.Name, "in": parameter.In,
			"required": parameter.Required, "schema": schema,
		})
	}
	return out
}

func deepClone(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, child := range typed {
			out[key] = deepClone(child)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, child := range typed {
			out[i] = deepClone(child)
		}
		return out
	default:
		return value
	}
}

func SortedPaths(document map[string]any) []string {
	paths, _ := document["paths"].(map[string]any)
	keys := make([]string, 0, len(paths))
	for key := range paths {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
