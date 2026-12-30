package openapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/lixiannn/otterly-deceptive/internal/model"
	"github.com/lixiannn/otterly-deceptive/internal/routes"
	"gopkg.in/yaml.v3"
)

var methods = []string{"get", "post", "put", "patch", "delete", "head", "options"}

func Parse(data []byte) (model.Spec, error) {
	if len(data) == 0 || len(data) > 4<<20 {
		return model.Spec{}, fmt.Errorf("OpenAPI document is empty or exceeds 4 MiB")
	}
	var decoded any
	if err := yaml.Unmarshal(data, &decoded); err != nil {
		return model.Spec{}, fmt.Errorf("parse OpenAPI: %w", err)
	}
	root, ok := stringMap(decoded)
	if !ok {
		return model.Spec{}, fmt.Errorf("OpenAPI document must be an object")
	}
	openapiVersion, _ := root["openapi"].(string)
	if !strings.HasPrefix(openapiVersion, "3.") {
		return model.Spec{}, fmt.Errorf("only OpenAPI 3.x is supported")
	}
	if err := validateRefs(root, root, 0); err != nil {
		return model.Spec{}, err
	}
	canonical, err := canonicalJSON(root)
	if err != nil {
		return model.Spec{}, err
	}
	root = canonical
	if err := validateRefs(root, root, 0); err != nil {
		return model.Spec{}, err
	}
	clean, err := sanitized(root)
	if err != nil {
		return model.Spec{}, err
	}
	root = clean
	info, _ := mapValue(root, "info")
	title, _ := info["title"].(string)
	version, _ := info["version"].(string)
	if title == "" || version == "" {
		return model.Spec{}, fmt.Errorf("OpenAPI info.title and info.version are required")
	}
	description, _ := info["description"].(string)
	paths, ok := mapValue(root, "paths")
	if !ok {
		return model.Spec{}, fmt.Errorf("OpenAPI paths object is required")
	}
	spec := model.Spec{Title: title, Version: version, Description: description, SourceSHA256: digest(data)}
	if rawTags, ok := root["tags"].([]any); ok {
		for _, rawTag := range rawTags {
			tag, ok := rawTag.(map[string]any)
			if !ok {
				continue
			}
			name, _ := tag["name"].(string)
			if name == "" {
				continue
			}
			tagDescription, _ := tag["description"].(string)
			spec.Tags = append(spec.Tags, model.Tag{Name: name, Description: tagDescription})
		}
	}
	if components, ok := mapValue(root, "components"); ok {
		if schemes, ok := mapValue(components, "securitySchemes"); ok {
			spec.SecuritySchemes = map[string]model.SecurityScheme{}
			for _, name := range sortedKeys(schemes) {
				entry, ok := mapValue(schemes, name)
				if !ok {
					continue
				}
				scheme := model.SecurityScheme{}
				scheme.Type, _ = entry["type"].(string)
				scheme.Name, _ = entry["name"].(string)
				scheme.In, _ = entry["in"].(string)
				scheme.Scheme, _ = entry["scheme"].(string)
				scheme.BearerFormat, _ = entry["bearerFormat"].(string)
				scheme.Description, _ = entry["description"].(string)
				if scheme != (model.SecurityScheme{}) {
					spec.SecuritySchemes[name] = scheme
				}
			}
			if len(spec.SecuritySchemes) == 0 {
				spec.SecuritySchemes = nil
			}
		}
	}
	pathNames := sortedKeys(paths)
	for _, path := range pathNames {
		if _, err := routes.Parse(path); err != nil {
			return model.Spec{}, fmt.Errorf("invalid OpenAPI path: %w", err)
		}
		item, err := dereferenceMap(root, paths[path])
		if err != nil || item == nil {
			return model.Spec{}, fmt.Errorf("path %q is not an object: %w", path, err)
		}
		for _, method := range methods {
			rawOp, exists := item[method]
			if !exists {
				continue
			}
			opMap, refErr := dereferenceMap(root, rawOp)
			if refErr != nil || opMap == nil {
				return model.Spec{}, fmt.Errorf("%s %s is not an object", method, path)
			}
			op, err := extractOperation(root, method, path, opMap, item)
			if err != nil {
				return model.Spec{}, err
			}
			spec.Operations = append(spec.Operations, op)
		}
	}
	if len(spec.Operations) == 0 {
		return model.Spec{}, fmt.Errorf("OpenAPI document contains no supported operations")
	}
	spec.Raw = root
	return spec, nil
}

func extractOperation(root map[string]any, method, path string, item, pathItem map[string]any) (model.Operation, error) {
	op := model.Operation{
		Kind:   "genuine",
		Method: strings.ToUpper(method),
		Path:   path,
	}
	op.ID, _ = item["operationId"].(string)
	if op.ID == "" {
		op.ID = strings.ToLower(method) + "-" + strings.NewReplacer("/", "-", "{", "", "}", "").Replace(path)
	}
	op.Description, _ = item["summary"].(string)
	if detail, _ := item["description"].(string); detail != "" {
		if op.Description != "" {
			op.Description += ": "
		}
		op.Description += detail
	}
	if tags, ok := item["tags"].([]any); ok {
		seen := map[string]bool{}
		for _, rawTag := range tags {
			if tag, ok := rawTag.(string); ok && tag != "" && !seen[tag] {
				seen[tag] = true
				op.Tags = append(op.Tags, tag)
			}
		}
	}
	if rawBody, exists := item["requestBody"]; exists {
		body, err := dereferenceMap(root, rawBody)
		if err != nil {
			return model.Operation{}, fmt.Errorf("request body for %s %s: %w", method, path, err)
		}
		if body != nil {
			op.RequestContentTypes = contentTypes(body)
			op.RequestSchema = schemaFromContent(root, body)
		}
	}
	if responses, ok := mapValue(item, "responses"); ok {
		for _, status := range sortedKeys(responses) {
			response, refErr := dereferenceMap(root, responses[status])
			if refErr != nil || response == nil {
				continue
			}
			responseSchema := schemaFromContent(root, response)
			op.ResponseContentTypes = appendUniqueStrings(op.ResponseContentTypes, contentTypes(response)...)
			if len(responseSchema) > 0 {
				statusCode, _ := strconv.Atoi(status)
				contentType := responseContractContentType(response)
				op.Response = &model.ResponseContract{Status: statusCode, Body: "fixed", ContentType: contentType, Schema: responseSchema}
				break
			}
		}
	}
	rawParameters := make([]any, 0)
	if pathParams, ok := pathItem["parameters"].([]any); ok {
		rawParameters = append(rawParameters, pathParams...)
	}
	if itemParams, ok := item["parameters"].([]any); ok {
		rawParameters = append(rawParameters, itemParams...)
	}
	parameterIndexes := map[string]int{}
	for _, value := range rawParameters {
		param, refErr := dereferenceMap(root, value)
		if refErr != nil || param == nil {
			continue
		}
		name, _ := param["name"].(string)
		where, _ := param["in"].(string)
		if name == "" || (where != "path" && where != "query" && where != "header" && where != "cookie") {
			continue
		}
		required, _ := param["required"].(bool)
		p := model.Parameter{Name: name, In: where, Required: required}
		if schema, exists := param["schema"]; exists {
			resolved, err := resolve(root, schema, map[string]bool{}, 0)
			if err != nil {
				return model.Operation{}, err
			}
			raw, err := json.Marshal(resolved)
			if err != nil {
				return model.Operation{}, err
			}
			p.Schema = raw
		}
		key := where + "\x00" + name
		if index, exists := parameterIndexes[key]; exists {
			op.Parameters[index] = p
		} else {
			parameterIndexes[key] = len(op.Parameters)
			op.Parameters = append(op.Parameters, p)
		}
	}
	security := item["security"]
	if security == nil {
		security = root["security"]
	}
	if entries, ok := security.([]any); ok {
		for _, entry := range entries {
			if mapped, ok := stringMap(entry); ok {
				op.Security = append(op.Security, sortedKeys(mapped)...)
			}
		}
	}
	return op, nil
}

func contentTypes(holder map[string]any) []string {
	content, ok := mapValue(holder, "content")
	if !ok {
		return nil
	}
	return sortedKeys(content)
}

func responseContractContentType(holder map[string]any) string {
	types := contentTypes(holder)
	for _, mediaType := range types {
		base := strings.ToLower(strings.TrimSpace(strings.Split(mediaType, ";")[0]))
		if base == "application/json" || strings.HasSuffix(base, "+json") {
			return "application/json"
		}
	}
	if len(types) > 0 {
		return strings.TrimSpace(strings.Split(types[0], ";")[0])
	}
	return ""
}

func appendUniqueStrings(values []string, additions ...string) []string {
	seen := map[string]bool{}
	for _, value := range values {
		seen[value] = true
	}
	for _, value := range additions {
		if !seen[value] {
			values = append(values, value)
			seen[value] = true
		}
	}
	return values
}

func dereferenceMap(root map[string]any, value any) (map[string]any, error) {
	seen := map[string]bool{}
	current := value
	for depth := 0; depth < 32; depth++ {
		mapped, ok := stringMap(current)
		if !ok {
			return nil, nil
		}
		ref, isRef := mapped["$ref"].(string)
		if !isRef {
			return mapped, nil
		}
		if seen[ref] {
			return nil, fmt.Errorf("recursive $ref %q", ref)
		}
		seen[ref] = true
		target, err := lookup(root, ref)
		if err != nil {
			return nil, err
		}
		base, ok := stringMap(target)
		if !ok {
			return nil, fmt.Errorf("$ref %q does not target an object", ref)
		}
		merged := cloneMap(base)
		for key, child := range mapped {
			if key != "$ref" {
				merged[key] = cloneValue(child)
			}
		}
		current = merged
	}
	return nil, fmt.Errorf("$ref nesting exceeds 32 levels")
}

func schemaFromContent(root map[string]any, holder map[string]any) json.RawMessage {
	content, ok := mapValue(holder, "content")
	if !ok {
		return nil
	}
	for _, mediaType := range []string{"application/json", "application/*+json", "*/*"} {
		media, ok := mapValue(content, mediaType)
		if !ok {
			continue
		}
		value, exists := media["schema"]
		if !exists {
			continue
		}
		resolved, err := resolve(root, value, map[string]bool{}, 0)
		if err != nil {
			return nil
		}
		raw, err := json.Marshal(resolved)
		if err != nil {
			return nil
		}
		return raw
	}
	for _, key := range sortedKeys(content) {
		media, ok := stringMap(content[key])
		if !ok {
			continue
		}
		if value, exists := media["schema"]; exists {
			resolved, err := resolve(root, value, map[string]bool{}, 0)
			if err != nil {
				return nil
			}
			raw, err := json.Marshal(resolved)
			if err == nil {
				return raw
			}
		}
	}
	return nil
}

func validateRefs(root map[string]any, value any, depth int) error {
	if depth > 64 {
		return fmt.Errorf("OpenAPI document exceeds maximum nesting depth")
	}
	switch typed := value.(type) {
	case map[string]any:
		if refValue, exists := typed["$ref"]; exists {
			ref, ok := refValue.(string)
			if !ok {
				return fmt.Errorf("$ref must be a string")
			}
			if !strings.HasPrefix(ref, "#/") {
				return fmt.Errorf("external or unsupported $ref %q", ref)
			}
			if _, err := lookup(root, ref); err != nil {
				return err
			}
		}
		for _, child := range typed {
			if err := validateRefs(root, child, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range typed {
			if err := validateRefs(root, child, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func resolve(root map[string]any, value any, seen map[string]bool, depth int) (any, error) {
	if depth > 32 {
		return nil, fmt.Errorf("$ref nesting exceeds 32 levels")
	}
	switch typed := value.(type) {
	case map[string]any:
		if ref, ok := typed["$ref"].(string); ok {
			if seen[ref] {
				return nil, fmt.Errorf("recursive $ref %q is not supported", ref)
			}
			target, err := lookup(root, ref)
			if err != nil {
				return nil, err
			}
			nextSeen := make(map[string]bool, len(seen)+1)
			for key, entry := range seen {
				nextSeen[key] = entry
			}
			nextSeen[ref] = true
			resolved, err := resolve(root, target, nextSeen, depth+1)
			if err != nil {
				return nil, err
			}
			base, ok := resolved.(map[string]any)
			if !ok {
				return resolved, nil
			}
			copyMap := cloneMap(base)
			for key, child := range typed {
				if key == "$ref" {
					continue
				}
				next, err := resolve(root, child, nextSeen, depth+1)
				if err != nil {
					return nil, err
				}
				copyMap[key] = next
			}
			return copyMap, nil
		}
		out := make(map[string]any, len(typed))
		for key, child := range typed {
			next, err := resolve(root, child, seen, depth+1)
			if err != nil {
				return nil, err
			}
			out[key] = next
		}
		return out, nil
	case []any:
		out := make([]any, len(typed))
		for i, child := range typed {
			next, err := resolve(root, child, seen, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = next
		}
		return out, nil
	default:
		return value, nil
	}
}

func lookup(root map[string]any, ref string) (any, error) {
	parts := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
	var current any = root
	for _, part := range parts {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		mapped, ok := current.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid $ref %q", ref)
		}
		next, exists := mapped[part]
		if !exists {
			return nil, fmt.Errorf("unresolved $ref %q", ref)
		}
		current = next
	}
	return current, nil
}

func sanitized(root map[string]any) (map[string]any, error) {
	clean := cloneMap(root)
	delete(clean, "servers")
	delete(clean, "externalDocs")
	if info, ok := mapValue(clean, "info"); ok {
		delete(info, "contact")
		clean["info"] = info
	}
	cleanValue := stripUntrusted(clean)
	return cleanValue.(map[string]any), nil
}

func stripUntrusted(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for key, child := range typed {
			if strings.HasPrefix(strings.ToLower(key), "x-") || key == "examples" || key == "example" || key == "default" {
				continue
			}
			out[key] = stripUntrusted(child)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, child := range typed {
			out[i] = stripUntrusted(child)
		}
		return out
	default:
		return value
	}
}

func stringMap(value any) (map[string]any, bool) {
	if value == nil {
		return nil, false
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, false
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, false
	}
	return out, true
}

func mapValue(parent map[string]any, key string) (map[string]any, bool) {
	value, ok := parent[key]
	if !ok {
		return nil, false
	}
	mapped, ok := stringMap(value)
	return mapped, ok
}

func cloneMap(input map[string]any) map[string]any {
	out := make(map[string]any, len(input))
	for key, value := range input {
		out[key] = cloneValue(value)
	}
	return out
}

func cloneValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		return cloneMap(typed)
	case []any:
		out := make([]any, len(typed))
		for i, child := range typed {
			out[i] = cloneValue(child)
		}
		return out
	default:
		return value
	}
}

func canonicalJSON(value any) (map[string]any, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func sortedKeys(input map[string]any) []string {
	keys := make([]string, 0, len(input))
	for key := range input {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
