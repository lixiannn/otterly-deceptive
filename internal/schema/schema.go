package schema

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	emailPattern = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
	uuidPattern  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)
)

var allowedKeywords = map[string]bool{
	"type": true, "nullable": true, "required": true, "properties": true, "additionalProperties": true,
	"items": true, "enum": true, "minLength": true, "maxLength": true, "pattern": true, "format": true,
	"minimum": true, "maximum": true, "exclusiveMinimum": true, "exclusiveMaximum": true,
	"minItems": true, "maxItems": true, "description": true, "title": true, "readOnly": true,
	"writeOnly": true, "default": true, "example": true,
}

func Parse(raw json.RawMessage) (map[string]any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("schema is empty")
	}
	var value map[string]any
	if err := json.Unmarshal(raw, &value); err != nil || value == nil {
		return nil, fmt.Errorf("schema must be a JSON object")
	}
	return value, nil
}

func Unsupported(raw json.RawMessage) []string {
	spec, err := Parse(raw)
	if err != nil {
		return []string{err.Error()}
	}
	issues := map[string]bool{}
	for _, issue := range unsupportedValue(spec, 0) {
		issues[issue] = true
	}
	out := make([]string, 0, len(issues))
	for issue := range issues {
		out = append(out, issue)
	}
	sort.Strings(out)
	return out
}

func unsupportedValue(spec map[string]any, depth int) []string {
	if depth > 16 {
		return []string{"schema exceeds nesting limit"}
	}
	out := []string{}
	for key, value := range spec {
		switch key {
		case "type":
			kind, ok := value.(string)
			if !ok {
				out = append(out, "type must be a supported scalar type name")
				continue
			}
			switch kind {
			case "", "object", "array", "string", "integer", "number", "boolean":
			default:
				out = append(out, fmt.Sprintf("unsupported schema type %q", kind))
			}
		case "nullable", "readOnly", "writeOnly":
			if _, ok := value.(bool); !ok {
				out = append(out, fmt.Sprintf("%s must be a boolean", key))
			}
		case "properties":
			properties, ok := value.(map[string]any)
			if !ok {
				out = append(out, "properties must be an object")
				continue
			}
			for _, child := range properties {
				if childMap, ok := child.(map[string]any); ok {
					out = append(out, unsupportedValue(childMap, depth+1)...)
				} else {
					out = append(out, "property schemas must be objects")
				}
			}
		case "items":
			child, ok := value.(map[string]any)
			if !ok {
				out = append(out, "tuple or boolean array items are unsupported")
				continue
			}
			out = append(out, unsupportedValue(child, depth+1)...)
		case "additionalProperties":
			if _, ok := value.(bool); !ok {
				out = append(out, "schema-valued additionalProperties is unsupported")
			}
		case "required":
			required, ok := value.([]any)
			if !ok {
				out = append(out, "required must be an array of property names")
				continue
			}
			for _, name := range required {
				if _, ok := name.(string); !ok || name == "" {
					out = append(out, "required must contain only non-empty property names")
				}
			}
		case "enum":
			if enum, ok := value.([]any); !ok || len(enum) == 0 {
				out = append(out, "enum must be a non-empty array")
			}
		case "pattern":
			pattern, ok := value.(string)
			if !ok {
				out = append(out, "pattern must be a string")
			} else if _, err := regexp.Compile(pattern); err != nil {
				out = append(out, "pattern is not a valid regular expression")
			}
		case "minLength", "maxLength", "minItems", "maxItems":
			minimum, ok := integerKeyword(value)
			if !ok || minimum < 0 {
				out = append(out, fmt.Sprintf("%s must be a non-negative integer", key))
			}
		case "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum":
			if _, ok := numberValue(value); !ok {
				out = append(out, fmt.Sprintf("%s must be a finite number", key))
			}
		case "format":
			format, _ := value.(string)
			switch format {
			case "", "email", "uuid", "date-time", "date":
			default:
				out = append(out, fmt.Sprintf("unsupported format %q", format))
			}
		default:
			if !allowedKeywords[key] {
				out = append(out, fmt.Sprintf("unsupported schema keyword %q", key))
			}
		}
	}
	return out
}

func Validate(raw json.RawMessage, value any) error {
	spec, err := Parse(raw)
	if err != nil {
		return err
	}
	return validateValue(spec, value)
}

func ValidateMap(spec map[string]any, value any) error {
	return validateValue(spec, value)
}

func Restrict(raw json.RawMessage, value any) (any, error) {
	spec, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	return restrictValue(spec, value, 0)
}

func RestrictMap(spec map[string]any, value any) (any, error) {
	return restrictValue(spec, value, 0)
}

func restrictValue(spec map[string]any, value any, depth int) (any, error) {
	if depth > 16 {
		return nil, fmt.Errorf("request exceeds nesting limit")
	}
	nullable, _ := spec["nullable"].(bool)
	if value == nil && nullable {
		return nil, nil
	}
	switch specType(spec) {
	case "object":
		object, ok := value.(map[string]any)
		if !ok {
			return value, nil
		}
		properties, _ := spec["properties"].(map[string]any)
		out := map[string]any{}
		names := make([]string, 0, len(properties))
		for name := range properties {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			child, exists := object[name]
			if !exists || SensitiveName(name) {
				continue
			}
			childSpec, ok := properties[name].(map[string]any)
			if !ok {
				continue
			}
			restricted, err := restrictValue(childSpec, child, depth+1)
			if err != nil {
				return nil, err
			}
			out[name] = restricted
		}
		return out, nil
	case "array":
		array, ok := value.([]any)
		if !ok {
			return value, nil
		}
		items, _ := spec["items"].(map[string]any)
		if items == nil {
			return []any{}, nil
		}
		out := make([]any, 0, len(array))
		for _, child := range array {
			restricted, err := restrictValue(items, child, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, restricted)
		}
		return out, nil
	default:
		return value, nil
	}
}

func SensitiveName(name string) bool {
	lower := strings.ToLower(name)
	compact := strings.NewReplacer("-", "_", ".", "_").Replace(lower)
	if compact == "id" || strings.HasSuffix(compact, "_id") || strings.HasSuffix(compact, "_ids") {
		return false
	}
	for _, marker := range []string{"password", "passwd", "secret", "token", "credential", "authorization", "cookie", "api_key", "apikey", "access_key", "private_key", "session_key", "signing_key", "encryption_key", "auth_key"} {
		if strings.Contains(compact, marker) {
			return true
		}
	}
	return compact == "key"
}

func validateValue(spec map[string]any, value any) error {
	nullable, _ := spec["nullable"].(bool)
	if value == nil {
		if nullable || specType(spec) == "null" {
			return nil
		}
		return fmt.Errorf("value must not be null")
	}
	if enum, ok := spec["enum"].([]any); ok && len(enum) > 0 {
		matched := false
		for _, candidate := range enum {
			if equalJSON(value, candidate) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("value is not one of the allowed values")
		}
	}
	switch specType(spec) {
	case "":
		return nil
	case "object":
		object, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("value must be an object")
		}
		if required, ok := spec["required"].([]any); ok {
			for _, rawName := range required {
				name, _ := rawName.(string)
				if _, exists := object[name]; !exists {
					return fmt.Errorf("missing required field %q", name)
				}
			}
		}
		properties, _ := spec["properties"].(map[string]any)
		if additional, ok := spec["additionalProperties"].(bool); ok && !additional {
			for name := range object {
				if _, allowed := properties[name]; !allowed {
					return fmt.Errorf("field %q is not allowed", name)
				}
			}
		}
		for name, child := range properties {
			actual, exists := object[name]
			if !exists {
				continue
			}
			childSpec, ok := child.(map[string]any)
			if !ok {
				continue
			}
			if err := validateValue(childSpec, actual); err != nil {
				return fmt.Errorf("field %q: %w", name, err)
			}
		}
		return nil
	case "array":
		array, ok := value.([]any)
		if !ok {
			return fmt.Errorf("value must be an array")
		}
		if minimum, ok := integerKeyword(spec["minItems"]); ok && len(array) < minimum {
			return fmt.Errorf("array has fewer than %d items", minimum)
		}
		if maximum, ok := integerKeyword(spec["maxItems"]); ok && len(array) > maximum {
			return fmt.Errorf("array has more than %d items", maximum)
		}
		items, _ := spec["items"].(map[string]any)
		if items != nil {
			for index, child := range array {
				if err := validateValue(items, child); err != nil {
					return fmt.Errorf("item %d: %w", index, err)
				}
			}
		}
		return nil
	case "string":
		text, ok := value.(string)
		if !ok {
			return fmt.Errorf("value must be a string")
		}
		if minimum, ok := integerKeyword(spec["minLength"]); ok && len(text) < minimum {
			return fmt.Errorf("string is shorter than %d characters", minimum)
		}
		if maximum, ok := integerKeyword(spec["maxLength"]); ok && len(text) > maximum {
			return fmt.Errorf("string exceeds %d characters", maximum)
		}
		if pattern, ok := spec["pattern"].(string); ok && pattern != "" {
			compiled, err := regexp.Compile(pattern)
			if err != nil || !compiled.MatchString(text) {
				return fmt.Errorf("string does not match the required pattern")
			}
		}
		return validateFormat(spec, text)
	case "integer":
		number, ok := numberValue(value)
		if !ok || math.Trunc(number) != number {
			return fmt.Errorf("value must be an integer")
		}
		return validateNumberBounds(spec, number)
	case "number":
		number, ok := numberValue(value)
		if !ok {
			return fmt.Errorf("value must be a number")
		}
		return validateNumberBounds(spec, number)
	case "boolean":
		if _, ok := value.(bool); !ok {
			return fmt.Errorf("value must be a boolean")
		}
		return nil
	default:
		return fmt.Errorf("unsupported schema type")
	}
}

func validateFormat(spec map[string]any, text string) error {
	format, _ := spec["format"].(string)
	valid := true
	switch format {
	case "", "email":
		valid = format == "" || emailPattern.MatchString(text)
	case "uuid":
		valid = uuidPattern.MatchString(text)
	case "date-time":
		_, err := time.Parse(time.RFC3339, text)
		valid = err == nil
	case "date":
		_, err := time.Parse("2006-01-02", text)
		valid = err == nil
	}
	if !valid {
		return fmt.Errorf("string does not match format %s", format)
	}
	return nil
}

func validateNumberBounds(spec map[string]any, number float64) error {
	if minimum, ok := floatKeyword(spec["minimum"]); ok && number < minimum {
		return fmt.Errorf("number is below the minimum")
	}
	if maximum, ok := floatKeyword(spec["maximum"]); ok && number > maximum {
		return fmt.Errorf("number exceeds the maximum")
	}
	if minimum, ok := floatKeyword(spec["exclusiveMinimum"]); ok && number <= minimum {
		return fmt.Errorf("number must exceed the minimum")
	}
	if maximum, ok := floatKeyword(spec["exclusiveMaximum"]); ok && number >= maximum {
		return fmt.Errorf("number must be below the maximum")
	}
	return nil
}

func specType(spec map[string]any) string {
	value, _ := spec["type"].(string)
	return value
}

func numberValue(value any) (float64, bool) {
	var number float64
	switch typed := value.(type) {
	case json.Number:
		parsed, err := typed.Float64()
		if err != nil {
			return 0, false
		}
		number = parsed
	case float64:
		number = typed
	case float32:
		number = float64(typed)
	case int:
		number = float64(typed)
	case int64:
		number = float64(typed)
	case int32:
		number = float64(typed)
	case uint:
		number = float64(typed)
	case uint64:
		number = float64(typed)
	case uint32:
		number = float64(typed)
	default:
		return 0, false
	}
	return number, !math.IsNaN(number) && !math.IsInf(number, 0)
}

func integerKeyword(value any) (int, bool) {
	switch typed := value.(type) {
	case float64:
		return int(typed), math.Trunc(typed) == typed
	case int:
		return typed, true
	case json.Number:
		number, err := strconv.Atoi(typed.String())
		return number, err == nil
	default:
		return 0, false
	}
}

func floatKeyword(value any) (float64, bool) {
	return numberValue(value)
}

func equalJSON(left, right any) bool {
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftJSON, rightJSON)
}
