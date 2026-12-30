package schema

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestValidateAndRestrictNestedRequestData(t *testing.T) {
	raw := json.RawMessage(`{
	  "type":"object",
	  "required":["status"],
	  "additionalProperties":false,
	  "properties":{
	    "status":{"type":"string","enum":["pending","paid"]},
	    "total":{"type":"integer","minimum":0},
	    "customer":{
	      "type":"object",
	      "properties":{
	        "name":{"type":"string"},
	        "api_key":{"type":"string"}
	      }
	    }
	  }
	}`)
	input := map[string]any{
		"status": "pending",
		"total":  json.Number("1200"),
		"secret": "arbitrary-customer-data",
		"customer": map[string]any{
			"name":     "Alex Rivera",
			"api_key":  "must-not-be-retained",
			"password": "must-not-be-retained",
		},
	}
	restricted, err := Restrict(raw, input)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(raw, restricted); err != nil {
		t.Fatalf("restricted request is invalid: %v", err)
	}
	object := restricted.(map[string]any)
	if _, exists := object["secret"]; exists {
		t.Fatal("unknown top-level field survived restriction")
	}
	customer := object["customer"].(map[string]any)
	if len(customer) != 1 || customer["name"] != "Alex Rivera" {
		t.Fatalf("nested fields were not restricted: %#v", customer)
	}

	for name, value := range map[string]any{
		"missing required": map[string]any{"total": 1},
		"wrong enum":       map[string]any{"status": "cancelled"},
		"negative integer": map[string]any{"status": "pending", "total": -1},
		"wrong nested type": map[string]any{
			"status": "pending", "customer": map[string]any{"name": 42},
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := Validate(raw, value); err == nil {
				t.Fatal("invalid request was accepted")
			}
		})
	}
}

func TestUnsupportedFeaturesAreReported(t *testing.T) {
	raw := json.RawMessage(`{
	  "oneOf":[{"type":"string"}],
	  "type":["string","null"],
	  "required":"status",
	  "properties":{"status":{"type":"string","pattern":"["}},
	  "minLength":-1
	}`)
	issues := strings.Join(Unsupported(raw), "\n")
	for _, expected := range []string{"oneOf", "type must", "required must", "pattern", "minLength"} {
		if !strings.Contains(issues, expected) {
			t.Fatalf("Unsupported() = %q, missing %q", issues, expected)
		}
	}
}

func TestSensitiveNameAllowsIdentifierReferences(t *testing.T) {
	for _, name := range []string{"id", "token_id", "access_token_id", "api_key_ids", "password_reset_id", "preference_key", "routing_key", "partition_key"} {
		if SensitiveName(name) {
			t.Fatalf("SensitiveName(%q) treated a non-secret reference or key name as a secret", name)
		}
	}
	for _, name := range []string{"key", "token", "access_token", "api_key", "access_key", "password", "session_key", "signing_key", "encryption_key"} {
		if !SensitiveName(name) {
			t.Fatalf("SensitiveName(%q) did not reject a credential-like name", name)
		}
	}
}
