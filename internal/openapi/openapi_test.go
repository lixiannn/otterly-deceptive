package openapi

import (
	"encoding/json"
	"strings"
	"testing"
)

const referencedSpec = `
openapi: 3.0.3
info:
  title: Orders
  version: 1.0.0
  description: Order operations for the isolated service.
  contact: {name: remove-me}
servers:
  - url: https://api.example.invalid
tags:
  - name: orders
    description: Order workflows
paths:
  /orders/{orderId}:
    parameters:
      - $ref: '#/components/parameters/OrderId'
    get:
      operationId: getOrder
      summary: Fetch one order
      tags: [orders]
      responses:
        '200':
          $ref: '#/components/responses/Order'
    post:
      requestBody:
        $ref: '#/components/requestBodies/OrderInput'
      responses:
        '201':
          description: Created
components:
  parameters:
    OrderId:
      name: orderId
      in: path
      required: true
      schema: {type: string}
  requestBodies:
    OrderInput:
      required: true
      content:
        application/json:
          schema: {$ref: '#/components/schemas/OrderInput'}
  responses:
    Order:
      description: Order
      content:
        application/json:
          schema: {$ref: '#/components/schemas/Order'}
  schemas:
    Order:
      type: object
      required: [id, status]
      properties:
        id: {type: string}
        status: {type: string}
      example: {id: production-record, status: paid}
    OrderInput:
      type: object
      required: [status]
      properties:
        status: {type: string}
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
      bearerFormat: JWT
      description: Order service bearer token
      x-secret: remove-scheme-metadata
`

func TestParseResolvesReferencesAndSanitizes(t *testing.T) {
	spec, err := Parse([]byte(referencedSpec))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if len(spec.Operations) != 2 || spec.SourceSHA256 == "" {
		t.Fatalf("unexpected spec: %+v", spec)
	}
	get, post := spec.Operations[0], spec.Operations[1]
	if get.ID != "getOrder" || get.Response == nil || len(get.Response.Schema) == 0 || len(get.Parameters) != 1 {
		t.Fatalf("GET was not fully extracted: %+v", get)
	}
	if spec.Description != "Order operations for the isolated service." || len(spec.Tags) != 1 || spec.Tags[0].Name != "orders" || spec.Tags[0].Description != "Order workflows" {
		t.Fatalf("application context was not extracted: %+v", spec)
	}
	scheme, ok := spec.SecuritySchemes["bearerAuth"]
	if !ok || scheme.Type != "http" || scheme.Scheme != "bearer" || scheme.BearerFormat != "JWT" {
		t.Fatalf("security schemes were not extracted: %+v", spec.SecuritySchemes)
	}
	if len(get.Tags) != 1 || get.Tags[0] != "orders" {
		t.Fatalf("operation tags were not extracted: %+v", get.Tags)
	}
	if strings.Contains(string(get.Response.Schema), "production-record") {
		t.Fatal("production example leaked into the planner-facing schema")
	}
	if post.RequestSchema == nil || !strings.Contains(string(post.RequestSchema), "status") {
		t.Fatalf("request body reference was not resolved: %s", post.RequestSchema)
	}
	if _, ok := spec.Raw["servers"]; ok {
		t.Fatal("servers were not removed from sanitized OpenAPI")
	}
	encoded, _ := json.Marshal(spec.Raw)
	if strings.Contains(string(encoded), "production-record") || strings.Contains(string(encoded), "remove-me") || strings.Contains(string(encoded), "remove-scheme-metadata") {
		t.Fatalf("examples or contact data survived sanitization: %s", encoded)
	}
}

func TestParseRejectsExternalReferencesAndInvalidPaths(t *testing.T) {
	external := strings.Replace(referencedSpec, "#/components/schemas/OrderInput", "https://evil.invalid/schema.json", 1)
	if _, err := Parse([]byte(external)); err == nil {
		t.Fatal("Parse() accepted an external $ref")
	}
	invalidPath := strings.Replace(referencedSpec, "    get:\n      operationId: getOrder", "    get:\n      operationId: getOrder", 1)
	invalidPath = strings.Replace(invalidPath, "/orders/{orderId}:", "orders/{orderId}:", 1)
	if _, err := Parse([]byte(invalidPath)); err == nil {
		t.Fatal("Parse() accepted a non-absolute path")
	}
}

func TestParseRejectsWrongVersion(t *testing.T) {
	if _, err := Parse([]byte(strings.Replace(referencedSpec, "openapi: 3.0.3", "openapi: 2.0", 1))); err == nil {
		t.Fatal("Parse() accepted a non-3.x document")
	}
}
