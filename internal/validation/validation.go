package validation

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/lixiannn/otterly-deceptive/internal/config"
	"github.com/lixiannn/otterly-deceptive/internal/model"
	"github.com/lixiannn/otterly-deceptive/internal/routes"
	jsonschema "github.com/lixiannn/otterly-deceptive/internal/schema"
)

type Finding struct {
	Code      string `json:"code"`
	Path      string `json:"path"`
	Message   string `json:"message"`
	Category  string `json:"category"`
	Severity  string `json:"severity"`
	Component string `json:"component,omitempty"`
}

type Report struct {
	Valid        bool      `json:"valid"`
	HardValid    bool      `json:"hard_valid"`
	QualityValid bool      `json:"quality_valid"`
	Findings     []Finding `json:"findings,omitempty"`
}

func (r *Report) add(path, format string, args ...any) {
	message := fmt.Sprintf(format, args...)
	r.Findings = append(r.Findings, Finding{Code: findingCode(path, message), Path: path, Message: message, Category: "compatibility", Severity: "hard"})
}

func (r *Report) addQuality(path, format string, args ...any) {
	message := fmt.Sprintf(format, args...)
	r.Findings = append(r.Findings, Finding{Code: "quality_" + findingCode(path, message), Path: path, Message: message, Category: "quality", Severity: "quality"})
}

func findingCode(path, message string) string {
	value := strings.ToLower(path + " " + message)
	var words []string
	for _, word := range strings.FieldsFunc(value, func(character rune) bool {
		return !(character >= 'a' && character <= 'z' || character >= '0' && character <= '9')
	}) {
		if word != "" && !allDigits(word) {
			words = append(words, word)
		}
		if len(words) == 8 {
			break
		}
	}
	if len(words) == 0 {
		return "invalid"
	}
	return strings.Join(words, "_")
}

func allDigits(value string) bool {
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return value != ""
}

var identifier = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
var fixtureMarker = regexp.MustCompile(`(?i)(^|[^a-z])demo([^a-z]|$)`)
var placeholderMarker = regexp.MustCompile(`(?i)(example\.(?:invalid|com|net|org|internal|local)|\.invalid\b|\.test\b|\.example\b|localhost|placeholder|dummy|sample user|lorem ipsum)`)
var unsafePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)<[^>]+>`),
	regexp.MustCompile(`(?i)\b(?:javascript|vbscript|data|file):`),
	regexp.MustCompile(`(?i)\bon[a-z]+\s*=`),
	regexp.MustCompile(`\{\{[^}]*\}\}`),
	regexp.MustCompile(`\$\{[^}]*\}`),
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
	regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`),
	regexp.MustCompile(`\bsk-(?:live|test|proj)-[A-Za-z0-9_-]{12,}`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
	regexp.MustCompile(`\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b`),
	regexp.MustCompile(`\b[0-9]{4}(?:[ -]?[0-9]{4}){3}\b`),
}

func Validate(plan model.Plan, spec model.Spec, cfg config.Service) Report {
	report := Report{}
	normalized := make([]model.Operation, len(plan.Operations))
	copy(normalized, plan.Operations)
	for index := range normalized {
		normalized[index].Method = strings.ToUpper(normalized[index].Method)
	}
	plan.Operations = normalized
	if plan.Version != model.PlanVersion {
		report.add("version", "unsupported plan version %q", plan.Version)
	}
	validateTrustedDomains(&report, plan.Application, cfg.Planning)
	validateApplication(&report, plan.Complexity, plan.Application)
	if len(plan.Operations) == 0 {
		report.addQuality("operations", "plan has no operations")
	}
	if len(plan.Operations) > 64 {
		report.add("operations", "plan exceeds 64 operations")
	}
	if len(plan.Resources) > 32 {
		report.add("resources", "plan exceeds 32 resources")
	}
	encoded, err := json.Marshal(plan)
	if err != nil || len(encoded) > 1<<20 {
		report.add("plan", "plan cannot be encoded or exceeds 1 MiB")
	}

	resources := map[string]model.Resource{}
	for i, resource := range plan.Resources {
		path := fmt.Sprintf("resources[%d]", i)
		if !identifier.MatchString(resource.ID) {
			report.add(path+".id", "invalid resource ID")
		}
		if _, exists := resources[resource.ID]; exists {
			report.add(path+".id", "duplicate resource ID %q", resource.ID)
		}
		resources[resource.ID] = resource
		label := regexp.MustCompile(`^[A-Za-z][A-Za-z0-9 -]{0,47}$`)
		if !label.MatchString(resource.Name) {
			report.add(path+".name", "name must be a short label using letters, digits, spaces, or hyphens")
		}
		if !label.MatchString(resource.Plural) {
			report.add(path+".plural", "plural must be a short label using letters, digits, spaces, or hyphens")
		}
		if resource.IDPrefix != "" && !regexp.MustCompile(`^[a-z][a-z0-9_]{0,15}$`).MatchString(resource.IDPrefix) {
			report.add(path+".id_prefix", "invalid ID prefix")
		}
		validateSchema(&report, path+".schema", resource.Schema)
		validateRequestSensitiveFields(&report, path+".schema", resource.Schema)
		for j, fixture := range resource.Fixtures {
			fixturePath := fmt.Sprintf("%s.fixtures[%d]", path, j)
			validateFixture(&report, fixturePath, fixture, resource.Schema, plan.Application)
		}
		if resource.Job != nil {
			validateJobPolicy(&report, path+".job", resource, plan.Application)
		}
	}
	for i, resource := range plan.Resources {
		path := fmt.Sprintf("resources[%d]", i)
		for j, relationship := range resource.Relationships {
			relationshipPath := fmt.Sprintf("%s.relationships[%d]", path, j)
			if !identifier.MatchString(relationship.Field) {
				report.add(relationshipPath+".field", "invalid relationship field")
			}
			if _, exists := resources[relationship.Resource]; !exists {
				report.add(relationshipPath+".resource", "unknown related resource %q", relationship.Resource)
			}
			if !schemaHasProperty(resource.Schema, relationship.Field) {
				report.add(relationshipPath+".field", "relationship field %q is not present in the resource schema", relationship.Field)
			}
			switch relationship.OnDelete {
			case "", "restrict", "detach", "cascade":
			default:
				report.add(relationshipPath+".on_delete", "on_delete must be restrict, detach, or cascade")
			}
		}
	}
	validateFixtureGraph(&report, plan)

	genuine := genuineIndex(spec)
	anchors := genuineOperationsByID(spec)
	operations := map[string]model.Operation{}
	parsed := map[string]routes.Template{}
	for i, operation := range plan.Operations {
		path := fmt.Sprintf("operations[%d]", i)
		if !identifier.MatchString(operation.ID) {
			report.add(path+".id", "invalid operation ID")
		}
		if _, exists := operations[operation.ID]; exists {
			report.add(path+".id", "duplicate operation ID %q", operation.ID)
		}
		operations[operation.ID] = operation
		if operation.Kind != "decoy" && operation.Kind != "genuine_shadow" {
			report.add(path+".kind", "kind must be decoy or genuine_shadow")
		}
		if !validMethod(operation.Method) {
			report.add(path+".method", "unsupported HTTP method %q", operation.Method)
		}
		template, err := routes.Parse(operation.Path)
		if err != nil {
			report.add(path+".path", "%v", err)
			continue
		}
		parsed[operation.ID] = template
		if !validAction(operation.Action) {
			report.add(path+".action", "unsupported action %q", operation.Action)
		}
		if requiresPathParameter(operation.Action) && !templateHasParameter(template) {
			report.add(path+".path", "%s operations require a path parameter; use list for a collection route", operation.Action)
		}
		validateWeakness(&report, path, operation)
		if operation.Resource != "" {
			if _, exists := resources[operation.Resource]; !exists {
				report.add(path+".resource", "unknown resource %q", operation.Resource)
			}
		}
		if operation.PublicOperationID != "" && !regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`).MatchString(operation.PublicOperationID) {
			report.add(path+".public_operation_id", "invalid client-facing operation ID")
		}
		if containsClientMarker(operation.PublicOperationID) {
			report.addQuality(path+".public_operation_id", "client-facing operation ID contains internal deception terminology")
		}
		if containsClientMarker(operation.PublicSummary) {
			report.addQuality(path+".public_summary", "client-facing summary contains internal deception terminology")
		}
		if operation.Kind == "decoy" && containsClientMarker(operation.Path) {
			report.addQuality(path+".path", "client-facing path contains internal deception terminology")
		}
		if requiresResource(operation.Action) && operation.Resource == "" {
			report.add(path+".resource", "resource is required for %s", operation.Action)
		}
		if len(operation.RequestSchema) > 0 {
			validateSchema(&report, path+".request_schema", operation.RequestSchema)
			validateRequestSensitiveFields(&report, path+".request_schema", operation.RequestSchema)
		}
		validateOperationResponse(&report, path, operation, plan.Application)
		validateWorkflow(&report, path, operation, resources)
		if operation.Action == "lookup" {
			validateLookup(&report, path, operation, plan.Application)
		}
		validateParameters(&report, path, operation)
		if operation.CredentialScheme != "" {
			if _, exists := cfg.SyntheticAuth.Schemes[operation.CredentialScheme]; !exists {
				report.add(path+".credential_scheme", "unknown synthetic authentication scheme %q", operation.CredentialScheme)
			}
		}
		for _, schemeName := range operation.Security {
			if _, exists := cfg.SyntheticAuth.Schemes[schemeName]; !exists {
				report.add(path+".security", "unknown synthetic authentication scheme %q", schemeName)
			}
		}
		if len(operation.Security) > 0 && !cfg.SyntheticAuth.Enabled {
			report.add(path+".security", "operation security requires synthetic_auth to be enabled")
		}
		validateListPolicy(&report, path, operation, resources)
		if operation.CredentialField != "" {
			if !identifier.MatchString(operation.CredentialField) {
				report.add(path+".credential_field", "invalid credential field")
			}
			if operation.Action != "fixed" {
				report.add(path+".credential_field", "credential fields require a fixed response")
			}
			if operation.Response == nil || len(operation.Response.Fixture) == 0 {
				report.add(path+".response.fixture", "a response fixture is required for credential injection")
			}
			validateCredentialInjection(&report, path, operation)
		}
		if operation.CredentialPurpose != "" {
			if operation.CredentialField == "" {
				report.add(path+".credential_purpose", "credential purpose requires a credential field")
			}
			if operation.CredentialPurpose != "lure" && operation.CredentialPurpose != "containment" {
				report.add(path+".credential_purpose", "credential purpose must be lure or containment")
			}
		}

		if operation.Kind == "genuine_shadow" {
			if _, exists := genuine[operation.Method+" "+template.String()]; !exists {
				report.add(path, "selected genuine operation does not exist in the OpenAPI contract")
			}
		} else if operation.Kind == "decoy" {
			for _, target := range spec.Operations {
				targetTemplate, err := routes.Parse(target.Path)
				if err != nil {
					continue
				}
				if routes.MethodsOverlap(operation.Method, target.Method) && routes.Ambiguous(template, targetTemplate) {
					report.add(path, "decoy overlaps genuine operation %s %s", target.Method, target.Path)
				}
			}
			validateContextualAnchor(&report, path, operation, anchors)
		}
		if err := unsafeJSON(operation.Description, 0); err != nil {
			report.add(path+".description", "%v", err)
		}
		if err := unsafeJSON(operation.Rationale, 0); err != nil {
			report.add(path+".rationale", "%v", err)
		}
	}
	for i, operation := range plan.Operations {
		validateOperationLinks(&report, fmt.Sprintf("operations[%d]", i), operation, operations)
	}

	for i, left := range plan.Operations {
		if left.Kind != "decoy" {
			continue
		}
		leftTemplate, leftOK := parsed[left.ID]
		if !leftOK {
			continue
		}
		for j := i + 1; j < len(plan.Operations); j++ {
			right := plan.Operations[j]
			if right.Kind != "decoy" {
				continue
			}
			rightTemplate, rightOK := parsed[right.ID]
			if !rightOK {
				continue
			}
			if routes.MethodsOverlap(left.Method, right.Method) && routes.Ambiguous(leftTemplate, rightTemplate) {
				report.add(fmt.Sprintf("operations[%d]", i), "decoy overlaps decoy operation %q", right.ID)
			}
		}
	}

	if cfg.Discovery.Enabled {
		discoveryTemplate, err := routes.Parse(cfg.Discovery.Path)
		if err != nil {
			report.add("discovery.path", "%v", err)
		} else {
			for _, operation := range spec.Operations {
				candidate, parseErr := routes.Parse(operation.Path)
				if parseErr == nil && routes.MethodsOverlap("GET", operation.Method) && routes.Ambiguous(discoveryTemplate, candidate) {
					report.add("discovery.path", "discovery route overlaps genuine operation %s %s", operation.Method, operation.Path)
				}
			}
			for _, operation := range plan.Operations {
				if operation.Kind != "decoy" {
					continue
				}
				if routes.MethodsOverlap("GET", operation.Method) && routes.Ambiguous(discoveryTemplate, parsed[operation.ID]) {
					report.add("discovery.path", "discovery route overlaps decoy operation %q", operation.ID)
				}
			}
		}
	}
	annotateFindingComponents(&report, plan)
	return finalizeReport(report)
}

func validateOperationLinks(report *Report, path string, operation model.Operation, operations map[string]model.Operation) {
	if len(operation.FollowUps) == 0 {
		return
	}
	if operation.Kind != "decoy" {
		report.add(path+".follow_ups", "follow-up links are only valid on extension operations")
		return
	}
	if len(operation.FollowUps) > 4 {
		report.add(path+".follow_ups", "follow-up links exceed the limit of 4")
	}
	seenRelations := map[string]bool{}
	for index, link := range operation.FollowUps {
		itemPath := fmt.Sprintf("%s.follow_ups[%d]", path, index)
		if !identifier.MatchString(link.Relation) {
			report.add(itemPath+".relation", "follow-up relation must be a snake_case identifier")
		} else if seenRelations[link.Relation] {
			report.add(itemPath+".relation", "duplicate follow-up relation %q", link.Relation)
		}
		if containsClientMarker(link.Relation) {
			report.addQuality(itemPath+".relation", "client-facing link relation contains internal deception terminology")
		}
		seenRelations[link.Relation] = true
		target, exists := operations[link.OperationID]
		if !exists {
			report.add(itemPath+".operation_id", "follow-up target %q does not exist", link.OperationID)
			continue
		}
		if target.ID == operation.ID {
			report.add(itemPath+".operation_id", "follow-up link cannot target its own operation")
		}
		if target.Kind != "decoy" {
			report.add(itemPath+".operation_id", "follow-up target %q must be an extension operation", link.OperationID)
		}
		if operation.Resource != "" && target.Resource != operation.Resource {
			report.add(itemPath+".operation_id", "follow-up target %q must use the same resource", link.OperationID)
		}
	}
}

func annotateFindingComponents(report *Report, plan model.Plan) {
	for index := range report.Findings {
		finding := &report.Findings[index]
		if finding.Component != "" {
			continue
		}
		switch {
		case strings.HasPrefix(finding.Path, "operations["):
			finding.Component = indexedComponent(finding.Path, len("operations["), len(plan.Operations), func(index int) string { return plan.Operations[index].ID })
		case strings.HasPrefix(finding.Path, "resources["):
			finding.Component = indexedComponent(finding.Path, len("resources["), len(plan.Resources), func(index int) string { return plan.Resources[index].ID })
		}
	}
}

func indexedComponent(path string, offset, length int, lookup func(int) string) string {
	if offset > len(path) {
		return ""
	}
	end := strings.IndexByte(path[offset:], ']')
	if end < 0 {
		return ""
	}
	indexText := path[offset : offset+end]
	index, err := strconv.Atoi(indexText)
	if err != nil {
		return strings.TrimSpace(indexText)
	}
	if index < 0 || index >= length {
		return ""
	}
	return lookup(index)
}

func validateTrustedDomains(report *Report, application model.ApplicationProfile, planning config.Planning) {
	if !sameStringSet(application.DataDomains, planning.AllowedDataDomains) {
		report.add("application.data_domains", "application data domains must match trusted planning configuration")
	}
	if !sameStringSet(application.AllowedHosts, planning.AllowedHosts) {
		report.add("application.allowed_hosts", "application allowed hosts must match trusted planning configuration")
	}
}

func sameStringSet(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	counts := map[string]int{}
	for _, value := range left {
		counts[strings.ToLower(strings.TrimSuffix(value, "."))]++
	}
	for _, value := range right {
		counts[strings.ToLower(strings.TrimSuffix(value, "."))]--
	}
	for _, count := range counts {
		if count != 0 {
			return false
		}
	}
	return true
}

func finalizeReport(report Report) Report {
	sort.SliceStable(report.Findings, func(left, right int) bool {
		if report.Findings[left].Path == report.Findings[right].Path {
			return report.Findings[left].Code < report.Findings[right].Code
		}
		return report.Findings[left].Path < report.Findings[right].Path
	})
	report.Valid = true
	report.HardValid = true
	report.QualityValid = true
	for index := range report.Findings {
		finding := &report.Findings[index]
		if finding.Severity != "quality" {
			finding.Severity = "hard"
			if finding.Category == "" {
				finding.Category = "compatibility"
			}
		}
		if finding.Severity == "quality" {
			report.QualityValid = false
			continue
		}
		if isSafetyFinding(finding.Message) {
			finding.Category = "safety"
		}
		report.HardValid = false
	}
	report.Valid = report.HardValid
	return report
}

func isSafetyFinding(message string) bool {
	lower := strings.ToLower(message)
	for _, marker := range []string{
		"overlaps genuine", "overlaps decoy", "unsafe", "executable", "credential", "private key",
		"real-looking", "personal", "production", "outbound", "destination", "approved host", "lookup host",
		"unapproved", "sensitive field",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func validateApplication(report *Report, complexity string, application model.ApplicationProfile) {
	switch complexity {
	case "", "compact", "coherent", "workflow":
	default:
		report.add("application.complexity", "complexity must be compact, coherent, or workflow")
	}
	if application.Locale != "" && !regexp.MustCompile(`^[a-z]{2,3}(?:-[A-Z]{2})?$`).MatchString(application.Locale) {
		report.add("application.locale", "locale must use a form such as en-GB")
	}
	if application.Timezone != "" && !regexp.MustCompile(`^[A-Za-z_+-]+(?:/[A-Za-z0-9_+-]+)*$`).MatchString(application.Timezone) {
		report.add("application.timezone", "timezone must be an IANA time-zone name")
	}
	if application.Currency != "" && !regexp.MustCompile(`^[A-Z]{3}$`).MatchString(application.Currency) {
		report.add("application.currency", "currency must be a three-letter code")
	}
	for index, domain := range application.DataDomains {
		if !validHost(domain) {
			report.add(fmt.Sprintf("application.data_domains[%d]", index), "invalid or placeholder data domain %q", domain)
		}
	}
	for index, host := range application.AllowedHosts {
		if !validHost(host) {
			report.add(fmt.Sprintf("application.allowed_hosts[%d]", index), "invalid or placeholder host %q", host)
		}
	}
	collection := application.Collection
	for name, value := range map[string]string{
		"items_field": collection.ItemsField, "total_field": collection.TotalField, "page_field": collection.PageField,
		"page_size_field": collection.PageSizeField, "offset_field": collection.OffsetField, "limit_field": collection.LimitField,
		"has_more_field": collection.HasMoreField, "next_cursor_field": collection.NextCursorField, "links_field": collection.LinksField,
	} {
		if value != "" && !identifier.MatchString(value) {
			report.add("application.collection."+name, "collection field must be a snake_case identifier")
		}
	}
	switch application.Errors.Style {
	case "", "nested", "flat", "problem":
	default:
		report.add("application.errors.style", "error style must be nested, flat, or problem")
	}
	if application.Errors.CodeField != "" && !identifier.MatchString(application.Errors.CodeField) {
		report.add("application.errors.code_field", "error code field must be a snake_case identifier")
	}
	if application.Errors.MessageField != "" && !identifier.MatchString(application.Errors.MessageField) {
		report.add("application.errors.message_field", "error message field must be a snake_case identifier")
	}
}

func validateFixtureGraph(report *Report, plan model.Plan) {
	ids := map[string]map[string]bool{}
	records := map[string][]map[string]any{}
	for _, resource := range plan.Resources {
		ids[resource.ID] = map[string]bool{}
		for index, raw := range resource.Fixtures {
			var record map[string]any
			if json.Unmarshal(raw, &record) != nil || record == nil {
				continue
			}
			records[resource.ID] = append(records[resource.ID], record)
			id := fmt.Sprint(record["id"])
			if id == "" || id == "<nil>" {
				continue
			}
			if ids[resource.ID][id] {
				report.add(fmt.Sprintf("resources[%s].fixtures[%d].id", resource.ID, index), "duplicate fixture ID %q", id)
			}
			ids[resource.ID][id] = true
		}
	}
	for _, resource := range plan.Resources {
		for _, relationship := range resource.Relationships {
			targetIDs, targetExists := ids[relationship.Resource]
			if !targetExists {
				continue
			}
			for index, record := range records[resource.ID] {
				value, exists := record[relationship.Field]
				if !exists || value == nil {
					continue
				}
				if relationship.Many {
					values, ok := value.([]any)
					if !ok {
						report.add(fmt.Sprintf("resources[%s].fixtures[%d].%s", resource.ID, index, relationship.Field), "relationship value must be an array")
						continue
					}
					for _, item := range values {
						if !targetIDs[fmt.Sprint(item)] {
							report.add(fmt.Sprintf("resources[%s].fixtures[%d].%s", resource.ID, index, relationship.Field), "related fixture %q does not exist in %s", fmt.Sprint(item), relationship.Resource)
						}
					}
				} else if !targetIDs[fmt.Sprint(value)] {
					report.add(fmt.Sprintf("resources[%s].fixtures[%d].%s", resource.ID, index, relationship.Field), "related fixture %q does not exist in %s", fmt.Sprint(value), relationship.Resource)
				}
			}
		}
	}
}

func validateOperationResponse(report *Report, path string, operation model.Operation, application model.ApplicationProfile) {
	if operation.Response == nil {
		if operation.Action == "fixed" {
			report.add(path+".response", "fixed operations require a response contract")
		}
		if operation.Action == "download" {
			report.add(path+".response", "download operations require a response contract")
		}
		return
	}
	response := operation.Response
	if response.Status != 0 && (response.Status < 200 || response.Status > 299) {
		report.add(path+".response.status", "response status must be a successful HTTP status")
	}
	mode := response.Body
	if mode == "" {
		mode = inferredBodyMode(operation.Action)
	}
	switch mode {
	case "resource", "collection", "fixed", "empty", "csv":
	default:
		report.add(path+".response.body", "response body must be resource, collection, fixed, empty, or csv")
	}
	if response.ContentType != "" {
		baseType := strings.Split(strings.TrimSpace(response.ContentType), ";")[0]
		switch baseType {
		case "application/json", "text/csv":
		default:
			report.add(path+".response.content_type", "unsupported response content type %q", response.ContentType)
		}
		if mode == "csv" && baseType != "text/csv" {
			report.add(path+".response.content_type", "CSV responses require text/csv")
		}
		if mode != "csv" && mode != "empty" && baseType != "application/json" {
			report.add(path+".response.content_type", "JSON responses require application/json")
		}
	}
	if response.Status == 204 && mode != "empty" {
		report.add(path+".response.body", "204 responses must use the empty body mode")
	}
	if mode == "fixed" && len(response.Fixture) == 0 {
		report.add(path+".response.fixture", "fixed responses require a fixture")
	}
	if len(response.Schema) > 0 {
		validateSchema(report, path+".response.schema", response.Schema)
	}
	if len(response.Fixture) > 0 {
		schemaRaw := response.Schema
		if operation.CredentialField != "" {
			schemaRaw = allowInjectedField(schemaRaw, operation.CredentialField)
		}
		validateFixture(report, path+".response.fixture", response.Fixture, schemaRaw, application)
	}
	if mode == "csv" {
		if operation.Resource == "" {
			report.add(path+".resource", "CSV downloads require a resource")
		}
		if len(response.Columns) == 0 {
			report.add(path+".response.columns", "CSV downloads require columns")
		}
		if response.MaxRows < 0 || response.MaxRows > 5000 {
			report.add(path+".response.max_rows", "CSV max_rows must not exceed 5000")
		}
	}
}

func validateWorkflow(report *Report, path string, operation model.Operation, resources map[string]model.Resource) {
	if operation.Workflow == nil {
		if operation.Action == "action" {
			report.add(path+".workflow", "action operations require a workflow")
		}
		return
	}
	if operation.Action != "action" && operation.Action != "update" {
		report.add(path+".workflow", "workflows are only valid for action or update operations")
	}
	resource, resourceExists := resources[operation.Resource]
	if !resourceExists {
		return
	}
	if len(operation.Workflow.Require)+len(operation.Workflow.Set)+len(operation.Workflow.Create) > 16 {
		report.add(path+".workflow", "workflow contains too many finite operations")
	}
	for index, condition := range operation.Workflow.Require {
		item := fmt.Sprintf("%s.workflow.require[%d]", path, index)
		if !schemaHasProperty(resource.Schema, condition.Field) {
			report.add(item+".field", "condition field %q is not present in the resource schema", condition.Field)
		}
		if len(condition.In) == 0 {
			report.add(item+".in", "condition must allow at least one value")
		}
	}
	for index, assignment := range operation.Workflow.Set {
		item := fmt.Sprintf("%s.workflow.set[%d]", path, index)
		if !schemaHasProperty(resource.Schema, assignment.Field) {
			report.add(item+".field", "assignment field %q is not present in the resource schema", assignment.Field)
		}
		validateFieldValue(report, item, assignment)
	}
	if len(operation.Workflow.Create) > 4 {
		report.add(path+".workflow.create", "workflow may create at most four related records")
	}
	for index, create := range operation.Workflow.Create {
		item := fmt.Sprintf("%s.workflow.create[%d]", path, index)
		target, exists := resources[create.Resource]
		if !exists {
			report.add(item+".resource", "unknown related resource %q", create.Resource)
			continue
		}
		for field, value := range create.Values {
			if !schemaHasProperty(target.Schema, field) {
				report.add(item+".values", "field %q is not present in resource %s", field, target.ID)
			}
			validateFieldValue(report, item+".values."+field, value)
		}
	}
}

func validateFieldValue(report *Report, path string, value model.FieldValue) {
	switch value.From {
	case "", "literal":
		if value.Value == nil {
			report.add(path, "literal value is required")
		}
	case "body", "query", "path", "record":
	default:
		report.add(path+".from", "unsupported value source %q", value.From)
	}
}

func validateLookup(report *Report, path string, operation model.Operation, application model.ApplicationProfile) {
	if operation.Lookup == nil {
		report.add(path+".lookup", "lookup operations require a lookup policy")
		return
	}
	policy := operation.Lookup
	if policy.TargetField == "" {
		report.add(path+".lookup.target_field", "lookup target field is required")
	}
	switch policy.TargetFrom {
	case "", "body", "query", "path":
	default:
		report.add(path+".lookup.target_from", "lookup target source must be body, query, or path")
	}
	allowed := policy.AllowedHosts
	if len(allowed) == 0 {
		allowed = application.AllowedHosts
	}
	if len(allowed) == 0 {
		report.add(path+".lookup.allowed_hosts", "lookup requires at least one approved host")
	}
	if policy.DefaultStatus != 0 && (policy.DefaultStatus < 400 || policy.DefaultStatus > 499) {
		report.add(path+".lookup.default_status", "lookup default status must be a 4xx status")
	}
	if len(policy.Results) == 0 || len(policy.Results) > 32 {
		report.add(path+".lookup.results", "lookup requires between one and 32 results")
	}
	seen := map[string]bool{}
	for index, result := range policy.Results {
		item := fmt.Sprintf("%s.lookup.results[%d]", path, index)
		host := strings.ToLower(strings.TrimSuffix(result.Host, "."))
		if !validHost(host) || !containsFold(allowed, host) {
			report.add(item+".host", "result host %q must be an approved lookup host", result.Host)
		}
		if seen[host] {
			report.add(item+".host", "duplicate lookup result host %q", result.Host)
		}
		seen[host] = true
		if result.Status != 0 && (result.Status < 200 || result.Status > 299) {
			report.add(item+".status", "lookup result status must be successful")
		}
		validateFixture(report, item+".body", result.Body, result.Schema, application)
	}
}

func validateJobPolicy(report *Report, path string, resource model.Resource, application model.ApplicationProfile) {
	policy := resource.Job
	for name, value := range map[string]string{
		"status_field": policy.StatusField, "created_field": policy.CreatedField, "updated_field": policy.UpdatedField,
	} {
		if value != "" && !schemaHasProperty(resource.Schema, value) {
			report.add(path+"."+name, "field %q is not present in the resource schema", value)
		}
	}
	if policy.StatusField == "" || !schemaHasProperty(resource.Schema, policy.StatusField) {
		report.add(path+".status_field", "job status field is required")
	}
	if policy.InitialStatus == "" || policy.RunningStatus == "" || policy.CompletedStatus == "" {
		report.add(path, "initial, running, and completed statuses are required")
	}
	if statuses, ok := resourcePropertyEnum(resource.Schema, policy.StatusField); ok {
		for name, value := range map[string]string{"initial": policy.InitialStatus, "running": policy.RunningStatus, "completed": policy.CompletedStatus} {
			if value != "" && !containsStringValue(statuses, value) {
				report.add(path+"."+name+"_status", "status %q is not allowed by the job status field enum", value)
			}
		}
	}
	if policy.RunningAfter < 0 || policy.CompletedAfter <= policy.RunningAfter || policy.CompletedAfter > 30*60 {
		report.add(path+".completed_after_seconds", "job timing must be ordered and complete within 30 minutes")
	}
	if policy.MaxPerSession < 0 || policy.MaxPerSession > 4 {
		report.add(path+".max_per_session", "job limit must not exceed 4")
	}
	if policy.RetentionSeconds < 0 || policy.RetentionSeconds > 30*60 {
		report.add(path+".retention_seconds", "job retention must not exceed 30 minutes")
	}
	if policy.PollLimit < 0 || policy.PollLimit > 20 {
		report.add(path+".poll_limit", "job poll limit must not exceed 20")
	}
	if policy.RetryAfterSeconds < 0 || policy.RetryAfterSeconds > 60 {
		report.add(path+".retry_after_seconds", "job retry delay must not exceed 60 seconds")
	}
	_ = application
}

func resourcePropertyEnum(raw json.RawMessage, field string) ([]any, bool) {
	spec, err := jsonschema.Parse(raw)
	if err != nil {
		return nil, false
	}
	properties, _ := spec["properties"].(map[string]any)
	property, _ := properties[field].(map[string]any)
	values, ok := property["enum"].([]any)
	return values, ok
}

func containsStringValue(values []any, target string) bool {
	for _, value := range values {
		if fmt.Sprint(value) == target {
			return true
		}
	}
	return false
}

func validateReferences(value any, depth int, application model.ApplicationProfile) (string, bool) {
	if depth > 16 {
		return "", false
	}
	switch typed := value.(type) {
	case map[string]any:
		for _, child := range typed {
			if marker, ok := validateReferences(child, depth+1, application); ok {
				return marker, true
			}
		}
	case []any:
		for _, child := range typed {
			if marker, ok := validateReferences(child, depth+1, application); ok {
				return marker, true
			}
		}
	case string:
		if strings.Contains(typed, "://") {
			parsed, err := url.Parse(typed)
			if err != nil || parsed.Hostname() == "" || !containsFold(application.AllowedHosts, parsed.Hostname()) {
				return typed, true
			}
			return "", false
		}
		if strings.HasPrefix(typed, "//") {
			return typed, true
		}
		if at := strings.LastIndex(typed, "@"); at >= 0 && strings.Contains(typed[at+1:], ".") {
			domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(typed[at+1:]), "."))
			if !containsFold(application.DataDomains, domain) {
				return typed, true
			}
			return "", false
		}
		if placeholderMarker.MatchString(typed) {
			return typed, true
		}
	}
	return "", false
}

func validHost(value string) bool {
	value = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	return regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`).MatchString(value)
}

func placeholderDomain(value string) bool {
	value = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	for _, suffix := range []string{".invalid", ".test", ".example", ".example.com", ".example.net", ".example.org", ".example.internal", ".example.local"} {
		if strings.HasSuffix(value, suffix) {
			return true
		}
	}
	return value == "example.com" || value == "example.net" || value == "example.org" || value == "example.internal" || value == "example.local" || value == "localhost"
}

func containsFold(values []string, target string) bool {
	target = strings.ToLower(strings.TrimSuffix(target, "."))
	for _, value := range values {
		if strings.EqualFold(strings.TrimSuffix(value, "."), target) {
			return true
		}
	}
	return false
}

func requiresResource(action string) bool {
	switch action {
	case "fixed", "lookup":
		return false
	default:
		return true
	}
}

func requiresPathParameter(action string) bool {
	switch action {
	case "get", "update", "action", "delete":
		return true
	default:
		return false
	}
}

func templateHasParameter(template routes.Template) bool {
	for _, segment := range template {
		if segment.Parameter {
			return true
		}
	}
	return false
}

func inferredBodyMode(action string) string {
	switch action {
	case "list":
		return "collection"
	case "delete":
		return "empty"
	case "download":
		return "csv"
	case "fixed", "lookup":
		return "fixed"
	default:
		return "resource"
	}
}

func allowInjectedField(raw json.RawMessage, field string) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}
	var schema map[string]any
	if json.Unmarshal(raw, &schema) != nil {
		return raw
	}
	required, ok := schema["required"].([]any)
	if !ok {
		return raw
	}
	filtered := make([]any, 0, len(required))
	for _, value := range required {
		if fmt.Sprint(value) != field {
			filtered = append(filtered, value)
		}
	}
	schema["required"] = filtered
	encoded, err := json.Marshal(schema)
	if err != nil {
		return raw
	}
	return encoded
}

func genuineIndex(spec model.Spec) map[string]model.Operation {
	out := map[string]model.Operation{}
	for _, operation := range spec.Operations {
		template, err := routes.Parse(operation.Path)
		if err == nil {
			out[strings.ToUpper(operation.Method)+" "+template.String()] = operation
		}
	}
	return out
}

func genuineOperationsByID(spec model.Spec) map[string]model.Operation {
	out := map[string]model.Operation{}
	for _, operation := range spec.Operations {
		if operation.ID != "" {
			out[operation.ID] = operation
		}
	}
	return out
}

func validateContextualAnchor(report *Report, path string, operation model.Operation, anchors map[string]model.Operation) {
	anchorID := strings.TrimSpace(operation.AnchorOperationID)
	if anchorID == "" {
		return
	}
	if _, exists := anchors[anchorID]; !exists {
		report.add(path+".anchor_operation_id", "anchor operation %q does not exist in the OpenAPI contract", anchorID)
	}
}

func validateSchema(report *Report, path string, raw json.RawMessage) {
	if len(bytes.TrimSpace(raw)) == 0 {
		report.add(path, "schema is required")
		return
	}
	if len(raw) > 64<<10 {
		report.add(path, "schema exceeds 64 KiB")
		return
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil || schema == nil {
		report.add(path, "schema must be a JSON object")
		return
	}
	if err := unsafeJSON(schema, 0); err != nil {
		report.add(path, "%v", err)
	}
	for _, issue := range jsonschema.Unsupported(raw) {
		report.add(path, "%s", issue)
	}
	var walk func(any, int)
	walk = func(value any, depth int) {
		if depth > 16 {
			report.add(path, "schema exceeds nesting limit")
			return
		}
		switch typed := value.(type) {
		case map[string]any:
			if ref, ok := typed["$ref"]; ok {
				report.add(path, "plan schemas cannot contain $ref values (found %v)", ref)
			}
			for key, child := range typed {
				if key == "description" || key == "summary" {
					continue
				}
				walk(child, depth+1)
			}
		case []any:
			for _, child := range typed {
				walk(child, depth+1)
			}
		}
	}
	walk(schema, 0)
}

func validateRequestSensitiveFields(report *Report, path string, raw json.RawMessage) {
	spec, err := jsonschema.Parse(raw)
	if err != nil {
		return
	}
	validateSensitiveRequired(report, path, spec, 0)
}

func validateCredentialInjection(report *Report, path string, operation model.Operation) {
	var fixture map[string]any
	if operation.Response != nil && len(operation.Response.Fixture) > 0 {
		_ = json.Unmarshal(operation.Response.Fixture, &fixture)
	}
	if fixture == nil {
		report.add(path+".response.fixture", "credential injection requires a JSON object fixture")
	}
	if operation.Response == nil || len(operation.Response.Schema) == 0 {
		return
	}
	spec, err := jsonschema.Parse(operation.Response.Schema)
	if err != nil {
		return
	}
	kind, _ := spec["type"].(string)
	if kind != "" && kind != "object" {
		report.add(path+".response.schema", "credential injection requires an object response schema")
		return
	}
	properties, _ := spec["properties"].(map[string]any)
	_, declared := properties[operation.CredentialField]
	additional, hasAdditional := spec["additionalProperties"].(bool)
	if !declared && hasAdditional && !additional {
		report.add(path+".response.schema", "credential field %q is not allowed by the response schema", operation.CredentialField)
	}
}

func validateSensitiveRequired(report *Report, path string, spec map[string]any, depth int) {
	if depth > 16 {
		return
	}
	if required, ok := spec["required"].([]any); ok {
		for _, field := range required {
			name := fmt.Sprint(field)
			if jsonschema.SensitiveName(name) {
				report.add(path, "required field %q has a credential-like name and cannot be retained by shadow", name)
			}
		}
	}
	if properties, ok := spec["properties"].(map[string]any); ok {
		for _, child := range properties {
			if childSpec, ok := child.(map[string]any); ok {
				validateSensitiveRequired(report, path, childSpec, depth+1)
			}
		}
	}
	if child, ok := spec["items"].(map[string]any); ok {
		validateSensitiveRequired(report, path, child, depth+1)
	}
}

func validateFixture(report *Report, path string, raw json.RawMessage, schemaRaw json.RawMessage, application model.ApplicationProfile) {
	if len(bytes.TrimSpace(raw)) == 0 || len(raw) > 64<<10 {
		report.add(path, "fixture must be present and at most 64 KiB")
		return
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		report.add(path, "fixture is not valid JSON: %v", err)
		return
	}
	if err := unsafeJSON(value, 0); err != nil {
		report.add(path, "%v", err)
		return
	}
	if sensitive, ok := sensitiveJSON(value, 0); ok {
		report.add(path, "fixture contains sensitive field %q and cannot be stored safely", sensitive)
		return
	}
	if marker, ok := artificialJSON(value, 0); ok {
		report.addQuality(path, "fixture contains artificial label %q and should use plausible business data", marker)
	}
	if marker, ok := validateReferences(value, 0, application); ok {
		report.add(path, "fixture contains unapproved or placeholder reference %q", marker)
		return
	}
	if len(schemaRaw) > 0 {
		validateAgainstSchema(report, path, value, schemaRaw)
	}
}

func sensitiveJSON(value any, depth int) (string, bool) {
	if depth > 16 {
		return "", false
	}
	switch typed := value.(type) {
	case map[string]any:
		for name, child := range typed {
			if jsonschema.SensitiveName(name) {
				return name, true
			}
			if sensitive, ok := sensitiveJSON(child, depth+1); ok {
				return sensitive, true
			}
		}
	case []any:
		for _, child := range typed {
			if sensitive, ok := sensitiveJSON(child, depth+1); ok {
				return sensitive, true
			}
		}
	}
	return "", false
}

func artificialJSON(value any, depth int) (string, bool) {
	if depth > 16 {
		return "", false
	}
	switch typed := value.(type) {
	case map[string]any:
		for _, child := range typed {
			if marker, ok := artificialJSON(child, depth+1); ok {
				return marker, true
			}
		}
	case []any:
		for _, child := range typed {
			if marker, ok := artificialJSON(child, depth+1); ok {
				return marker, true
			}
		}
	case string:
		if containsClientMarker(typed) || fixtureMarker.MatchString(typed) {
			return typed, true
		}
	}
	return "", false
}

func unsafeJSON(value any, depth int) error {
	if depth > 16 {
		return fmt.Errorf("value exceeds nesting limit")
	}
	switch typed := value.(type) {
	case map[string]any:
		if len(typed) > 64 {
			return fmt.Errorf("object exceeds 64 properties")
		}
		for key, child := range typed {
			if len(key) > 80 {
				return fmt.Errorf("property name is too long")
			}
			if err := unsafeJSON(child, depth+1); err != nil {
				return err
			}
		}
	case []any:
		if len(typed) > 64 {
			return fmt.Errorf("array exceeds 64 entries")
		}
		for _, child := range typed {
			if err := unsafeJSON(child, depth+1); err != nil {
				return err
			}
		}
	case string:
		if len(typed) > 1024 {
			return fmt.Errorf("string exceeds 1024 characters")
		}
		for _, pattern := range unsafePatterns {
			if pattern.MatchString(typed) {
				return fmt.Errorf("value contains unsuitable or executable content")
			}
		}
		if strings.Contains(typed, "://") {
			parsed, err := url.Parse(typed)
			if err != nil || parsed.User != nil {
				return fmt.Errorf("value contains an invalid destination")
			}
		}
		if strings.HasPrefix(typed, "//") {
			return fmt.Errorf("value contains a protocol-relative external destination")
		}
	}
	return nil
}

func validateAgainstSchema(report *Report, path string, value any, raw json.RawMessage) {
	var schema map[string]any
	if json.Unmarshal(raw, &schema) != nil {
		return
	}
	if err := checkSchema(schema, value); err != nil {
		report.add(path, "%v", err)
	}
}

func checkSchema(schema map[string]any, value any) error {
	return jsonschema.ValidateMap(schema, value)
}

func schemaHasProperty(raw json.RawMessage, name string) bool {
	spec, err := jsonschema.Parse(raw)
	if err != nil {
		return false
	}
	properties, _ := spec["properties"].(map[string]any)
	_, exists := properties[name]
	return exists
}

func validateListPolicy(report *Report, path string, operation model.Operation, resources map[string]model.Resource) {
	if operation.List == nil {
		return
	}
	if operation.Action != "list" && operation.Action != "download" {
		report.add(path+".list", "list policy is only valid for list and download operations")
		return
	}
	resource := resources[operation.Resource]
	declaredQuery := map[string]bool{}
	for _, parameter := range operation.Parameters {
		if parameter.In == "query" {
			declaredQuery[parameter.Name] = true
		}
	}
	for _, field := range operation.List.Filters {
		if !schemaHasProperty(resource.Schema, field) {
			report.add(path+".list.filters", "filter field %q is not present in the resource schema", field)
		}
		if !declaredQuery[field] {
			report.add(path+".list.filters", "filter field %q must be declared as a query parameter", field)
		}
	}
	pagination := operation.List.Pagination
	if operation.List.GeneratedItems < 0 || operation.List.GeneratedItems > 10000 {
		report.add(path+".list.generated_items", "generated items must be between 0 and 10000")
	}
	if operation.List.GeneratedItems > 0 {
		if len(resource.Fixtures) == 0 {
			report.add(path+".list.generated_items", "generated items require at least one base fixture")
		}
		if pagination == nil && operation.Action != "download" {
			report.add(path+".list.pagination", "generated items require pagination")
		}
		for index, series := range operation.List.Series {
			item := fmt.Sprintf("%s.list.series[%d]", path, index)
			if !schemaHasProperty(resource.Schema, series.Field) {
				report.add(item+".field", "series field is not present in the resource schema")
			}
			if series.Step == 0 {
				report.add(item+".step", "series step must not be zero")
			}
		}
	}
	if pagination == nil {
		return
	}
	if pagination.DefaultLimit < 1 || pagination.MaxLimit < pagination.DefaultLimit || pagination.MaxLimit > 1000 {
		report.add(path+".list.pagination", "pagination limits are out of range")
	}
	declared := map[string]bool{}
	for _, parameter := range operation.Parameters {
		if parameter.In == "query" {
			declared[parameter.Name] = true
		}
	}
	required := []string{}
	switch pagination.Style {
	case "offset":
		required = []string{pagination.LimitParameter, pagination.OffsetParameter}
	case "page":
		required = []string{pagination.PageParameter, pagination.SizeParameter}
	case "cursor":
		required = []string{pagination.LimitParameter, pagination.CursorParameter}
	default:
		report.add(path+".list.pagination.style", "pagination style must be offset, page, or cursor")
		return
	}
	for _, name := range required {
		if name == "" || !declared[name] {
			report.add(path+".list.pagination", "pagination parameter %q must be declared as a query parameter", name)
		}
	}
	if pagination.Style == "cursor" && operation.Response != nil {
		_ = operation.Response
	}
}

func validateWeakness(report *Report, path string, operation model.Operation) {
	if operation.Weakness == "" {
		return
	}
	if operation.Kind != "decoy" {
		report.add(path+".weakness", "weakness profiles are only valid on extension operations")
		return
	}
	if len(operation.Security) > 0 {
		report.add(path+".weakness", "weakness profiles require public access without a security scheme")
	}
	switch operation.Weakness {
	case model.WeaknessFilterInjection:
		if operation.Action != "list" || operation.List == nil || len(operation.List.Filters) == 0 {
			report.add(path+".weakness", "filter_injection requires a list operation with a declared filter")
		}
	case model.WeaknessDirectObject:
		if operation.Action != "get" && operation.Action != "update" && operation.Action != "delete" {
			report.add(path+".weakness", "direct_object requires a get, update, or delete operation")
		}
	case model.WeaknessMassAssignment:
		if (operation.Action != "create" && operation.Action != "update") || len(operation.RequestSchema) == 0 {
			report.add(path+".weakness", "mass_assignment requires a create or update request body")
		}
	case model.WeaknessPrivilegedAction:
		if operation.Action != "action" || operation.Workflow == nil {
			report.add(path+".weakness", "privileged_action requires an action with a workflow")
		}
	case model.WeaknessBulkExport:
		if operation.Action != "download" || operation.Response == nil || operation.Response.Body != "csv" {
			report.add(path+".weakness", "bulk_export requires a CSV download operation")
		}
	default:
		report.add(path+".weakness", "unsupported weakness profile %q", operation.Weakness)
	}
}

func validateParameters(report *Report, path string, operation model.Operation) {
	declaredQuery := map[string]bool{}
	for index, parameter := range operation.Parameters {
		parameterPath := fmt.Sprintf("%s.parameters[%d]", path, index)
		if parameter.Name == "" {
			report.add(parameterPath+".name", "parameter name is required")
		}
		if parameter.In != "path" && parameter.In != "query" {
			report.add(parameterPath+".in", "parameter location %q is not supported by the shadow runtime", parameter.In)
		}
		if len(parameter.Schema) > 0 {
			validateSchema(report, parameterPath+".schema", parameter.Schema)
			if spec, err := jsonschema.Parse(parameter.Schema); err == nil {
				kind, _ := spec["type"].(string)
				if kind == "array" || kind == "object" {
					report.add(parameterPath+".schema", "parameter schemas must use a supported scalar type")
				}
			}
		}
		if parameter.In == "query" {
			declaredQuery[parameter.Name] = true
		}
	}
	supported := map[string]bool{}
	if operation.Action == "list" && operation.List != nil {
		for _, field := range operation.List.Filters {
			supported[field] = true
		}
		if pagination := operation.List.Pagination; pagination != nil {
			switch pagination.Style {
			case "offset":
				supported[pagination.LimitParameter] = true
				supported[pagination.OffsetParameter] = true
			case "page":
				supported[pagination.SizeParameter] = true
				supported[pagination.PageParameter] = true
			case "cursor":
				supported[pagination.LimitParameter] = true
				supported[pagination.CursorParameter] = true
			}
		}
	}
	if operation.Action == "lookup" && operation.Lookup != nil && operation.Lookup.TargetFrom == "query" {
		supported[operation.Lookup.TargetField] = true
	}
	for name := range declaredQuery {
		if !supported[name] {
			report.add(path+".parameters", "query parameter %q is not supported for action %q", name, operation.Action)
		}
	}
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

func validMethod(method string) bool {
	switch method {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		return true
	default:
		return false
	}
}

func validAction(action string) bool {
	switch action {
	case "fixed", "list", "get", "create", "update", "delete", "action", "lookup", "download":
		return true
	default:
		return false
	}
}
