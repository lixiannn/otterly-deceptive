package model

import "encoding/json"

const PlanVersion = "2"

const (
	WeaknessFilterInjection  = "filter_injection"
	WeaknessDirectObject     = "direct_object"
	WeaknessMassAssignment   = "mass_assignment"
	WeaknessPrivilegedAction = "privileged_action"
	WeaknessBulkExport       = "bulk_export"
)

type Plan struct {
	Version     string             `json:"version"`
	Summary     string             `json:"summary"`
	Complexity  string             `json:"complexity,omitempty"`
	Application ApplicationProfile `json:"application,omitempty"`
	Resources   []Resource         `json:"resources"`
	Operations  []Operation        `json:"operations"`
}

type ApplicationProfile struct {
	Locale       string               `json:"locale,omitempty"`
	Timezone     string               `json:"timezone,omitempty"`
	Currency     string               `json:"currency,omitempty"`
	DataDomains  []string             `json:"data_domains,omitempty"`
	AllowedHosts []string             `json:"allowed_hosts,omitempty"`
	Collection   CollectionConvention `json:"collection,omitempty"`
	Errors       ErrorConvention      `json:"errors,omitempty"`
}

type CollectionConvention struct {
	ItemsField      string `json:"items_field,omitempty"`
	TotalField      string `json:"total_field,omitempty"`
	PageField       string `json:"page_field,omitempty"`
	PageSizeField   string `json:"page_size_field,omitempty"`
	OffsetField     string `json:"offset_field,omitempty"`
	LimitField      string `json:"limit_field,omitempty"`
	HasMoreField    string `json:"has_more_field,omitempty"`
	NextCursorField string `json:"next_cursor_field,omitempty"`
	LinksField      string `json:"links_field,omitempty"`
}

type ErrorConvention struct {
	Style        string `json:"style,omitempty"`
	CodeField    string `json:"code_field,omitempty"`
	MessageField string `json:"message_field,omitempty"`
}

type Resource struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Plural        string            `json:"plural"`
	IDPrefix      string            `json:"id_prefix"`
	Schema        json.RawMessage   `json:"schema"`
	Fixtures      []json.RawMessage `json:"fixtures,omitempty"`
	Relationships []Relationship    `json:"relationships,omitempty"`
	Job           *JobPolicy        `json:"job,omitempty"`
}

type Relationship struct {
	Field      string `json:"field"`
	Resource   string `json:"resource"`
	Many       bool   `json:"many,omitempty"`
	OnDelete   string `json:"on_delete,omitempty"`
	OwnerField string `json:"owner_field,omitempty"`
}

type JobPolicy struct {
	StatusField       string `json:"status_field"`
	CreatedField      string `json:"created_field,omitempty"`
	UpdatedField      string `json:"updated_field,omitempty"`
	InitialStatus     string `json:"initial_status"`
	RunningStatus     string `json:"running_status"`
	CompletedStatus   string `json:"completed_status"`
	RunningAfter      int    `json:"running_after_seconds"`
	CompletedAfter    int    `json:"completed_after_seconds"`
	MaxPerSession     int    `json:"max_per_session,omitempty"`
	RetentionSeconds  int    `json:"retention_seconds,omitempty"`
	PollLimit         int    `json:"poll_limit,omitempty"`
	RetryAfterSeconds int    `json:"retry_after_seconds,omitempty"`
}

type Operation struct {
	ID                   string            `json:"id"`
	Kind                 string            `json:"kind"`
	Method               string            `json:"method"`
	Path                 string            `json:"path"`
	AnchorOperationID    string            `json:"anchor_operation_id,omitempty"`
	Tags                 []string          `json:"tags,omitempty"`
	Resource             string            `json:"resource,omitempty"`
	Action               string            `json:"action"`
	Weakness             string            `json:"weakness,omitempty"`
	FollowUps            []OperationLink   `json:"follow_ups,omitempty"`
	PublicOperationID    string            `json:"public_operation_id,omitempty"`
	PublicSummary        string            `json:"public_summary,omitempty"`
	Description          string            `json:"description,omitempty"`
	Rationale            string            `json:"rationale,omitempty"`
	RequestSchema        json.RawMessage   `json:"request_schema,omitempty"`
	RequestContentTypes  []string          `json:"request_content_types,omitempty"`
	Response             *ResponseContract `json:"response,omitempty"`
	ResponseContentTypes []string          `json:"response_content_types,omitempty"`
	CredentialField      string            `json:"credential_field,omitempty"`
	CredentialScheme     string            `json:"credential_scheme,omitempty"`
	CredentialPurpose    string            `json:"credential_purpose,omitempty"`
	Parameters           []Parameter       `json:"parameters,omitempty"`
	Security             []string          `json:"security,omitempty"`
	List                 *ListPolicy       `json:"list,omitempty"`
	Workflow             *Workflow         `json:"workflow,omitempty"`
	Lookup               *LookupPolicy     `json:"lookup,omitempty"`
}

type OperationLink struct {
	Relation    string `json:"relation"`
	OperationID string `json:"operation_id"`
}

type ResponseContract struct {
	Status      int             `json:"status,omitempty"`
	Body        string          `json:"body,omitempty"`
	ContentType string          `json:"content_type,omitempty"`
	Schema      json.RawMessage `json:"schema,omitempty"`
	Fixture     json.RawMessage `json:"fixture,omitempty"`
	Columns     []string        `json:"columns,omitempty"`
	MaxRows     int             `json:"max_rows,omitempty"`
}

type ListPolicy struct {
	Filters        []string      `json:"filters,omitempty"`
	Pagination     *Pagination   `json:"pagination,omitempty"`
	GeneratedItems int           `json:"generated_items,omitempty"`
	Series         []SeriesField `json:"series,omitempty"`
}

type SeriesField struct {
	Field string `json:"field"`
	Start int64  `json:"start"`
	Step  int64  `json:"step"`
}

type Pagination struct {
	Style           string `json:"style"`
	LimitParameter  string `json:"limit_parameter,omitempty"`
	OffsetParameter string `json:"offset_parameter,omitempty"`
	PageParameter   string `json:"page_parameter,omitempty"`
	SizeParameter   string `json:"size_parameter,omitempty"`
	CursorParameter string `json:"cursor_parameter,omitempty"`
	DefaultLimit    int    `json:"default_limit"`
	MaxLimit        int    `json:"max_limit"`
}

type Parameter struct {
	Name     string          `json:"name"`
	In       string          `json:"in"`
	Required bool            `json:"required"`
	Schema   json.RawMessage `json:"schema,omitempty"`
}

type Workflow struct {
	Require []Condition     `json:"require,omitempty"`
	Set     []FieldValue    `json:"set,omitempty"`
	Create  []RelatedCreate `json:"create,omitempty"`
}

type Condition struct {
	Field     string `json:"field"`
	In        []any  `json:"in"`
	OnMissing string `json:"on_missing,omitempty"`
}

type FieldValue struct {
	Field string `json:"field"`
	From  string `json:"from,omitempty"`
	Name  string `json:"name,omitempty"`
	Value any    `json:"value,omitempty"`
}

type RelatedCreate struct {
	Resource string                `json:"resource"`
	Values   map[string]FieldValue `json:"values"`
}

type LookupPolicy struct {
	TargetField   string       `json:"target_field"`
	TargetFrom    string       `json:"target_from,omitempty"`
	AllowedHosts  []string     `json:"allowed_hosts,omitempty"`
	Results       []LookupCase `json:"results"`
	DefaultStatus int          `json:"default_status,omitempty"`
}

type LookupCase struct {
	Host   string          `json:"host"`
	Status int             `json:"status,omitempty"`
	Schema json.RawMessage `json:"schema,omitempty"`
	Body   json.RawMessage `json:"body"`
}

type Spec struct {
	Title           string                    `json:"title"`
	Version         string                    `json:"version"`
	Description     string                    `json:"description,omitempty"`
	Tags            []Tag                     `json:"tags,omitempty"`
	SecuritySchemes map[string]SecurityScheme `json:"security_schemes,omitempty"`
	Operations      []Operation               `json:"operations"`
	Raw             map[string]any            `json:"-"`
	SourceSHA256    string                    `json:"source_sha256"`
}

type Tag struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

type SecurityScheme struct {
	Type         string `json:"type,omitempty"`
	Name         string `json:"name,omitempty"`
	In           string `json:"in,omitempty"`
	Scheme       string `json:"scheme,omitempty"`
	BearerFormat string `json:"bearer_format,omitempty"`
	Description  string `json:"description,omitempty"`
}

type Approval struct {
	Version         int    `json:"version"`
	PlanSHA256      string `json:"plan_sha256"`
	ConfigSHA256    string `json:"config_sha256"`
	DiscoverySHA256 string `json:"discovery_sha256"`
	OpenAPISHA256   string `json:"openapi_sha256"`
	ReviewedBy      string `json:"reviewed_by"`
	ApprovedAt      string `json:"approved_at"`
}

type Bundle struct {
	Plan      Plan
	Config    []byte
	Discovery []byte
	Approval  Approval
}
