package config

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"
)

type Duration struct{ time.Duration }

func (d *Duration) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return fmt.Errorf("duration must be a string: %w", err)
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return err
	}
	d.Duration = parsed
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

type Service struct {
	Version                  int               `json:"version"`
	Mode                     string            `json:"mode"`
	Listen                   string            `json:"listen"`
	ControlListen            string            `json:"control_listen"`
	Origin                   string            `json:"origin"`
	PreserveClientHost       bool              `json:"preserve_client_host"`
	TrustedUpstreamProxies   []string          `json:"trusted_upstream_proxies,omitempty"`
	SessionKeyEnv            string            `json:"session_key_env"`
	CanaryKeyEnv             string            `json:"canary_key_env"`
	SessionCookieEnabled     *bool             `json:"session_cookie_enabled,omitempty"`
	SessionCookie            string            `json:"session_cookie,omitempty"`
	ContainmentCookieEnabled bool              `json:"containment_cookie_enabled"`
	ContainmentCookie        string            `json:"containment_cookie,omitempty"`
	SessionTTL               Duration          `json:"session_ttl"`
	CookieSecure             bool              `json:"cookie_secure"`
	InspectionLimit          int64             `json:"inspection_limit_bytes"`
	RequestInspection        RequestInspection `json:"request_inspection"`
	Discovery                Discovery         `json:"discovery"`
	Evidence                 Evidence          `json:"evidence"`
	Alerts                   Alerts            `json:"alerts"`
	Webhook                  Webhook           `json:"webhook"`
	Containment              Containment       `json:"containment"`
	Telemetry                Telemetry         `json:"telemetry"`
	SyntheticAuth            SyntheticAuth     `json:"synthetic_auth"`
	Credentials              Credentials       `json:"credentials"`
	ShadowMaxRecords         int               `json:"shadow_max_records"`
	EvidenceMaxSessions      int               `json:"evidence_max_sessions"`
	DecoyCoveragePercent     *int              `json:"decoy_coverage_percent"`
	Planning                 Planning          `json:"planning,omitempty"`
}

type Planning struct {
	AnchorStrategy            string   `json:"anchor_strategy,omitempty"`
	AnchorIncludeOperationIDs []string `json:"anchor_include_operation_ids,omitempty"`
	AnchorExcludeOperationIDs []string `json:"anchor_exclude_operation_ids,omitempty"`
	AllowedDataDomains        []string `json:"allowed_data_domains,omitempty"`
	AllowedHosts              []string `json:"allowed_hosts,omitempty"`
	Locale                    string   `json:"locale,omitempty"`
	Timezone                  string   `json:"timezone,omitempty"`
	Currency                  string   `json:"currency,omitempty"`
}

type RequestInspection struct {
	BodyCredentials *bool `json:"body_credentials,omitempty"`
}

func (r RequestInspection) InspectCredentials() bool {
	return r.BodyCredentials == nil || *r.BodyCredentials
}

func (c Service) SessionCookiesEnabled() bool {
	return c.SessionCookieEnabled == nil || *c.SessionCookieEnabled
}

func (c Service) DecoyCoverage() int {
	if c.DecoyCoveragePercent == nil {
		return 25
	}
	return *c.DecoyCoveragePercent
}

type Discovery struct {
	Enabled bool   `json:"enabled"`
	Path    string `json:"path"`
}

type Evidence struct {
	Window  Duration          `json:"window"`
	Dedupe  Duration          `json:"dedupe_window"`
	Session CorrelationPolicy `json:"session"`
	Canary  CorrelationPolicy `json:"canary"`
	IP      CorrelationPolicy `json:"ip"`
}

type CorrelationPolicy struct {
	Enabled        *bool `json:"enabled,omitempty"`
	LowTotal       int   `json:"low_total"`
	MediumDistinct int   `json:"medium_distinct"`
	HighDistinct   int   `json:"high_distinct"`
}

func (p CorrelationPolicy) Active(defaultValue bool) bool {
	if p.Enabled == nil {
		return defaultValue
	}
	return *p.Enabled
}

type Alerts struct {
	Cooldown Duration `json:"cooldown"`
}

type Containment struct {
	Persistent  bool     `json:"persistent"`
	TTL         Duration `json:"ttl"`
	AbsoluteTTL Duration `json:"absolute_ttl"`
}

type Telemetry struct {
	AuditPath       string `json:"audit_path"`
	AlertPath       string `json:"alert_path"`
	DashboardSource string `json:"dashboard_source,omitempty"`
}

type Webhook struct {
	Enabled              bool     `json:"enabled"`
	URL                  string   `json:"url"`
	MinSeverity          string   `json:"min_severity"`
	Timeout              Duration `json:"timeout"`
	MaxAttempts          int      `json:"max_attempts"`
	QueueCapacity        int      `json:"queue_capacity"`
	AuthHeaderEnv        string   `json:"auth_header_env,omitempty"`
	AuthHeaderName       string   `json:"auth_header_name,omitempty"`
	IncludeClientAddress bool     `json:"include_client_address"`
}

type Credentials struct {
	RegistryMaxEntries int      `json:"registry_max_entries"`
	CanaryTTL          Duration `json:"canary_ttl"`
}

type SyntheticAuth struct {
	Enabled bool                           `json:"enabled"`
	Schemes map[string]SyntheticAuthScheme `json:"schemes,omitempty"`
}

type SyntheticAuthScheme struct {
	Type   string `json:"type"`
	In     string `json:"in,omitempty"`
	Name   string `json:"name,omitempty"`
	Prefix string `json:"prefix,omitempty"`
}

func Parse(data []byte) (Service, error) {
	var cfg Service
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return Service{}, fmt.Errorf("decode service config: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return Service{}, fmt.Errorf("service config contains trailing data")
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return Service{}, err
	}
	return cfg, nil
}

func (c *Service) applyDefaults() {
	if c.Version == 0 {
		c.Version = 2
	}
	if c.Mode == "" {
		c.Mode = "deceive"
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8080"
	}
	if c.ControlListen == "" {
		c.ControlListen = "127.0.0.1:9090"
	}
	if c.SessionTTL.Duration == 0 {
		c.SessionTTL.Duration = 24 * time.Hour
	}
	if c.InspectionLimit == 0 {
		c.InspectionLimit = 1 << 20
	}
	if c.SessionCookieEnabled == nil {
		enabled := true
		c.SessionCookieEnabled = &enabled
	}
	if c.SessionCookiesEnabled() && c.SessionCookie == "" {
		c.SessionCookie = "sid"
	}
	if c.ShadowMaxRecords == 0 {
		c.ShadowMaxRecords = 100
	}
	if c.EvidenceMaxSessions == 0 {
		c.EvidenceMaxSessions = 4096
	}
	if c.DecoyCoveragePercent == nil {
		coverage := 25
		c.DecoyCoveragePercent = &coverage
	}
	if c.Planning.AnchorStrategy == "" {
		c.Planning.AnchorStrategy = "all"
	}
	if c.Credentials.RegistryMaxEntries == 0 {
		c.Credentials.RegistryMaxEntries = 8192
	}
	if c.Credentials.CanaryTTL.Duration == 0 {
		c.Credentials.CanaryTTL.Duration = 24 * time.Hour
	}
	if c.Evidence.Window.Duration == 0 {
		c.Evidence.Window.Duration = 10 * time.Minute
	}
	if c.Evidence.Dedupe.Duration == 0 {
		c.Evidence.Dedupe.Duration = time.Minute
	}
	if c.Evidence.Session.Enabled == nil {
		enabled := true
		c.Evidence.Session.Enabled = &enabled
	}
	if c.Evidence.Canary.Enabled == nil {
		enabled := true
		c.Evidence.Canary.Enabled = &enabled
	}
	if c.Evidence.IP.Enabled == nil {
		enabled := true
		c.Evidence.IP.Enabled = &enabled
	}
	if c.Evidence.Session.LowTotal == 0 {
		c.Evidence.Session.LowTotal = 2
	}
	if c.Evidence.Session.MediumDistinct == 0 {
		c.Evidence.Session.MediumDistinct = 2
	}
	if c.Evidence.Session.HighDistinct == 0 {
		c.Evidence.Session.HighDistinct = 3
	}
	if c.Evidence.Canary.LowTotal == 0 {
		c.Evidence.Canary.LowTotal = 2
	}
	if c.Evidence.Canary.MediumDistinct == 0 {
		c.Evidence.Canary.MediumDistinct = 2
	}
	if c.Evidence.Canary.HighDistinct == 0 {
		c.Evidence.Canary.HighDistinct = 3
	}
	if c.Evidence.IP.LowTotal == 0 {
		c.Evidence.IP.LowTotal = 2
	}
	if c.Evidence.IP.MediumDistinct == 0 {
		c.Evidence.IP.MediumDistinct = 2
	}
	if c.Evidence.IP.HighDistinct == 0 {
		c.Evidence.IP.HighDistinct = 3
	}
	if c.Alerts.Cooldown.Duration == 0 {
		c.Alerts.Cooldown.Duration = 5 * time.Minute
	}
	if c.Webhook.MinSeverity == "" {
		c.Webhook.MinSeverity = "medium"
	}
	if c.Webhook.Timeout.Duration == 0 {
		c.Webhook.Timeout.Duration = 5 * time.Second
	}
	if c.Webhook.MaxAttempts == 0 {
		c.Webhook.MaxAttempts = 3
	}
	if c.Webhook.QueueCapacity == 0 {
		c.Webhook.QueueCapacity = 128
	}
	if c.Containment.TTL.Duration == 0 {
		c.Containment.TTL.Duration = 15 * time.Minute
	}
	if c.Containment.AbsoluteTTL.Duration == 0 {
		c.Containment.AbsoluteTTL.Duration = 2 * time.Hour
	}
	if source := c.Telemetry.DashboardSource; validTelemetrySource(source) {
		if c.Telemetry.AuditPath == "" {
			c.Telemetry.AuditPath = dashboardTelemetryPath(source, "audit.jsonl")
		}
		if c.Telemetry.AlertPath == "" {
			c.Telemetry.AlertPath = dashboardTelemetryPath(source, "alerts.jsonl")
		}
	}
}

func (c Service) Validate() error {
	if c.Version != 2 {
		return fmt.Errorf("unsupported config version %d", c.Version)
	}
	if c.Mode != "observe" && c.Mode != "deceive" {
		return fmt.Errorf("mode must be observe or deceive")
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("invalid listen address: %w", err)
	}
	if _, _, err := net.SplitHostPort(c.ControlListen); err != nil {
		return fmt.Errorf("invalid control listen address: %w", err)
	}
	if c.Listen == c.ControlListen {
		return fmt.Errorf("proxy and control listeners must differ")
	}
	origin, err := url.Parse(c.Origin)
	if err != nil || !origin.IsAbs() || origin.Host == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || (origin.Scheme != "http" && origin.Scheme != "https") {
		return fmt.Errorf("origin must be an absolute http or https URL without user info")
	}
	if c.SessionKeyEnv == "" || c.CanaryKeyEnv == "" {
		return fmt.Errorf("signing key environment names are required")
	}
	if c.SessionKeyEnv == c.CanaryKeyEnv {
		return fmt.Errorf("session and canary signing key environment names must differ")
	}
	if c.SessionCookiesEnabled() && c.SessionCookie == "" {
		return fmt.Errorf("session_cookie is required when session cookies are enabled")
	}
	if c.ContainmentCookieEnabled && c.ContainmentCookie == "" {
		return fmt.Errorf("containment_cookie is required when containment cookies are enabled")
	}
	if c.SessionCookiesEnabled() && c.ContainmentCookieEnabled && c.SessionCookie == c.ContainmentCookie {
		return fmt.Errorf("enabled internal cookie names must be distinct")
	}
	if c.SessionTTL.Duration < time.Minute || c.SessionTTL.Duration > 30*24*time.Hour {
		return fmt.Errorf("session_ttl is out of range")
	}
	if c.InspectionLimit < 1024 || c.InspectionLimit > 16<<20 {
		return fmt.Errorf("inspection limit must be between 1 KiB and 16 MiB")
	}
	if c.Credentials.RegistryMaxEntries < 1 || c.Credentials.RegistryMaxEntries > 1000000 {
		return fmt.Errorf("credential registry capacity is out of range")
	}
	if c.Credentials.CanaryTTL.Duration < time.Minute || c.Credentials.CanaryTTL.Duration > 30*24*time.Hour {
		return fmt.Errorf("canary TTL is out of range")
	}
	if c.ShadowMaxRecords < 1 || c.ShadowMaxRecords > 1000 {
		return fmt.Errorf("shadow_max_records is out of range")
	}
	if c.EvidenceMaxSessions < 1 || c.EvidenceMaxSessions > 100000 {
		return fmt.Errorf("evidence_max_sessions is out of range")
	}
	if c.DecoyCoverage() < 0 || c.DecoyCoverage() > 100 {
		return fmt.Errorf("decoy_coverage_percent must be between 0 and 100")
	}
	switch c.Planning.AnchorStrategy {
	case "json_first", "all", "explicit":
	default:
		return fmt.Errorf("planning.anchor_strategy must be json_first, all, or explicit")
	}
	for _, domain := range append(append([]string(nil), c.Planning.AllowedDataDomains...), c.Planning.AllowedHosts...) {
		if !validPlanningHost(domain) {
			return fmt.Errorf("invalid planning allowed host %q", domain)
		}
	}
	if c.Planning.Locale != "" && !validLocale(c.Planning.Locale) {
		return fmt.Errorf("planning.locale must use a form such as en-GB")
	}
	if c.Planning.Timezone != "" && !validTimezone(c.Planning.Timezone) {
		return fmt.Errorf("planning.timezone is invalid")
	}
	if c.Planning.Currency != "" && (len(c.Planning.Currency) != 3 || strings.ToUpper(c.Planning.Currency) != c.Planning.Currency) {
		return fmt.Errorf("planning.currency must be a three-letter code")
	}
	if c.Evidence.Window.Duration <= 0 || c.Evidence.Window.Duration > 24*time.Hour {
		return fmt.Errorf("invalid evidence window")
	}
	if c.Evidence.Dedupe.Duration <= 0 || c.Evidence.Dedupe.Duration > c.Evidence.Window.Duration {
		return fmt.Errorf("invalid dedupe window")
	}
	for name, policy := range map[string]CorrelationPolicy{"session": c.Evidence.Session, "canary": c.Evidence.Canary, "ip": c.Evidence.IP} {
		if policy.LowTotal < 1 || policy.MediumDistinct < 1 || policy.HighDistinct < 1 || policy.LowTotal > 10000 || policy.MediumDistinct > 10000 || policy.HighDistinct > 10000 {
			return fmt.Errorf("invalid %s correlation thresholds", name)
		}
	}
	if c.Alerts.Cooldown.Duration < 0 || c.Alerts.Cooldown.Duration > 24*time.Hour {
		return fmt.Errorf("invalid alert cooldown")
	}
	if c.Webhook.Enabled {
		if minimum, ok := ParseSeverity(strings.TrimSpace(c.Webhook.MinSeverity)); !ok || minimum == 0 {
			return fmt.Errorf("invalid minimum webhook severity")
		}
		if parsed, err := url.Parse(c.Webhook.URL); err != nil || !parsed.IsAbs() || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.User != nil {
			return fmt.Errorf("webhook URL must be an absolute http or https URL without user info")
		}
		if c.Webhook.MaxAttempts < 1 || c.Webhook.MaxAttempts > 10 || c.Webhook.QueueCapacity < 1 || c.Webhook.QueueCapacity > 10000 {
			return fmt.Errorf("invalid webhook retry or queue settings")
		}
		if c.Webhook.Timeout.Duration <= 0 || c.Webhook.Timeout.Duration > 2*time.Minute {
			return fmt.Errorf("invalid webhook timeout")
		}
		if c.Webhook.AuthHeaderName != "" && !validHeaderName(c.Webhook.AuthHeaderName) {
			return fmt.Errorf("invalid webhook auth header name")
		}
	}
	if c.Discovery.Enabled && (c.Discovery.Path == "" || c.Discovery.Path[0] != '/') {
		return fmt.Errorf("enabled discovery requires an absolute path")
	}
	if c.Containment.Persistent && (c.Containment.TTL.Duration <= 0 || c.Containment.AbsoluteTTL.Duration < c.Containment.TTL.Duration) {
		return fmt.Errorf("invalid containment lifetimes")
	}
	if c.Containment.Persistent && !c.ContainmentCookieEnabled {
		return fmt.Errorf("persistent containment requires containment_cookie_enabled")
	}
	for name, scheme := range c.SyntheticAuth.Schemes {
		if name == "" {
			return fmt.Errorf("synthetic authentication scheme name is required")
		}
		switch scheme.Type {
		case "bearer":
			if scheme.In != "" && scheme.In != "header" {
				return fmt.Errorf("synthetic bearer scheme %q must use a header", name)
			}
			if scheme.Name == "" {
				return fmt.Errorf("synthetic bearer scheme %q requires a header name", name)
			}
		case "api_key":
			if scheme.In != "header" && scheme.In != "query" && scheme.In != "cookie" {
				return fmt.Errorf("synthetic API key scheme %q requires header, query, or cookie location", name)
			}
			if scheme.Name == "" {
				return fmt.Errorf("synthetic API key scheme %q requires a name", name)
			}
		default:
			return fmt.Errorf("unsupported synthetic authentication scheme type %q", scheme.Type)
		}
		if !validHeaderName(scheme.Name) && (scheme.In == "header" || scheme.Type == "bearer") {
			return fmt.Errorf("invalid header name for synthetic authentication scheme %q", name)
		}
	}
	if c.SyntheticAuth.Enabled && len(c.SyntheticAuth.Schemes) == 0 {
		return fmt.Errorf("synthetic authentication is enabled without any schemes")
	}
	for _, cidr := range c.TrustedUpstreamProxies {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("invalid trusted proxy CIDR %q", cidr)
		}
	}
	if c.Telemetry.AuditPath != "" && c.Telemetry.AuditPath == c.Telemetry.AlertPath {
		return fmt.Errorf("audit and alert telemetry paths must differ")
	}
	if source := c.Telemetry.DashboardSource; source != "" {
		if !validTelemetrySource(source) {
			return fmt.Errorf("telemetry.dashboard_source must be a single path segment containing letters, digits, dots, underscores, or hyphens")
		}
		expectedAudit := dashboardTelemetryPath(source, "audit.jsonl")
		expectedAlert := dashboardTelemetryPath(source, "alerts.jsonl")
		if c.Telemetry.AuditPath != expectedAudit || c.Telemetry.AlertPath != expectedAlert {
			return fmt.Errorf("dashboard telemetry source %q requires audit_path %q and alert_path %q", source, expectedAudit, expectedAlert)
		}
	}
	return nil
}

func validTelemetrySource(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for index, character := range value {
		isLetter := character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z'
		isDigit := character >= '0' && character <= '9'
		isSeparator := index > 0 && (character == '.' || character == '_' || character == '-')
		if !isLetter && !isDigit && !isSeparator {
			return false
		}
	}
	return true
}

func dashboardTelemetryPath(source, filename string) string {
	return "/var/log/otterly/" + source + "/" + filename
}

func validHeaderName(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if character <= 32 || character >= 127 || character == ':' {
			return false
		}
	}
	return true
}

func validPlanningHost(value string) bool {
	value = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	if value == "" {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if !(character >= 'a' && character <= 'z') && !(character >= '0' && character <= '9') {
				return false
			}
		}
	}
	return strings.Contains(value, ".")
}

func validLocale(value string) bool {
	parts := strings.Split(value, "-")
	if len(parts) < 1 || len(parts) > 2 || len(parts[0]) < 2 || len(parts[0]) > 3 {
		return false
	}
	for _, character := range parts[0] {
		if character < 'a' || character > 'z' {
			return false
		}
	}
	return len(parts) == 1 || len(parts[1]) == 2
}

func validTimezone(value string) bool {
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character == '_' || character == '/' || character == '+' || character == '-' {
			continue
		}
		return false
	}
	return value != ""
}

func ParseSeverity(value string) (int, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "audit":
		return 0, true
	case "low":
		return 1, true
	case "medium":
		return 2, true
	case "high":
		return 3, true
	case "critical":
		return 4, true
	default:
		return 0, false
	}
}

func SeverityName(value int) string {
	switch value {
	case 0:
		return "audit"
	case 1:
		return "low"
	case 2:
		return "medium"
	case 3:
		return "high"
	default:
		return "critical"
	}
}
