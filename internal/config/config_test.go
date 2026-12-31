package config

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const validServiceConfig = `{
  "version": 2,
  "mode": "deceive",
  "origin": "http://127.0.0.1:9000",
  "session_key_env": "OD_SESSION_KEY",
  "canary_key_env": "OD_CANARY_KEY"
}`

func TestParseAppliesV2DefaultsAndRejectsLegacyFields(t *testing.T) {
	cfg, err := Parse([]byte(validServiceConfig))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if cfg.Listen != "127.0.0.1:8080" || cfg.SessionTTL.Duration != 24*time.Hour {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	defaultedMode := strings.Replace(validServiceConfig, `,
  "mode": "deceive"`, "", 1)
	modeCfg, err := Parse([]byte(defaultedMode))
	if err != nil {
		t.Fatalf("Parse() without mode error = %v", err)
	}
	if modeCfg.Mode != "deceive" {
		t.Fatalf("default mode = %q", modeCfg.Mode)
	}
	if !cfg.SessionCookiesEnabled() || cfg.SessionCookie != "sid" || cfg.ContainmentCookieEnabled || cfg.ContainmentCookie != "" {
		t.Fatalf("unexpected internal cookie defaults: %+v", cfg)
	}
	if !cfg.RequestInspection.InspectCredentials() {
		t.Fatal("body credential inspection is disabled by default")
	}
	if !cfg.Evidence.Session.Active(false) || !cfg.Evidence.IP.Active(false) || !cfg.Evidence.Canary.Active(false) {
		t.Fatalf("unexpected default correlation policy: %+v", cfg.Evidence)
	}
	if cfg.Planning.AnchorStrategy != "all" {
		t.Fatalf("default anchor strategy = %q", cfg.Planning.AnchorStrategy)
	}
	if _, err := Parse([]byte(validServiceConfig + ` {"extra":1}`)); err == nil {
		t.Fatal("Parse() accepted trailing JSON")
	}
	if _, err := Parse([]byte(strings.Replace(validServiceConfig, `"mode": "deceive"`, `"mode":"deceive","unknown":true`, 1))); err == nil {
		t.Fatal("Parse() accepted an unknown field")
	}
	legacy := strings.Replace(validServiceConfig, `"version": 2`, `"version": 1`, 1)
	if _, err := Parse([]byte(legacy)); err == nil || !strings.Contains(err.Error(), "unsupported config version 1") {
		t.Fatalf("legacy config error = %v", err)
	}
	removed := strings.Replace(validServiceConfig, `"mode": "deceive"`, `"mode":"deceive","containment":{"canary_request_to_shadow":true}`, 1)
	if _, err := Parse([]byte(removed)); err == nil {
		t.Fatal("Parse() accepted the removed canary routing option")
	}
}

func TestPlanningAnchorStrategyAndTrustedDomains(t *testing.T) {
	raw := strings.Replace(validServiceConfig, `"mode": "deceive"`, `"mode":"deceive","planning":{"anchor_strategy":"explicit","anchor_include_operation_ids":["getOrder"],"allowed_data_domains":["orders.lab.test"],"allowed_hosts":["lookup.orders.lab.test"],"locale":"en-GB"}`, 1)
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse() planning error = %v", err)
	}
	if cfg.Planning.AnchorStrategy != "explicit" || cfg.Planning.AllowedDataDomains[0] != "orders.lab.test" {
		t.Fatalf("planning configuration = %+v", cfg.Planning)
	}
	badStrategy := strings.Replace(raw, `"anchor_strategy":"explicit"`, `"anchor_strategy":"unknown"`, 1)
	if _, err := Parse([]byte(badStrategy)); err == nil {
		t.Fatal("Parse() accepted an unknown anchor strategy")
	}
	badDomain := strings.Replace(raw, `"orders.lab.test"`, `"not a host"`, 1)
	if _, err := Parse([]byte(badDomain)); err == nil {
		t.Fatal("Parse() accepted an invalid trusted domain")
	}
}

func TestDeploymentSpecificCookieNamesAndDependencies(t *testing.T) {
	raw := strings.Replace(validServiceConfig, `"canary_key_env": "OD_CANARY_KEY"`, `"canary_key_env": "OD_CANARY_KEY",
  "session_cookie_enabled": true,
  "session_cookie": "orders_session",
  "containment_cookie_enabled": true,
  "containment_cookie": "orders_containment"`, 1)
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse() rejected deployment-specific cookie names: %v", err)
	}
	if cfg.SessionCookie != "orders_session" || cfg.ContainmentCookie != "orders_containment" {
		t.Fatalf("custom cookie names were not retained: %+v", cfg)
	}

	missingName := cfg
	missingName.SessionCookie = ""
	if err := missingName.Validate(); err == nil {
		t.Fatal("enabled session cookie without a name was accepted")
	}
	persistentWithoutCookie := mustConfig(t, validServiceConfig)
	persistentWithoutCookie.Containment.Persistent = true
	if err := persistentWithoutCookie.Validate(); err == nil {
		t.Fatal("persistent containment without containment cookies was accepted")
	}
}

func TestSessionCookiesCanBeExplicitlyDisabled(t *testing.T) {
	raw := strings.Replace(validServiceConfig, `"mode": "deceive"`, `"mode":"deceive","session_cookie_enabled":false`, 1)
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SessionCookiesEnabled() {
		t.Fatal("session cookies remained enabled")
	}
}

func TestDecoyCoverageDefaultAndFreeFormRange(t *testing.T) {
	cfg, err := Parse([]byte(validServiceConfig))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DecoyCoverage() != 25 || cfg.DecoyCoveragePercent == nil {
		t.Fatalf("default decoy coverage = %d, want 25", cfg.DecoyCoverage())
	}
	for _, value := range []int{0, 1, 37, 100} {
		raw := strings.Replace(validServiceConfig, `"mode": "deceive"`, fmt.Sprintf(`"mode":"deceive","decoy_coverage_percent":%d`, value), 1)
		parsed, err := Parse([]byte(raw))
		if err != nil || parsed.DecoyCoverage() != value {
			t.Fatalf("coverage %d: parsed=%d err=%v", value, parsed.DecoyCoverage(), err)
		}
	}
	for _, value := range []int{-1, 101} {
		raw := strings.Replace(validServiceConfig, `"mode": "deceive"`, fmt.Sprintf(`"mode":"deceive","decoy_coverage_percent":%d`, value), 1)
		if _, err := Parse([]byte(raw)); err == nil {
			t.Fatalf("accepted out-of-range coverage %d", value)
		}
	}
}

func TestDashboardTelemetrySourceDerivesAndValidatesPaths(t *testing.T) {
	raw := strings.Replace(validServiceConfig, `"mode": "deceive"`, `"mode":"deceive","telemetry":{"dashboard_source":"dvwa"}`, 1)
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse() dashboard telemetry error = %v", err)
	}
	if cfg.Telemetry.AuditPath != "/var/log/otterly/dvwa/audit.jsonl" || cfg.Telemetry.AlertPath != "/var/log/otterly/dvwa/alerts.jsonl" {
		t.Fatalf("derived telemetry paths = %+v", cfg.Telemetry)
	}

	invalidSource := strings.Replace(raw, `"dashboard_source":"dvwa"`, `"dashboard_source":"../dvwa"`, 1)
	if _, err := Parse([]byte(invalidSource)); err == nil {
		t.Fatal("Parse() accepted a dashboard source containing path traversal")
	}

	mismatched := strings.Replace(raw, `"dashboard_source":"dvwa"`, `"dashboard_source":"dvwa","audit_path":"/var/log/otterly/other/audit.jsonl","alert_path":"/var/log/otterly/dvwa/alerts.jsonl"`, 1)
	if _, err := Parse([]byte(mismatched)); err == nil {
		t.Fatal("Parse() accepted telemetry paths that do not match the dashboard source")
	}
}

func mustConfig(t *testing.T, raw string) Service {
	t.Helper()
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestConfigValidation(t *testing.T) {
	cases := map[string]func(*Service){
		"same key env": func(c *Service) { c.CanaryKeyEnv = c.SessionKeyEnv },
		"bad proxy":    func(c *Service) { c.TrustedUpstreamProxies = []string{"not-a-cidr"} },
		"same logs": func(c *Service) {
			c.Telemetry.AuditPath = "events.jsonl"
			c.Telemetry.AlertPath = "events.jsonl"
		},
		"audit webhook": func(c *Service) {
			c.Webhook.Enabled = true
			c.Webhook.URL = "https://alerts.internal/hook"
			c.Webhook.MinSeverity = "audit"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := Parse([]byte(validServiceConfig))
			if err != nil {
				t.Fatal(err)
			}
			mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate() succeeded, want error")
			}
		})
	}
}

func TestSeverityIsCaseInsensitive(t *testing.T) {
	value, ok := ParseSeverity(" MeDiUm ")
	if !ok || value != 2 || SeverityName(value) != "medium" {
		t.Fatalf("ParseSeverity() = %d, %v", value, ok)
	}
}
