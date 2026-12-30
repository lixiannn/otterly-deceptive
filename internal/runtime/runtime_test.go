package runtime

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/config"
	"github.com/lixiannn/otterly-deceptive/internal/evidence"
	"github.com/lixiannn/otterly-deceptive/internal/model"
	"github.com/lixiannn/otterly-deceptive/internal/routes"
	"github.com/lixiannn/otterly-deceptive/internal/telemetry"
)

var (
	testSessionKey = []byte("0123456789abcdef0123456789abcdef")
	testCanaryKey  = []byte("fedcba9876543210fedcba9876543210")
	testNow        = time.Unix(1_800_000_000, 0).UTC()
)

type harnessOptions struct {
	mode                   string
	plan                   model.Plan
	persistent             bool
	disableSessionCookies  bool
	sessionEvidence        bool
	ipEvidence             bool
	disableCanaryEvidence  bool
	disableBodyCredentials bool
	syntheticAuth          bool
	includeClientIP        bool
	trustedProxies         []string
	canaryTTL              string
	audit                  bool
	alerts                 bool
	discovery              bool
	discoveryPath          string
}

type harness struct {
	runtime     *Runtime
	proxy       *httptest.Server
	origin      *httptest.Server
	originCalls atomic.Int64
	auditPath   string
	alertPath   string
}

func runtimePlan() model.Plan {
	return model.Plan{
		Version: model.PlanVersion, Complexity: "workflow", Summary: "Northstar order operations",
		Application: model.ApplicationProfile{
			Locale: "en-GB", Timezone: "Europe/London", Currency: "GBP",
			DataDomains: []string{"northstar.acme.internal"}, AllowedHosts: []string{"metadata.northstar.acme.internal"},
			Collection: model.CollectionConvention{ItemsField: "items", TotalField: "total", HasMoreField: "has_more"},
			Errors:     model.ErrorConvention{Style: "nested"},
		},
		Resources: []model.Resource{{
			ID: "orders", Name: "Order", Plural: "Orders", IDPrefix: "ord_",
			Schema:   json.RawMessage(`{"type":"object","required":["id","status","amount"],"additionalProperties":false,"properties":{"id":{"type":"string"},"status":{"type":"string","enum":["queued","ready","dispatched"]},"amount":{"type":"integer","minimum":0}}}`),
			Fixtures: []json.RawMessage{json.RawMessage(`{"id":"ord_94a1","status":"queued","amount":4100}`), json.RawMessage(`{"id":"ord_94a2","status":"ready","amount":5200}`)},
		}},
		Operations: []model.Operation{
			{ID: "orders_shadow_get", Kind: "genuine_shadow", Method: "GET", Path: "/orders/{orderId}", Resource: "orders", Action: "get", Parameters: []model.Parameter{{Name: "orderId", In: "path", Required: true, Schema: json.RawMessage(`{"type":"string"}`)}}},
			{ID: "orders_shadow_create", Kind: "genuine_shadow", Method: "POST", Path: "/orders", Resource: "orders", Action: "create"},
			{ID: "orders_reconciliation", Kind: "decoy", Method: "GET", Path: "/internal/reconciliation", Resource: "orders", Action: "list", PublicSummary: "List reconciliation batches", Description: "List reconciliation batches", Rationale: "Related order operations"},
			{ID: "orders_export", Kind: "decoy", Method: "GET", Path: "/internal/orders/export", Resource: "orders", Action: "list", PublicSummary: "Export order batches", Description: "Export order batches", Rationale: "Related order operations"},
			{
				ID: "orders_session_token", Kind: "decoy", Method: "GET", Path: "/internal/session-token", Action: "fixed", CredentialField: "access_token", CredentialPurpose: "lure",
				Response: &model.ResponseContract{Body: "fixed", Schema: json.RawMessage(`{"type":"object","required":["access_token","scope"],"additionalProperties":false,"properties":{"access_token":{"type":"string"},"scope":{"type":"string"}}}`), Fixture: json.RawMessage(`{"scope":"orders:read"}`)},
			},
		},
	}
}

func runtimeDiscovery() []byte {
	return []byte(`{
  "openapi":"3.0.0",
  "paths":{
    "/index.php":{"get":{}},
    "/vulnerabilities/api/index.php":{"get":{}},
    "/orders":{"post":{}},
    "/orders/{orderId}":{"get":{}},
    "/internal/reconciliation":{"get":{}}
  }
}`)
}

func newHarness(t *testing.T, options harnessOptions) *harness {
	t.Helper()
	if options.mode == "" {
		options.mode = "deceive"
	}
	if options.plan.Version == "" {
		options.plan = runtimePlan()
	}
	h := &harness{}
	if options.audit {
		h.auditPath = filepath.Join(t.TempDir(), "audit.jsonl")
	}
	if options.alerts {
		h.alertPath = filepath.Join(t.TempDir(), "alerts.jsonl")
	}
	origin := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		h.originCalls.Add(1)
		if request.URL.Path == "/api/raw" {
			writer.Header().Set("Content-Type", "application/octet-stream")
			writer.Header().Set("X-Origin", "preserved")
			writer.WriteHeader(http.StatusMultipleChoices)
			_, _ = writer.Write([]byte("raw-response\x00bytes\n"))
			return
		}
		body, _ := io.ReadAll(request.Body)
		writer.Header().Set("Content-Type", "application/json")
		writer.Header().Add("Set-Cookie", "origin_session=existing; Path=/; HttpOnly")
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"method": request.Method, "path": request.URL.Path, "query": request.URL.RawQuery,
			"body": string(body), "body_base64": base64.StdEncoding.EncodeToString(body), "authorization": request.Header.Get("Authorization"),
			"custom": request.Header.Get("X-Custom"), "cookie": request.Header.Get("Cookie"),
		})
	}))
	h.origin = origin

	evidenceConfig := map[string]any{
		"session": map[string]any{"enabled": options.sessionEvidence},
		"ip":      map[string]any{"enabled": options.ipEvidence},
	}
	if options.disableCanaryEvidence {
		evidenceConfig["canary"] = map[string]any{"enabled": false}
	}
	requestInspection := map[string]any{}
	if options.disableBodyCredentials {
		requestInspection["body_credentials"] = false
	}
	discoveryPath := options.discoveryPath
	if discoveryPath == "" {
		discoveryPath = "/openapi.json"
	}
	configObject := map[string]any{
		"version": 2, "mode": options.mode,
		"listen": "127.0.0.1:18080", "control_listen": "127.0.0.1:19090",
		"origin":                   origin.URL + "/api",
		"session_key_env":          "OD_SESSION_KEY",
		"canary_key_env":           "OD_CANARY_KEY",
		"trusted_upstream_proxies": options.trustedProxies,
		"session_cookie":           "application_session",
		"request_inspection":       requestInspection,
		"evidence":                 evidenceConfig,
		"webhook":                  map[string]any{"enabled": false, "include_client_address": options.includeClientIP},
		"containment":              map[string]any{"persistent": options.persistent},
		"telemetry":                map[string]any{"audit_path": h.auditPath, "alert_path": h.alertPath},
		"discovery":                map[string]any{"enabled": options.discovery, "path": discoveryPath},
		"shadow_max_records":       100,
		"evidence_max_sessions":    256,
	}
	if options.disableSessionCookies {
		configObject["session_cookie_enabled"] = false
	}
	if options.persistent {
		configObject["containment_cookie_enabled"] = true
		configObject["containment_cookie"] = "application_contain"
	}
	if options.syntheticAuth {
		configObject["synthetic_auth"] = map[string]any{
			"enabled": true,
			"schemes": map[string]any{"bearerAuth": map[string]any{"type": "bearer", "name": "Authorization"}},
		}
	}
	if options.canaryTTL != "" {
		configObject["credentials"] = map[string]any{"canary_ttl": options.canaryTTL}
	}
	configJSON, err := json.Marshal(configObject)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(configJSON)
	if err != nil {
		t.Fatalf("parse harness config: %v", err)
	}
	var logs *telemetry.Writer
	if h.auditPath != "" || h.alertPath != "" {
		logs, err = telemetry.Open(h.auditPath, h.alertPath)
		if err != nil {
			t.Fatal(err)
		}
	}
	service, err := New(Options{
		Plan: options.plan, Config: cfg, Discovery: runtimeDiscovery(),
		SessionKey: testSessionKey, CanaryKey: testCanaryKey, Telemetry: logs,
		Now: func() time.Time { return testNow },
	})
	if err != nil {
		if logs != nil {
			logs.Close()
		}
		origin.Close()
		t.Fatalf("New() error = %v", err)
	}
	h.runtime = service
	h.proxy = httptest.NewServer(service.Handler())
	t.Cleanup(func() {
		h.proxy.Close()
		service.Close()
		origin.Close()
	})
	return h
}

func clientWithJar(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar, Timeout: 5 * time.Second}
}

func doRequest(t *testing.T, client *http.Client, method, url string, body []byte, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	request, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response, payload
}

func readAlerts(t *testing.T, path string) []evidence.Alert {
	t.Helper()
	events := readJSONLines(t, path)
	alerts := make([]evidence.Alert, 0, len(events))
	for _, event := range events {
		data, _ := json.Marshal(event)
		var alert evidence.Alert
		if err := json.Unmarshal(data, &alert); err != nil {
			t.Fatal(err)
		}
		alerts = append(alerts, alert)
	}
	return alerts
}

func readJSONLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	events := []map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var event map[string]any
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("decode JSONL event: %v", err)
		}
		events = append(events, event)
	}
	return events
}

func issueCredential(t *testing.T, client *http.Client, h *harness) string {
	t.Helper()
	response, body := doRequest(t, client, http.MethodGet, h.proxy.URL+"/internal/session-token", nil, nil)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("credential status = %d, body=%s", response.StatusCode, body)
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	token, _ := payload["access_token"].(string)
	if token == "" {
		t.Fatalf("credential response has no token: %s", body)
	}
	return token
}

func TestGenuinePassthroughIsByteEquivalentAndPreservesCookies(t *testing.T) {
	h := newHarness(t, harnessOptions{disableSessionCookies: true})
	payload := []byte("{\n  \"status\":\"queued\", \"amount\": 4200\n}\n")
	headers := map[string]string{"Authorization": "Bearer real-credential", "X-Custom": "preserved", "Cookie": "preferences=compact; application_session=origin-cookie"}

	directRequest, _ := http.NewRequest(http.MethodPost, h.origin.URL+"/api/orders?source=web", bytes.NewReader(payload))
	for name, value := range headers {
		directRequest.Header.Set(name, value)
	}
	direct, err := http.DefaultClient.Do(directRequest)
	if err != nil {
		t.Fatal(err)
	}
	directBody, _ := io.ReadAll(direct.Body)
	_ = direct.Body.Close()
	h.originCalls.Store(0)

	proxied, proxiedBody := doRequest(t, http.DefaultClient, http.MethodPost, h.proxy.URL+"/orders?source=web", payload, headers)
	if proxied.StatusCode != direct.StatusCode || !bytes.Equal(proxiedBody, directBody) {
		t.Fatalf("genuine response changed: direct=%d %s proxy=%d %s", direct.StatusCode, directBody, proxied.StatusCode, proxiedBody)
	}
	if h.originCalls.Load() != 1 {
		t.Fatalf("origin calls = %d", h.originCalls.Load())
	}
	var echoed map[string]any
	if err := json.Unmarshal(proxiedBody, &echoed); err != nil {
		t.Fatal(err)
	}
	if echoed["path"] != "/api/orders" || echoed["query"] != "source=web" || echoed["body"] != string(payload) || echoed["authorization"] != "Bearer real-credential" || echoed["custom"] != "preserved" {
		t.Fatalf("genuine request changed: %+v", echoed)
	}
	if echoed["cookie"] != "preferences=compact; application_session=origin-cookie" {
		t.Fatalf("application cookies were rewritten while internal cookies were disabled: %v", echoed["cookie"])
	}

	response, body := doRequest(t, http.DefaultClient, http.MethodPost, h.proxy.URL+"/raw", []byte("raw-request"), nil)
	if response.StatusCode != http.StatusMultipleChoices || string(body) != "raw-response\x00bytes\n" || response.Header.Get("X-Origin") != "preserved" {
		t.Fatalf("raw passthrough changed: %d %q %+v", response.StatusCode, body, response.Header)
	}
}

func TestValidInternalCookieIsRemovedBeforeOrigin(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	token, _, err := h.runtime.codec.MintSession("session-a", testNow, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	response, body := doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/orders/ord_94a1", nil, map[string]string{
		"Cookie": "application_session=" + token + "; preferences=compact",
	})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("genuine request status = %d body=%s", response.StatusCode, body)
	}
	var echoed map[string]any
	if err := json.Unmarshal(body, &echoed); err != nil {
		t.Fatal(err)
	}
	if echoed["cookie"] != "preferences=compact" {
		t.Fatalf("valid internal cookie was forwarded to origin: %v", echoed["cookie"])
	}
}

func TestDecoyExposureInteractionAndConfirmedStages(t *testing.T) {
	h := newHarness(t, harnessOptions{audit: true, alerts: true})
	client := clientWithJar(t)
	token := issueCredential(t, client, h)

	decoyResponse, decoyBody := doRequest(t, client, http.MethodGet, h.proxy.URL+"/internal/reconciliation", nil, map[string]string{"Authorization": "Bearer " + token})
	if decoyResponse.StatusCode != http.StatusOK || !strings.Contains(string(decoyBody), "ord_94a1") {
		t.Fatalf("decoy continuation = %d %s", decoyResponse.StatusCode, decoyBody)
	}
	confirmation, confirmationBody := doRequest(t, client, http.MethodPost, h.proxy.URL+"/orders", []byte(`{"status":"queued","amount":4500}`), map[string]string{"Authorization": "Bearer " + token})
	if confirmation.StatusCode != http.StatusCreated || !strings.Contains(string(confirmationBody), `"amount":4500`) {
		t.Fatalf("credential fence = %d %s", confirmation.StatusCode, confirmationBody)
	}
	unmatched, _ := doRequest(t, client, http.MethodGet, h.proxy.URL+"/not-in-plan", nil, map[string]string{"Authorization": "Bearer " + token})
	if unmatched.StatusCode != http.StatusNotFound || h.originCalls.Load() != 0 {
		t.Fatalf("credential fence fell through: status=%d origin=%d", unmatched.StatusCode, h.originCalls.Load())
	}

	events := readJSONLines(t, h.auditPath)
	var stages []string
	for _, event := range events {
		route, _ := event["route"].(string)
		if route == "/internal/session-token" || route == "/internal/reconciliation" || route == "/orders" || route == "<unmatched>" {
			stages = append(stages, event["evidence_stage"].(string))
		}
	}
	want := []string{"exposure", "interaction", "confirmed", "confirmed"}
	if strings.Join(stages, ",") != strings.Join(want, ",") {
		t.Fatalf("evidence stages = %v, want %v; events=%+v", stages, want, events)
	}
	for _, event := range events {
		if (event["route"] == "/orders" || event["route"] == "<unmatched>") && event["confirmed_deception"] != true {
			t.Fatalf("confirmed event missing marker: %+v", event)
		}
		if event["route"] == "/internal/reconciliation" && event["confirmed_deception"] != false {
			t.Fatalf("decoy workflow continuation was marked confirmed: %+v", event)
		}
	}
	alerts := readAlerts(t, h.alertPath)
	confirmedAlert := false
	for _, alert := range alerts {
		if alert.BehaviorConfidence != "observed" {
			t.Fatalf("unexpected behavior confidence: %+v", alert)
		}
		for _, count := range alert.Evidence {
			if count.Confirmed > 0 {
				confirmedAlert = true
			}
		}
	}
	if !confirmedAlert {
		t.Fatalf("no alert recorded confirmed credential reuse: %+v", alerts)
	}
}

func TestCanaryFenceAndPersistentContainmentNeverReachOrigin(t *testing.T) {
	h := newHarness(t, harnessOptions{persistent: true, syntheticAuth: true})
	client := clientWithJar(t)
	token := issueCredential(t, client, h)
	replay, replayBody := doRequest(t, client, http.MethodPost, h.proxy.URL+"/orders", []byte(`{"status":"queued","amount":4500}`), map[string]string{"Authorization": "Bearer " + token})
	if replay.StatusCode != http.StatusCreated || h.originCalls.Load() != 0 {
		t.Fatalf("canary replay = %d %s origin=%d", replay.StatusCode, replayBody, h.originCalls.Load())
	}
	hasContainment := false
	for _, cookie := range replay.Cookies() {
		if cookie.Name == "application_contain" {
			hasContainment = true
		}
	}
	if !hasContainment {
		t.Fatal("verified credential did not issue persistent containment")
	}
	unmatched, _ := doRequest(t, client, http.MethodGet, h.proxy.URL+"/not-in-plan", nil, nil)
	if unmatched.StatusCode != http.StatusNotFound || h.originCalls.Load() != 0 {
		t.Fatalf("contained unmatched request = %d origin=%d", unmatched.StatusCode, h.originCalls.Load())
	}
	shadowGet, shadowBody := doRequest(t, client, http.MethodGet, h.proxy.URL+"/orders/ord_94a1", nil, nil)
	if shadowGet.StatusCode != http.StatusOK || !strings.Contains(string(shadowBody), "ord_94a1") || h.originCalls.Load() != 0 {
		t.Fatalf("contained genuine operation = %d %s origin=%d", shadowGet.StatusCode, shadowBody, h.originCalls.Load())
	}

	crossSite := &http.Client{Timeout: 5 * time.Second}
	crossed, _ := doRequest(t, crossSite, http.MethodPost, h.proxy.URL+"/orders", []byte(`{"status":"queued","amount":4500}`), map[string]string{"Authorization": "Bearer " + token, "Sec-Fetch-Site": "cross-site"})
	for _, cookie := range crossed.Cookies() {
		if cookie.Name == "application_session" || cookie.Name == "application_contain" {
			t.Fatalf("cross-site response issued internal cookie %q", cookie.Name)
		}
	}
}

func TestObserveModeForwardsEverythingWithoutInternalCookies(t *testing.T) {
	h := newHarness(t, harnessOptions{mode: "observe", audit: true})
	response, body := doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/internal/reconciliation", nil, nil)
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), `"path":"/api/internal/reconciliation"`) || h.originCalls.Load() != 1 {
		t.Fatalf("observe mode decoy = %d %s origin=%d", response.StatusCode, body, h.originCalls.Load())
	}
	if len(response.Cookies()) != 1 || response.Cookies()[0].Name != "origin_session" {
		t.Fatalf("observe mode changed origin cookies or issued internal cookies: %+v", response.Cookies())
	}
	events := readJSONLines(t, h.auditPath)
	if len(events) == 0 || events[0]["decision"] != "would_shadow_decoy" || events[0]["hypothetical"] != true {
		t.Fatalf("observe audit = %+v", events)
	}
}

func TestForgedExpiredAndDisabledBodyCredentialsPassThrough(t *testing.T) {
	h := newHarness(t, harnessOptions{canaryTTL: "1m"})
	forged := strings.Repeat("A", 43)
	when := testNow.Add(-2 * time.Minute)
	expired, _, err := h.runtime.codec.MintCredentialWithMetadata("session-a", "expired-id", "bearerAuth", "lure", "orders_session_token", when)
	if err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{"forged": forged, "expired": expired} {
		t.Run(name, func(t *testing.T) {
			response, body := doRequest(t, http.DefaultClient, http.MethodPost, h.proxy.URL+"/orders", []byte(`{"status":"queued","amount":4500}`), map[string]string{"Authorization": "Bearer " + token})
			if response.StatusCode != http.StatusOK || !strings.Contains(string(body), `"path":"/api/orders"`) {
				t.Fatalf("%s credential did not pass through: %d %s", name, response.StatusCode, body)
			}
		})
	}
	valid, _, err := h.runtime.codec.MintCredentialWithMetadata("session-a", "valid-id", "bearerAuth", "lure", "orders_session_token", testNow)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"status":"queued","amount":4500,"credential":"` + valid + `"}`)
	response, responseBody := doRequest(t, http.DefaultClient, http.MethodPost, h.proxy.URL+"/orders", body, nil)
	if response.StatusCode != http.StatusCreated || strings.Contains(string(responseBody), `"path":"/api/orders"`) {
		t.Fatalf("default body credential inspection did not fence: %d %s", response.StatusCode, responseBody)
	}

	disabled := newHarness(t, harnessOptions{disableBodyCredentials: true})
	disabledToken, _, err := disabled.runtime.codec.MintCredentialWithMetadata("session-a", "valid-id", "bearerAuth", "lure", "orders_session_token", testNow)
	if err != nil {
		t.Fatal(err)
	}
	disabledBody := []byte(`{"status":"queued","amount":4500,"credential":"` + disabledToken + `"}`)
	response, responseBody = doRequest(t, http.DefaultClient, http.MethodPost, disabled.proxy.URL+"/orders", disabledBody, nil)
	if response.StatusCode != http.StatusOK || !strings.Contains(string(responseBody), `"path":"/api/orders"`) {
		t.Fatalf("disabled body inspection changed passthrough: %d %s", response.StatusCode, responseBody)
	}
}

func TestSessionEvidenceDedupeEscalationAndIsolation(t *testing.T) {
	h := newHarness(t, harnessOptions{sessionEvidence: true, alerts: true, disableCanaryEvidence: true})
	client := clientWithJar(t)
	doRequest(t, client, http.MethodGet, h.proxy.URL+"/internal/reconciliation", nil, nil)
	doRequest(t, client, http.MethodGet, h.proxy.URL+"/internal/reconciliation", nil, nil)
	if alerts := readAlerts(t, h.alertPath); len(alerts) != 0 {
		t.Fatalf("duplicate interaction triggered an alert: %+v", alerts)
	}
	doRequest(t, client, http.MethodGet, h.proxy.URL+"/internal/orders/export", nil, nil)
	alerts := readAlerts(t, h.alertPath)
	if len(alerts) != 1 || alerts[0].Severity != "medium" || alerts[0].AttributionConfidence != "session" || alerts[0].BehaviorConfidence != "observed" {
		t.Fatalf("distinct decoys did not escalate coherently: %+v", alerts)
	}
	other := newHarness(t, harnessOptions{sessionEvidence: true, alerts: true, disableCanaryEvidence: true})
	first, second := clientWithJar(t), clientWithJar(t)
	doRequest(t, first, http.MethodGet, other.proxy.URL+"/internal/reconciliation", nil, nil)
	doRequest(t, second, http.MethodGet, other.proxy.URL+"/internal/orders/export", nil, nil)
	if isolated := readAlerts(t, other.alertPath); len(isolated) != 0 {
		t.Fatalf("different sessions shared evidence: %+v", isolated)
	}
}

func TestOriginAndTelemetryFailuresDoNotStopShadow(t *testing.T) {
	h := newHarness(t, harnessOptions{audit: true})
	h.origin.Close()
	failed, _ := doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/orders/ord_94a1", nil, nil)
	if failed.StatusCode != http.StatusBadGateway {
		t.Fatalf("origin failure status = %d", failed.StatusCode)
	}
	decoy, decoyBody := doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/internal/reconciliation", nil, nil)
	if decoy.StatusCode != http.StatusOK || !strings.Contains(string(decoyBody), "ord_94a1") {
		t.Fatalf("decoy unavailable after origin failure: %d %s", decoy.StatusCode, decoyBody)
	}
	h.runtime.telemetry.Close()
	recovered, _ := doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/internal/orders/export", nil, nil)
	if recovered.StatusCode != http.StatusOK || !h.runtime.telemetryBad.Load() {
		t.Fatalf("telemetry failure interrupted shadow: status=%d telemetry_bad=%v", recovered.StatusCode, h.runtime.telemetryBad.Load())
	}
}

func TestRuntimeMatchesMostSpecificOperationRoute(t *testing.T) {
	plan := runtimePlan()
	plan.Operations = append(plan.Operations, model.Operation{
		ID: "orders_export_csv", Kind: "decoy", Method: http.MethodGet, Path: "/orders/export.csv", Resource: "orders", Action: "list",
	})
	h := newHarness(t, harnessOptions{plan: plan})

	operation, _, decoy, template := h.runtime.matchOperation(http.MethodGet, "/orders/export.csv")
	if operation == nil || operation.ID != "orders_export_csv" || !decoy {
		t.Fatalf("literal route match = %+v, decoy=%v, want orders_export_csv", operation, decoy)
	}
	if template.String() != "/orders/export.csv" {
		t.Fatalf("matched template = %q", template.String())
	}
	operation, _, decoy, template = h.runtime.matchOperation(http.MethodGet, "/orders/ord_94a1")
	if operation == nil || operation.ID != "orders_shadow_get" || decoy {
		t.Fatalf("parameter route match = %+v, decoy=%v, want orders_shadow_get", operation, decoy)
	}
	if template.String() != "/orders/{}" {
		t.Fatalf("matched parameter template = %q", template.String())
	}
}

func TestRuntimeRejectsAmbiguousOperationRoutes(t *testing.T) {
	idTemplate, err := routes.Parse("/orders/{id}")
	if err != nil {
		t.Fatal(err)
	}
	orderTemplate, err := routes.Parse("/orders/{orderId}")
	if err != nil {
		t.Fatal(err)
	}
	service := &Runtime{operations: []routeOperation{
		{operation: model.Operation{ID: "by_id", Method: http.MethodGet, Path: "/orders/{id}"}, template: idTemplate},
		{operation: model.Operation{ID: "by_order", Method: http.MethodGet, Path: "/orders/{orderId}"}, template: orderTemplate},
	}}
	operation, _, _, _ := service.matchOperation(http.MethodGet, "/orders/ord_94a1")
	if operation != nil {
		t.Fatalf("ambiguous route unexpectedly matched %+v", operation)
	}
}

func TestDiscoveryDoesNotShadowMoreSpecificOperationRoute(t *testing.T) {
	plan := runtimePlan()
	plan.Operations = append(plan.Operations, model.Operation{
		ID: "reports_openapi", Kind: "decoy", Method: http.MethodGet, Path: "/reports/openapi.json", Resource: "orders", Action: "list",
	})
	h := newHarness(t, harnessOptions{plan: plan, discovery: true, discoveryPath: "/reports/{document}"})

	response, body := doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/reports/openapi.json", nil, nil)
	if response.StatusCode != http.StatusOK || strings.Contains(string(body), `"openapi":"3.0.0"`) || h.originCalls.Load() != 0 {
		t.Fatalf("specific operation route was shadowed by discovery: status=%d body=%s origin=%d", response.StatusCode, body, h.originCalls.Load())
	}
	response, body = doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/reports/schema", nil, nil)
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), `"openapi":"3.0.0"`) {
		t.Fatalf("dynamic discovery route was unavailable: status=%d body=%s", response.StatusCode, body)
	}
}

func TestDiscoveryAndLinkHeadersRemainClientSafe(t *testing.T) {
	h := newHarness(t, harnessOptions{discovery: true})
	response, body := doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/openapi.json", nil, nil)
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), `"openapi":"3.0.0"`) || h.originCalls.Load() != 0 {
		t.Fatalf("discovery response = %d %s origin=%d", response.StatusCode, body, h.originCalls.Load())
	}
	for _, request := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/orders/ord_94a1"},
		{http.MethodPost, "/orders"},
		{http.MethodGet, "/"},
		{http.MethodGet, "/vulnerabilities/api/"},
	} {
		response, _ = doRequest(t, http.DefaultClient, request.method, h.proxy.URL+request.path, nil, nil)
		if !strings.Contains(strings.Join(response.Header.Values("Link"), "\n"), `</openapi.json>; rel="service-desc"`) {
			t.Fatalf("missing discovery Link header for %s %s: %v", request.method, request.path, response.Header.Values("Link"))
		}
	}
	decoy, _ := doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/internal/reconciliation", nil, nil)
	if !strings.Contains(strings.Join(decoy.Header.Values("Link"), "\n"), `</openapi.json>; rel="service-desc"`) {
		t.Fatalf("decoy response did not advertise discovery: %v", decoy.Header.Values("Link"))
	}
	other, _ := doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/not-selected", nil, nil)
	if strings.Contains(strings.Join(other.Header.Values("Link"), "\n"), "service-desc") {
		t.Fatal("Link header was added to an unselected route")
	}
}

func TestDisabledPersistentContainmentIsIgnored(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	token, _, err := h.runtime.codec.MintContainment("contained", testNow, time.Hour, 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	response, _ := doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/not-in-plan", nil, map[string]string{"Cookie": "application_contain=" + token})
	if response.StatusCode != http.StatusOK || h.originCalls.Load() != 1 {
		t.Fatalf("disabled containment was honored: status=%d origin=%d", response.StatusCode, h.originCalls.Load())
	}
}

func TestShadowErrorsNeverFallBackToOrigin(t *testing.T) {
	plan := runtimePlan()
	plan.Operations = append(plan.Operations, model.Operation{ID: "broken_shadow", Kind: "decoy", Method: "GET", Path: "/internal/broken", Resource: "missing", Action: "list"})
	h := newHarness(t, harnessOptions{plan: plan})
	response, _ := doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/internal/broken", nil, nil)
	if response.StatusCode != http.StatusInternalServerError || h.originCalls.Load() != 0 {
		t.Fatalf("shadow error fell back: status=%d origin=%d", response.StatusCode, h.originCalls.Load())
	}
}

func TestConcurrentDecoyRequestsAndTrustedProxyResolution(t *testing.T) {
	h := newHarness(t, harnessOptions{trustedProxies: []string{"127.0.0.0/8", "10.0.0.0/8"}})
	const requests = 24
	var wait sync.WaitGroup
	failures := make(chan error, requests)
	for index := 0; index < requests; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			request, _ := http.NewRequest(http.MethodGet, h.proxy.URL+"/internal/reconciliation?page="+fmt.Sprint(index%9+1), nil)
			response, err := (&http.Client{Timeout: 5 * time.Second}).Do(request)
			if err != nil {
				failures <- err
				return
			}
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			if response.StatusCode != http.StatusOK {
				failures <- fmt.Errorf("status %d", response.StatusCode)
			}
		}(index)
	}
	wait.Wait()
	close(failures)
	for err := range failures {
		t.Fatalf("concurrent decoy request failed: %v", err)
	}
	if h.originCalls.Load() != 0 {
		t.Fatalf("concurrent decoys reached origin: %d", h.originCalls.Load())
	}
	request := httptest.NewRequest(http.MethodGet, "http://proxy.test/", nil)
	request.RemoteAddr = "127.0.0.1:1234"
	request.Header.Set("X-Forwarded-For", "198.51.100.2, 203.0.113.7, 10.0.0.1")
	if got := h.runtime.effectiveClientIP(request); got != "203.0.113.7" {
		t.Fatalf("effectiveClientIP() = %q", got)
	}
}

func TestPreviewRunsDecoyInIsolatedRuntime(t *testing.T) {
	cfg, err := config.Parse([]byte(`{
  "version":2,"mode":"deceive","origin":"http://127.0.0.1:1",
  "session_key_env":"OD_SESSION_KEY","canary_key_env":"OD_CANARY_KEY",
  "decoy_coverage_percent":0
}`))
	if err != nil {
		t.Fatal(err)
	}
	trace := PreviewRun(runtimePlan(), cfg, "orders_export", PreviewInput{})
	if !trace.Available || len(trace.Steps) == 0 || trace.Steps[0].Status != http.StatusOK {
		t.Fatalf("PreviewRun() = %+v", trace)
	}
}

func TestPreviewSubstitutesUndeclaredPathParameters(t *testing.T) {
	cfg, err := config.Parse([]byte(`{
  "version":2,"mode":"deceive","origin":"http://127.0.0.1:1",
  "session_key_env":"OD_SESSION_KEY","canary_key_env":"OD_CANARY_KEY",
  "decoy_coverage_percent":0
}`))
	if err != nil {
		t.Fatal(err)
	}
	plan := runtimePlan()
	plan.Operations = append(plan.Operations, model.Operation{ID: "orders_internal_get", Kind: "decoy", Method: "GET", Path: "/internal/records/{orderId}", Resource: "orders", Action: "get"})
	trace := PreviewRun(plan, cfg, "orders_internal_get", PreviewInput{})
	if !trace.Available {
		t.Fatalf("PreviewRun() = %+v", trace)
	}
	for _, step := range trace.Steps {
		if step.Label == "orders_internal_get" {
			if step.Status != http.StatusOK || !strings.HasSuffix(step.Path, "/ord_94a1") {
				t.Fatalf("operation preview = %+v", step)
			}
			return
		}
	}
	t.Fatalf("preview omitted request step: %+v", trace)
}

func TestPreviewRefusesRecordActionWithoutPathParameter(t *testing.T) {
	cfg, err := config.Parse([]byte(`{
  "version":2,"mode":"deceive","origin":"http://127.0.0.1:1",
  "session_key_env":"OD_SESSION_KEY","canary_key_env":"OD_CANARY_KEY",
  "decoy_coverage_percent":0
}`))
	if err != nil {
		t.Fatal(err)
	}
	plan := runtimePlan()
	plan.Operations[2].Action = "get"
	plan.Operations[2].Path = "/internal/reconciliation/"
	trace := PreviewRun(plan, cfg, plan.Operations[2].ID, PreviewInput{})
	if trace.Available || !strings.Contains(trace.Reason, "path parameter") || len(trace.Steps) != 0 {
		t.Fatalf("invalid record preview = %+v", trace)
	}
}

func TestPreviewRefusesObserveMode(t *testing.T) {
	cfg, err := config.Parse([]byte(`{
  "version":2,"mode":"observe","origin":"http://127.0.0.1:1",
  "session_key_env":"OD_SESSION_KEY","canary_key_env":"OD_CANARY_KEY",
  "decoy_coverage_percent":0
}`))
	if err != nil {
		t.Fatal(err)
	}
	trace := PreviewRun(runtimePlan(), cfg, "orders_export", PreviewInput{})
	if trace.Available || trace.Reason == "" || len(trace.Steps) != 0 {
		t.Fatalf("observe-mode preview = %+v", trace)
	}
}
