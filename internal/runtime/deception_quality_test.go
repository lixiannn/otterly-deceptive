package runtime

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/model"
)

func assertNoDeceptionMarkers(t *testing.T, body []byte, response *http.Response) {
	t.Helper()
	text := strings.ToLower(string(body))
	for name, values := range response.Header {
		text += "\n" + strings.ToLower(name)
		for _, value := range values {
			text += "\n" + strings.ToLower(value)
		}
	}
	for _, cookie := range response.Cookies() {
		text += "\n" + strings.ToLower(cookie.Name)
	}
	for _, marker := range []string{"deception", "decoy", "shadow", "canary", "synthetic", "honeypot", "otterly", "recon_demo"} {
		if strings.Contains(text, marker) {
			t.Fatalf("client-visible response contains marker %q: status=%d body=%s headers=%v", marker, response.StatusCode, body, response.Header)
		}
	}
}

func TestClientVisibleResponsesDoNotLeakImplementationMarkers(t *testing.T) {
	plan := runtimePlan()
	plan.Operations = append(plan.Operations, model.Operation{ID: "missing_resource", Kind: "decoy", Method: "GET", Path: "/internal/broken", Resource: "missing", Action: "list"})
	h := newHarness(t, harnessOptions{plan: plan, discovery: true})

	response, body := doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/orders/ord_94a1", nil, nil)
	if response.StatusCode != http.StatusOK || h.originCalls.Load() != 1 {
		t.Fatalf("genuine request changed: status=%d origin=%d body=%s", response.StatusCode, h.originCalls.Load(), body)
	}
	assertNoDeceptionMarkers(t, body, response)
	for _, path := range []string{"/openapi.json", "/internal/reconciliation", "/internal/orders/export", "/internal/session-token", "/internal/broken"} {
		response, body = doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+path, nil, nil)
		assertNoDeceptionMarkers(t, body, response)
	}
	if h.originCalls.Load() != 1 {
		t.Fatalf("non-origin route reached production: %d", h.originCalls.Load())
	}
}

func TestSyntheticAuthenticationUsesOpaqueIsolatedCredentials(t *testing.T) {
	plan := runtimePlan()
	plan.Operations[2].Security = []string{"bearerAuth"}
	plan.Operations[4].CredentialScheme = "bearerAuth"
	h := newHarness(t, harnessOptions{plan: plan, syntheticAuth: true})

	unauthorized, body := doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/internal/reconciliation", nil, nil)
	if unauthorized.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated protected operation = %d %s", unauthorized.StatusCode, body)
	}
	assertNoDeceptionMarkers(t, body, unauthorized)
	token := issueCredential(t, http.DefaultClient, h)
	if len(token) != 43 || strings.Contains(token, ".") || strings.HasPrefix(token, "dcn") {
		t.Fatalf("issued credential is not opaque: %q", token)
	}
	authorized, body := doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/internal/reconciliation", nil, map[string]string{"Authorization": "Bearer " + token})
	if authorized.StatusCode != http.StatusOK {
		t.Fatalf("issued credential was rejected: %d %s", authorized.StatusCode, body)
	}
	rejected, body := doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/internal/reconciliation", nil, map[string]string{"Authorization": "Bearer " + strings.Repeat("Z", 43)})
	if rejected.StatusCode != http.StatusUnauthorized {
		t.Fatalf("forged credential was accepted: %d %s", rejected.StatusCode, body)
	}
	if h.originCalls.Load() != 0 {
		t.Fatalf("synthetic authentication reached production: %d", h.originCalls.Load())
	}
}

func TestCookieDisabledOperationKeepsStateThroughCredential(t *testing.T) {
	h := newHarness(t, harnessOptions{disableSessionCookies: true})
	token := issueCredential(t, http.DefaultClient, h)
	created, createdBody := doRequest(t, http.DefaultClient, http.MethodPost, h.proxy.URL+"/orders", []byte(`{"status":"queued","amount":5600}`), map[string]string{"Authorization": "Bearer " + token})
	if created.StatusCode != http.StatusCreated || len(created.Cookies()) != 0 {
		t.Fatalf("cookie-disabled create = %d cookies=%v body=%s", created.StatusCode, created.Cookies(), createdBody)
	}
	var order map[string]any
	if err := json.Unmarshal(createdBody, &order); err != nil {
		t.Fatal(err)
	}
	id, _ := order["id"].(string)
	read, readBody := doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/orders/"+id, nil, map[string]string{"Authorization": "Bearer " + token})
	if read.StatusCode != http.StatusOK || !strings.Contains(string(readBody), id) || len(read.Cookies()) != 0 {
		t.Fatalf("credential-backed state was not retained: %d %s", read.StatusCode, readBody)
	}
	decoy, decoyBody := doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/internal/reconciliation", nil, nil)
	if decoy.StatusCode != http.StatusOK || len(decoy.Cookies()) != 0 {
		t.Fatalf("cookie-disabled decoy = %d cookies=%v body=%s", decoy.StatusCode, decoy.Cookies(), decoyBody)
	}
	if h.originCalls.Load() != 0 {
		t.Fatalf("cookie-disabled shadow traffic reached production: %d", h.originCalls.Load())
	}
}

func TestOnlyVerifiedInternalCookiesAreStrippedBeforeOrigin(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	valid, _, err := h.runtime.codec.MintSession("internal-session", testNow, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	response, body := doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/orders/ord_94a1", nil, map[string]string{"Cookie": "application_session=" + valid + "; preferences=compact"})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("genuine request = %d %s", response.StatusCode, body)
	}
	var echoed map[string]any
	if err := json.Unmarshal(body, &echoed); err != nil {
		t.Fatal(err)
	}
	if echoed["cookie"] != "preferences=compact" {
		t.Fatalf("verified internal cookie was forwarded: %v", echoed["cookie"])
	}
	invalid, invalidBody := doRequest(t, http.DefaultClient, http.MethodGet, h.proxy.URL+"/orders/ord_94a1", nil, map[string]string{"Cookie": "application_session=origin-session; preferences=compact"})
	if invalid.StatusCode != http.StatusOK {
		t.Fatalf("invalid internal-name cookie request = %d %s", invalid.StatusCode, invalidBody)
	}
	if err := json.Unmarshal(invalidBody, &echoed); err != nil {
		t.Fatal(err)
	}
	if echoed["cookie"] != "application_session=origin-session; preferences=compact" {
		t.Fatalf("unverified application cookie was stripped: %v", echoed["cookie"])
	}
	joined := strings.Join(response.Header.Values("Set-Cookie"), "\n")
	if !strings.Contains(joined, "origin_session=existing") {
		t.Fatalf("genuine origin Set-Cookie was changed: %v", response.Header.Values("Set-Cookie"))
	}
}

func TestObserveModePreservesMalformedBodiesAndHeaders(t *testing.T) {
	h := newHarness(t, harnessOptions{mode: "observe"})
	payload := []byte(`{"status":`)
	response, body := doRequest(t, http.DefaultClient, http.MethodPost, h.proxy.URL+"/internal/reconciliation", payload, map[string]string{
		"Authorization": "Bearer production-client-credential", "X-Custom": "unchanged",
	})
	if response.StatusCode != http.StatusOK || h.originCalls.Load() != 1 {
		t.Fatalf("observe mode changed the request: status=%d origin=%d body=%s", response.StatusCode, h.originCalls.Load(), body)
	}
	var echoed map[string]any
	if err := json.Unmarshal(body, &echoed); err != nil {
		t.Fatal(err)
	}
	if echoed["body"] != string(payload) || echoed["authorization"] != "Bearer production-client-credential" || echoed["custom"] != "unchanged" {
		t.Fatalf("observe mode altered body or headers: %+v", echoed)
	}
	if len(response.Cookies()) != 1 || response.Cookies()[0].Name != "origin_session" {
		t.Fatalf("observe mode changed origin cookies or issued internal cookies: %v", response.Cookies())
	}
}

type failingReadBody struct{ sent bool }

func (body *failingReadBody) Read(buffer []byte) (int, error) {
	if !body.sent {
		body.sent = true
		copy(buffer, `{"status":`)
		return len(`{"status":`), nil
	}
	return 0, io.ErrUnexpectedEOF
}

func (body *failingReadBody) Close() error { return nil }

func TestMalformedOversizedAndIncompleteShadowBodiesNeverReachOrigin(t *testing.T) {
	plan := runtimePlan()
	plan.Operations = append(plan.Operations, model.Operation{
		ID: "decoy_create", Kind: "decoy", Method: "POST", Path: "/internal/orders", Resource: "orders", Action: "create",
		RequestSchema: json.RawMessage(`{"type":"object","required":["status"],"properties":{"status":{"type":"string"},"note":{"type":"string"}}}`),
	})
	h := newHarness(t, harnessOptions{plan: plan})
	for name, payload := range map[string][]byte{
		"malformed":  []byte(`{"status":`),
		"trailing":   []byte(`{"status":"queued"} {}`),
		"oversized":  make([]byte, int(1<<20)+1),
		"incomplete": []byte(`{"status":"queued"`),
	} {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, h.proxy.URL+"/internal/orders", nil)
			request.RemoteAddr = "192.0.2.10:1234"
			request.ContentLength = int64(len(payload))
			request.Body = io.NopCloser(strings.NewReader(string(payload)))
			if name == "incomplete" {
				request.Body = &failingReadBody{}
				request.ContentLength = 100
			}
			recorder := httptest.NewRecorder()
			h.runtime.Handler().ServeHTTP(recorder, request)
			if recorder.Code != http.StatusBadRequest && recorder.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("status = %d body=%s", recorder.Code, recorder.Body.String())
			}
			assertNoDeceptionMarkers(t, recorder.Body.Bytes(), recorder.Result())
		})
	}
	if h.originCalls.Load() != 0 {
		t.Fatalf("rejected shadow bodies reached production: %d", h.originCalls.Load())
	}
}
