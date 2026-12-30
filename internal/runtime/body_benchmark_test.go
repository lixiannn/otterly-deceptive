package runtime

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/config"
	"github.com/lixiannn/otterly-deceptive/internal/model"
)

func BenchmarkRequestBodyInspection(b *testing.B) {
	payloads := map[string][]byte{
		"64KiB":    bytes.Repeat([]byte("a"), 64<<10),
		"1MiB":     bytes.Repeat([]byte("a"), 1<<20),
		"oversize": bytes.Repeat([]byte("a"), (1<<20)+1),
	}
	for name, payload := range payloads {
		b.Run(name+"/disabled", func(b *testing.B) {
			disabled := false
			runtime := &Runtime{cfg: config.Service{InspectionLimit: 1 << 20, RequestInspection: config.RequestInspection{BodyCredentials: &disabled}}}
			b.ReportAllocs()
			b.SetBytes(int64(len(payload)))
			for index := 0; index < b.N; index++ {
				request := &http.Request{Body: io.NopCloser(bytes.NewReader(payload)), ContentLength: int64(len(payload))}
				if runtime.cfg.RequestInspection.InspectCredentials() {
					_ = runtime.inspectBody(request, runtime.cfg.InspectionLimit)
				}
			}
		})
		b.Run(name+"/enabled", func(b *testing.B) {
			runtime := &Runtime{cfg: config.Service{InspectionLimit: 1 << 20}}
			b.ReportAllocs()
			b.SetBytes(int64(len(payload)))
			for index := 0; index < b.N; index++ {
				request := &http.Request{Body: io.NopCloser(bytes.NewReader(payload)), ContentLength: int64(len(payload))}
				if runtime.cfg.RequestInspection.InspectCredentials() {
					_ = runtime.inspectBody(request, runtime.cfg.InspectionLimit)
				}
			}
		})
	}
}

func benchmarkRuntime(b *testing.B) (*Runtime, http.Handler, string) {
	b.Helper()
	origin := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"ok":true}`))
	}))
	b.Cleanup(origin.Close)

	now := time.Unix(1_800_000_000, 0).UTC()
	plan := runtimePlan()
	plan.Operations = append(plan.Operations,
		model.Operation{
			ID: "orders_benchmark_health", Kind: "decoy", Method: "GET", Path: "/internal/benchmark-health", Action: "fixed",
			Response: &model.ResponseContract{Body: "fixed", Fixture: json.RawMessage(`{"status":"ready"}`)},
		},
		model.Operation{
			ID: "orders_internal_update", Kind: "decoy", Method: "PUT", Path: "/internal/orders/{orderId}", Resource: "orders", Action: "update",
			Parameters: []model.Parameter{{Name: "orderId", In: "path", Required: true, Schema: json.RawMessage(`{"type":"string"}`)}},
		},
	)
	rawConfig := fmt.Sprintf(`{
	  "version": 2,
	  "mode": "deceive",
	  "origin": %q,
	  "session_key_env": "OTTERLY_SESSION_KEY",
	  "canary_key_env": "OTTERLY_CANARY_KEY",
	  "session_cookie": "sid",
	  "shadow_max_records": 100,
	  "evidence_max_sessions": 256
	}`, origin.URL+"/api")
	cfg, err := config.Parse([]byte(rawConfig))
	if err != nil {
		b.Fatal(err)
	}
	service, err := New(Options{
		Plan: plan, Config: cfg, Discovery: []byte(`{"openapi":"3.0.0","paths":{}}`),
		SessionKey: testSessionKey, CanaryKey: testCanaryKey, Now: func() time.Time { return now },
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(service.Close)
	token, _, err := service.codec.MintSession("benchmark-session", now, time.Hour)
	if err != nil {
		b.Fatal(err)
	}
	return service, service.Handler(), "sid=" + token
}

func benchmarkRequest(handler http.Handler, method, path string, body []byte, cookie string) int {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request := httptest.NewRequest(method, "http://proxy.test"+path, reader)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if cookie != "" {
		request.Header.Set("Cookie", cookie)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response.Code
}

func BenchmarkProxyRequestPaths(b *testing.B) {
	updateBody := []byte(`{"status":"ready","amount":5200}`)
	cases := []struct {
		name   string
		method string
		path   string
		body   []byte
		cookie bool
	}{
		{name: "genuine_passthrough", method: http.MethodGet, path: "/orders/ord_94a1"},
		{name: "static_decoy", method: http.MethodGet, path: "/internal/benchmark-health", cookie: true},
		{name: "stateful_shadow_update", method: http.MethodPut, path: "/internal/orders/ord_94a1", body: updateBody, cookie: true},
	}
	for _, testCase := range cases {
		b.Run(testCase.name, func(b *testing.B) {
			_, handler, cookie := benchmarkRuntime(b)
			if !testCase.cookie {
				cookie = ""
			}
			b.ReportAllocs()
			b.ResetTimer()
			for index := 0; index < b.N; index++ {
				if status := benchmarkRequest(handler, testCase.method, testCase.path, testCase.body, cookie); status != http.StatusOK {
					b.Fatalf("status = %d", status)
				}
			}
		})
	}
}

func BenchmarkConcurrentStatefulShadowRequests(b *testing.B) {
	service, handler, _ := benchmarkRuntime(b)
	const sessions = 16
	cookies := make([]string, sessions)
	now := time.Unix(1_800_000_000, 0).UTC()
	for index := range cookies {
		token, _, err := service.codec.MintSession(fmt.Sprintf("benchmark-session-%d", index), now, time.Hour)
		if err != nil {
			b.Fatal(err)
		}
		cookies[index] = "sid=" + token
	}
	body := []byte(`{"status":"ready","amount":5200}`)
	var sequence atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			index := sequence.Add(1) % sessions
			if status := benchmarkRequest(handler, http.MethodPut, "/internal/orders/ord_94a1", body, cookies[index]); status != http.StatusOK {
				b.Errorf("status = %d", status)
				return
			}
		}
	})
}
