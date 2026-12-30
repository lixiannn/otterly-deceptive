package webhook

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/config"
	"github.com/lixiannn/otterly-deceptive/internal/evidence"
)

func webhookConfig(url string, queue int) config.Webhook {
	return config.Webhook{
		Enabled: true, URL: url, MinSeverity: "medium",
		Timeout: config.Duration{Duration: 2 * time.Second}, MaxAttempts: 2,
		QueueCapacity: queue, AuthHeaderName: "X-Hook-Token",
	}
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for asynchronous condition")
}

func TestWebhookRetriesSameEventAndHonorsThreshold(t *testing.T) {
	var attempts atomic.Int32
	eventIDs := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		eventIDs <- request.Header.Get("X-Otterly-Event-ID")
		if request.Header.Get("X-Hook-Token") != "hook-secret" {
			t.Errorf("missing configured auth header")
		}
		if attempts.Add(1) == 1 {
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	dispatcher, err := New(webhookConfig(server.URL, 4), 5*time.Minute, "hook-secret", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer dispatcher.Stop()
	dispatcher.Enqueue(evidence.Alert{ID: "event-1", SeverityValue: 1})
	if dispatcher.Counters().Enqueued != 0 {
		t.Fatal("low severity event bypassed the medium threshold")
	}
	dispatcher.Enqueue(evidence.Alert{ID: "event-1", SeverityValue: 2, SessionID: "session-a"})
	waitFor(t, func() bool { return dispatcher.Counters().Delivered == 1 })
	first, second := <-eventIDs, <-eventIDs
	if first != "event-1" || second != "event-1" || attempts.Load() != 2 {
		t.Fatalf("retry identifiers = %q %q, attempts=%d", first, second, attempts.Load())
	}
}

func TestWebhookCooldownAllowsSeverityEscalation(t *testing.T) {
	events := make(chan evidence.Alert, 4)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var alert evidence.Alert
		_ = decodeJSON(request, &alert)
		events <- alert
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	now := time.Unix(1_800_000_000, 0)
	dispatcher, err := New(webhookConfig(server.URL, 4), 5*time.Minute, "", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer dispatcher.Stop()
	dispatcher.Enqueue(evidence.Alert{ID: "medium", SeverityValue: 2, SessionID: "same"})
	dispatcher.Enqueue(evidence.Alert{ID: "duplicate", SeverityValue: 2, SessionID: "same"})
	dispatcher.Enqueue(evidence.Alert{ID: "high", SeverityValue: 3, SessionID: "same"})
	waitFor(t, func() bool { return dispatcher.Counters().Delivered == 2 })
	first, second := <-events, <-events
	if first.ID != "medium" || second.ID != "high" {
		t.Fatalf("cooldown suppressed escalation or failed dedupe: %q then %q", first.ID, second.ID)
	}
}

func TestWebhookQueueOverflowDoesNotBlock(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		started <- struct{}{}
		<-release
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	cfg := webhookConfig(server.URL, 1)
	cfg.MaxAttempts = 1
	dispatcher, err := New(cfg, time.Minute, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	dispatcher.Enqueue(evidence.Alert{ID: "one", SeverityValue: 2, SessionID: "one"})
	<-started
	done := make(chan struct{})
	go func() {
		dispatcher.Enqueue(evidence.Alert{ID: "two", SeverityValue: 2, SessionID: "two"})
		dispatcher.Enqueue(evidence.Alert{ID: "three", SeverityValue: 2, SessionID: "three"})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Enqueue blocked on a slow webhook")
	}
	if dispatcher.Counters().Dropped != 1 {
		t.Fatalf("dropped = %d, want 1", dispatcher.Counters().Dropped)
	}
	close(release)
	dispatcher.Stop()
}

func decodeJSON(request *http.Request, target any) error {
	return json.NewDecoder(request.Body).Decode(target)
}
