package evidence

import (
	"fmt"
	"testing"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/config"
)

func trackerConfig(t *testing.T, sessionEnabled, canaryEnabled, ipEnabled bool) config.Evidence {
	t.Helper()
	raw := fmt.Sprintf(`{
	  "version":2,"mode":"deceive","origin":"http://127.0.0.1:9000",
	  "session_key_env":"OD_SESSION_KEY","canary_key_env":"OD_CANARY_KEY",
	  "evidence":{
	    "window":"10m","dedupe_window":"1m",
	    "session":{"enabled":%t,"low_total":2,"medium_distinct":2,"high_distinct":3},
	    "canary":{"enabled":%t,"low_total":2,"medium_distinct":2,"high_distinct":3},
	    "ip":{"enabled":%t,"low_total":2,"medium_distinct":2,"high_distinct":3}
	  },
	  "alerts":{"cooldown":"5m"}
	}`, sessionEnabled, canaryEnabled, ipEnabled)
	cfg, err := config.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return cfg.Evidence
}

func obs(at time.Time, session, operation, fingerprint string) Observation {
	return Observation{
		Time: at, RequestID: fingerprint, SessionID: session, OperationID: operation,
		DecoyID: operation, ResourceID: "orders", Fingerprint: fingerprint,
	}
}

func TestEvidenceIsolationAndStagedSeverity(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	tracker := New(trackerConfig(t, true, true, false), 5*time.Minute, 100, func() time.Time { return now })
	if result := tracker.Record(obs(now, "session-a", "decoy-one", "one")); result.Alert != nil {
		t.Fatal("a single decoy interaction escalated immediately")
	}
	if result := tracker.Record(obs(now, "session-a", "decoy-one", "one")); result.Alert != nil || !result.Duplicate {
		t.Fatalf("identical request was not deduplicated: %+v", result)
	}
	medium := tracker.Record(obs(now, "session-a", "decoy-two", "two"))
	if medium.Alert == nil || medium.Alert.Severity != "medium" {
		t.Fatalf("two distinct decoys did not produce a medium alert: %+v", medium)
	}
	if medium.Alert.AttributionConfidence != "session" || medium.Alert.BehaviorConfidence != "observed" {
		t.Fatalf("unexpected alert confidence: %+v", medium.Alert)
	}
	high := tracker.Record(obs(now, "session-a", "decoy-three", "three"))
	if high.Alert == nil || high.Alert.Severity != "high" {
		t.Fatalf("higher severity was suppressed by cooldown: %+v", high)
	}
	duplicate := tracker.Record(obs(now, "session-a", "decoy-three", "three"))
	if duplicate.Alert != nil {
		t.Fatal("duplicate request produced another alert")
	}

	if result := tracker.Record(obs(now, "session-b", "decoy-one", "b-one")); result.Alert != nil {
		t.Fatal("evidence leaked between sessions")
	}
}

func TestIPOnlyEvidenceCanAlertButRemainsLowConfidence(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	tracker := New(trackerConfig(t, false, true, true), 5*time.Minute, 100, func() time.Time { return now })
	first := obs(now, "discarded-a", "decoy-one", "one")
	first.ClientIP = "203.0.113.9"
	if result := tracker.Record(first); result.Alert != nil {
		t.Fatal("single IP observation alerted")
	}
	second := obs(now, "discarded-b", "decoy-two", "two")
	second.ClientIP = "203.0.113.9"
	result := tracker.Record(second)
	if result.Alert == nil || result.Alert.Severity != "medium" {
		t.Fatalf("IP-correlated evidence did not alert: %+v", result)
	}
	if result.Alert.AttributionConfidence != "ip_only" || len(result.Alert.Attributions) != 1 || result.Alert.Attributions[0].Confidence != "low" {
		t.Fatalf("IP evidence confidence is misleading: %+v", result.Alert)
	}
	if result.Alert.SessionID != "" || result.Alert.BehaviorConfidence != "observed" {
		t.Fatalf("IP evidence was attributed to a session or severity confidence: %+v", result.Alert)
	}
}

func TestAlertSessionAttributionUsesContributingBucket(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	tracker := New(trackerConfig(t, true, false, false), 5*time.Minute, 100, func() time.Time { return now })
	first := obs(now, "cookie-session-a", "decoy-one", "one")
	first.CanarySessionID = "issuer-session"
	tracker.Record(first)
	second := obs(now, "cookie-session-b", "decoy-two", "two")
	second.CanarySessionID = "issuer-session"
	result := tracker.Record(second)
	if result.Alert == nil {
		t.Fatal("issuer session correlation did not alert")
	}
	if result.Alert.SessionID != "issuer-session" {
		t.Fatalf("alert session = %q, want contributing issuer session", result.Alert.SessionID)
	}
}

func TestCanaryWorkflowEvidenceAndConfirmedReuseAreDistinct(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	tracker := New(trackerConfig(t, false, true, false), 5*time.Minute, 100, func() time.Time { return now })
	replay := Observation{
		Time: now, RequestID: "canary", SessionID: "session-issuer", CanarySessionID: "session-issuer",
		CanaryID: "canary-id", OperationID: "decoy", Fingerprint: "canary", DecoyID: "decoy",
		Hypothetical: true,
	}
	result := tracker.Record(replay)
	if result.Alert == nil || result.Alert.Severity != "high" || !result.Alert.Hypothetical {
		t.Fatalf("canary workflow evidence was not high: %+v", result)
	}
	if result.Alert.BehaviorConfidence != "hypothetical" || result.Alert.AttributionConfidence != "canary" {
		t.Fatalf("unexpected canary alert metadata: %+v", result.Alert)
	}
	confirmed := replay
	confirmed.Time = now.Add(6 * time.Minute)
	confirmed.Fingerprint = "canary-outside-decoy"
	confirmed.DecoyID = ""
	confirmed.Hypothetical = false
	confirmed.Confirmed = true
	result = tracker.Record(confirmed)
	if result.Alert == nil || result.Alert.Severity != "critical" || result.Alert.BehaviorConfidence != "observed" {
		t.Fatalf("confirmed credential reuse was not critical observed evidence: %+v", result)
	}
}

func TestEvidenceCountsDistinguishExposureInteractionAndConfirmation(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	tracker := New(trackerConfig(t, true, false, false), 5*time.Minute, 100, func() time.Time { return now })
	first := obs(now, "session-a", "decoy-one", "exposure")
	tracker.Record(first)
	second := obs(now, "session-a", "decoy-one", "interaction")
	second.Interaction = true
	result := tracker.Record(second)
	if result.Alert == nil || len(result.Alert.Evidence) != 1 {
		t.Fatalf("interaction evidence did not produce counts: %+v", result)
	}
	count := result.Alert.Evidence[0]
	if count.Exposures != 2 || count.Interactions != 1 || count.Confirmed != 0 {
		t.Fatalf("exposure/interaction stages were conflated: %+v", count)
	}
	confirmed := obs(now, "session-a", "decoy-one", "confirmed")
	confirmed.Confirmed = true
	confirmed.Interaction = true
	result = tracker.Record(confirmed)
	if result.Alert == nil || result.Alert.Severity != "critical" || len(result.Alert.Evidence) != 1 {
		t.Fatalf("confirmed evidence did not escalate: %+v", result)
	}
	count = result.Alert.Evidence[0]
	if count.Exposures != 3 || count.Interactions != 2 || count.Confirmed != 1 {
		t.Fatalf("confirmed evidence counts were not retained: %+v", count)
	}
}

func TestInactiveEvidenceExpires(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	tracker := New(trackerConfig(t, true, true, false), 5*time.Minute, 100, func() time.Time { return now })
	tracker.Record(obs(now, "old-session", "decoy-one", "one"))
	future := now.Add(41 * time.Minute)
	tracker.Record(obs(future, "new-session", "decoy-one", "two"))
	if _, exists := tracker.buckets["session:old-session"]; exists {
		t.Fatal("inactive evidence bucket was not expired")
	}
}
