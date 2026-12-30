package evidence

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lixiannn/otterly-deceptive/internal/config"
)

type Observation struct {
	Time              time.Time
	RequestID         string
	SessionID         string
	CanarySessionID   string
	CanaryID          string
	CanaryIDs         []string
	CredentialPurpose string
	CredentialSource  string
	ClientIP          string
	OperationID       string
	DecoyID           string
	ResourceID        string
	Fingerprint       string
	Hypothetical      bool
	Interaction       bool
	Confirmed         bool
}

type Attribution struct {
	Kind       string `json:"kind"`
	ID         string `json:"id,omitempty"`
	Confidence string `json:"confidence"`
}

type EvidenceCount struct {
	Source             string `json:"source"`
	Exposures          int    `json:"exposures"`
	Interactions       int    `json:"interactions"`
	Confirmed          int    `json:"confirmed"`
	DistinctOperations int    `json:"distinct_operations"`
	DistinctRelated    int    `json:"distinct_related"`
}

type Alert struct {
	ID                    string          `json:"id"`
	Timestamp             string          `json:"timestamp"`
	RequestID             string          `json:"request_id"`
	Severity              string          `json:"severity"`
	SeverityValue         int             `json:"severity_value"`
	BehaviorConfidence    string          `json:"behavior_confidence"`
	AttributionConfidence string          `json:"attribution_confidence"`
	Attributions          []Attribution   `json:"attributions"`
	Evidence              []EvidenceCount `json:"evidence"`
	Reasons               []string        `json:"reasons"`
	SessionID             string          `json:"session_id,omitempty"`
	DecoyID               string          `json:"decoy_id,omitempty"`
	OperationID           string          `json:"operation_id"`
	ClientAddress         string          `json:"client_address,omitempty"`
	Hypothetical          bool            `json:"hypothetical,omitempty"`
}

type Result struct {
	Alert     *Alert
	Duplicate bool
}

type bucket struct {
	kind         string
	id           string
	lastSeen     time.Time
	fingerprints map[string]time.Time
	operations   map[string]time.Time
	related      map[string]time.Time
	exposures    []time.Time
	interactions []time.Time
	confirmed    []time.Time
	lastAlert    time.Time
	lastSeverity int
}

type Tracker struct {
	mu       sync.Mutex
	cfg      config.Evidence
	cooldown time.Duration
	limit    int
	buckets  map[string]*bucket
	now      func() time.Time
}

func New(cfg config.Evidence, cooldown time.Duration, limit int, now func() time.Time) *Tracker {
	if now == nil {
		now = time.Now
	}
	return &Tracker{cfg: cfg, cooldown: cooldown, limit: limit, buckets: map[string]*bucket{}, now: now}
}

func (t *Tracker) Record(observation Observation) Result {
	t.mu.Lock()
	defer t.mu.Unlock()
	if observation.Time.IsZero() {
		observation.Time = t.now()
	}
	now := observation.Time
	seen := map[string]*bucket{}
	added := false
	observe := func(key, kind, id string, active bool) {
		if !active || id == "" {
			return
		}
		b := t.bucket(key, kind, id)
		if b.add(observation, now, t.cfg.Dedupe.Duration) {
			added = true
		}
		seen[key] = b
	}
	if observation.SessionID != "" && t.cfg.Session.Active(false) {
		observe("session:"+observation.SessionID, "session", observation.SessionID, true)
	}
	if observation.CanarySessionID != "" && t.cfg.Session.Active(false) && observation.CanarySessionID != observation.SessionID {
		observe("session:"+observation.CanarySessionID, "session", observation.CanarySessionID, true)
	}
	canaryIDs := observation.CanaryIDs
	if len(canaryIDs) == 0 && observation.CanaryID != "" {
		canaryIDs = []string{observation.CanaryID}
	}
	for _, canaryID := range canaryIDs {
		observe("canary:"+canaryID, "canary", canaryID, canaryID != "" && t.cfg.Canary.Active(true))
	}
	if observation.ClientIP != "" && t.cfg.IP.Active(false) {
		observe("ip:"+observation.ClientIP, "ip", observation.ClientIP, true)
	}
	duplicate := !added

	maxSeverity := 0
	reasons := []string{}
	counts := []EvidenceCount{}
	attributions := []Attribution{}
	attributedSession := ""
	keys := make([]string, 0, len(seen))
	for key := range seen {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		b := seen[key]
		policy := t.cfg.Session
		switch b.kind {
		case "ip":
			policy = t.cfg.IP
		case "canary":
			policy = t.cfg.Canary
		}
		severity, reason, count := b.severity(policy, t.cfg.Window.Duration, now)
		if observation.Confirmed && b.kind != "session" {
			severity, reason = 4, "confirmed lure credential reuse"
		} else if observation.Confirmed && b.kind == "session" {
			severity, reason = 4, "confirmed lure credential linked to issuing session"
		} else if len(canaryIDs) > 0 {
			switch b.kind {
			case "canary":
				severity, reason = 3, "verified credential engaged inside the synthetic workflow"
			case "session":
				severity, reason = 3, "verified credential linked to issuing session"
			case "ip":
				severity, reason = 3, "verified credential observed in IP-correlated traffic"
			}
		}
		b.lastSeen = now
		if severity > maxSeverity {
			maxSeverity = severity
		}
		if severity == 0 {
			continue
		}
		reasons = append(reasons, reason)
		counts = append(counts, count)
		confidence := "high"
		if b.kind == "ip" {
			confidence = "low"
		}
		attributions = append(attributions, Attribution{Kind: b.kind, ID: b.id, Confidence: confidence})
		if b.kind == "session" && attributedSession == "" {
			attributedSession = b.id
		}
	}
	t.evict(now)
	if maxSeverity == 0 {
		return Result{Duplicate: duplicate}
	}
	eligible := false
	for _, b := range seen {
		if maxSeverity > b.lastSeverity || b.lastAlert.IsZero() || now.Sub(b.lastAlert) >= t.cooldown {
			eligible = true
		}
	}
	if !eligible || (duplicate && len(canaryIDs) == 0) {
		return Result{Duplicate: duplicate}
	}
	for _, b := range seen {
		b.lastAlert = now
		if maxSeverity > b.lastSeverity {
			b.lastSeverity = maxSeverity
		}
	}
	alert := &Alert{
		ID: newID(), Timestamp: now.UTC().Format(time.RFC3339Nano), RequestID: observation.RequestID,
		Severity: config.SeverityName(maxSeverity), SeverityValue: maxSeverity,
		BehaviorConfidence: observedConfidence(observation.Hypothetical), AttributionConfidence: attributionSummary(attributions),
		Attributions: attributions, Evidence: counts, Reasons: unique(reasons),
		SessionID: attributedSession, DecoyID: observation.DecoyID, OperationID: observation.OperationID,
		ClientAddress: observation.ClientIP, Hypothetical: observation.Hypothetical,
	}
	return Result{Alert: alert, Duplicate: duplicate}
}

func (t *Tracker) bucket(key, kind, id string) *bucket {
	if existing, ok := t.buckets[key]; ok {
		return existing
	}
	b := &bucket{kind: kind, id: id, fingerprints: map[string]time.Time{}, operations: map[string]time.Time{}, related: map[string]time.Time{}}
	t.buckets[key] = b
	return b
}

func (b *bucket) add(observation Observation, now time.Time, dedupe time.Duration) bool {
	for fingerprint, seen := range b.fingerprints {
		if now.Sub(seen) > dedupe {
			delete(b.fingerprints, fingerprint)
		}
	}
	fingerprint := observation.Fingerprint
	if fingerprint == "" {
		fingerprint = observation.RequestID
	}
	if seen, exists := b.fingerprints[fingerprint]; exists && now.Sub(seen) <= dedupe {
		return false
	}
	b.fingerprints[fingerprint] = now
	if observation.DecoyID != "" {
		b.exposures = append(b.exposures, now)
	}
	if observation.Interaction {
		b.interactions = append(b.interactions, now)
	}
	if observation.Confirmed {
		b.confirmed = append(b.confirmed, now)
	}
	if observation.OperationID != "" {
		b.operations[observation.OperationID] = now
	}
	if observation.ResourceID != "" {
		b.related[observation.ResourceID] = now
	}
	b.lastSeen = now
	return true
}

func (b *bucket) severity(policy config.CorrelationPolicy, window time.Duration, now time.Time) (int, string, EvidenceCount) {
	low, medium, high := policy.LowTotal, policy.MediumDistinct, policy.HighDistinct
	if low <= 0 {
		low = 2
	}
	if medium <= 0 {
		medium = 2
	}
	if high <= 0 {
		high = 3
	}
	prune := func(values map[string]time.Time) int {
		for key, seen := range values {
			if now.Sub(seen) > window {
				delete(values, key)
			}
		}
		return len(values)
	}
	distinct := prune(b.operations)
	related := prune(b.related)
	b.exposures = withinWindow(b.exposures, now, window)
	b.interactions = withinWindow(b.interactions, now, window)
	b.confirmed = withinWindow(b.confirmed, now, window)
	count := EvidenceCount{Source: b.kind, Exposures: len(b.exposures), Interactions: len(b.interactions), Confirmed: len(b.confirmed), DistinctOperations: distinct, DistinctRelated: related}
	if len(b.confirmed) > 0 {
		return 4, "confirmed lure credential reuse", count
	}
	if distinct >= high || related >= high {
		return 3, fmt.Sprintf("%s evidence reached %d related or distinct operations", b.kind, max(distinct, related)), count
	}
	if distinct >= medium {
		return 2, fmt.Sprintf("%s evidence reached %d distinct operations", b.kind, distinct), count
	}
	if len(b.exposures) >= low {
		return 1, fmt.Sprintf("%s evidence reached %d non-duplicate exposures", b.kind, len(b.exposures)), count
	}
	return 0, "", count
}

func withinWindow(values []time.Time, now time.Time, window time.Duration) []time.Time {
	kept := values[:0]
	for _, seen := range values {
		if now.Sub(seen) <= window {
			kept = append(kept, seen)
		}
	}
	return kept
}

func (t *Tracker) evict(now time.Time) {
	for len(t.buckets) > t.limit {
		var oldestKey string
		var oldest time.Time
		for key, b := range t.buckets {
			if oldestKey == "" || b.lastSeen.Before(oldest) {
				oldestKey, oldest = key, b.lastSeen
			}
		}
		delete(t.buckets, oldestKey)
	}
	for key, b := range t.buckets {
		if now.Sub(b.lastSeen) > 4*t.cfg.Window.Duration {
			delete(t.buckets, key)
		}
	}
}

func attributionSummary(attributions []Attribution) string {
	if len(attributions) == 0 {
		return "none"
	}
	kinds := map[string]bool{}
	for _, attribution := range attributions {
		kinds[attribution.Kind] = true
	}
	ordered := make([]string, 0, len(kinds))
	for _, kind := range []string{"session", "canary", "ip"} {
		if kinds[kind] {
			ordered = append(ordered, kind)
		}
	}
	if len(ordered) == 1 && ordered[0] == "ip" {
		return "ip_only"
	}
	return strings.Join(ordered, "_and_")
}

func observedConfidence(hypothetical bool) string {
	if hypothetical {
		return "hypothetical"
	}
	return "observed"
}

func unique(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if !seen[value] && value != "" {
			seen[value] = true
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out
}

func max(left, right int) int {
	if left > right {
		return left
	}
	return right
}

func newID() string {
	data := make([]byte, 12)
	if _, err := rand.Read(data); err != nil {
		return fmt.Sprintf("alert-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(data)
}
