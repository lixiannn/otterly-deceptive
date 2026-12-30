package canary

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultRegistryEntries = 8192
	defaultCanaryTTL       = 24 * time.Hour
	tokenBytes             = 32
	maxTokenCandidates     = 16
)

type SessionClaims struct {
	Session string
	Issued  int64
	Expires int64
}

type ContainmentClaims struct {
	Session  string
	Expires  int64
	Absolute int64
}

type CanaryClaims struct {
	Session  string
	Canary   string
	Issued   int64
	Purpose  string
	SourceID string
}

type Credential struct {
	Session  string
	ID       string
	Scheme   string
	Purpose  string
	SourceID string
}

type issuedRecord struct {
	kind     string
	session  string
	id       string
	scheme   string
	purpose  string
	sourceID string
	issued   int64
	expires  int64
	absolute int64
}

type Codec struct {
	mu         sync.Mutex
	sessionKey []byte
	canaryKey  []byte
	canaryTTL  time.Duration
	capacity   int
	records    map[[tokenBytes]byte]issuedRecord
}

func ParseKey(value string) ([]byte, error) {
	key := []byte(value)
	if strings.HasPrefix(value, "base64:") {
		encoded := strings.TrimSpace(strings.TrimPrefix(value, "base64:"))
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(encoded)
		}
		if err != nil {
			return nil, fmt.Errorf("decode base64 signing key: %w", err)
		}
		key = decoded
	}
	if len(key) < tokenBytes {
		return nil, fmt.Errorf("signing key must contain at least 32 bytes")
	}
	return append([]byte(nil), key...), nil
}

func New(sessionKey, canaryKey []byte) (*Codec, error) {
	return NewWithOptions(sessionKey, canaryKey, defaultRegistryEntries, defaultCanaryTTL)
}

func NewWithOptions(sessionKey, canaryKey []byte, capacity int, canaryTTL time.Duration) (*Codec, error) {
	if len(sessionKey) < tokenBytes || len(canaryKey) < tokenBytes {
		return nil, fmt.Errorf("signing keys must each contain at least 32 bytes")
	}
	if bytes.Equal(sessionKey, canaryKey) {
		return nil, fmt.Errorf("session and canary signing keys must differ")
	}
	if capacity < 1 {
		return nil, fmt.Errorf("credential registry capacity must be positive")
	}
	if canaryTTL <= 0 {
		return nil, fmt.Errorf("canary TTL must be positive")
	}
	return &Codec{
		sessionKey: append([]byte(nil), sessionKey...), canaryKey: append([]byte(nil), canaryKey...),
		canaryTTL: canaryTTL, capacity: capacity, records: map[[tokenBytes]byte]issuedRecord{},
	}, nil
}

func (c *Codec) MintSession(session string, now time.Time, ttl time.Duration) (string, SessionClaims, error) {
	claims := SessionClaims{Session: session, Issued: now.Unix(), Expires: now.Add(ttl).Unix()}
	token, err := c.issue("session", c.sessionKey, issuedRecord{kind: "session", session: session, issued: claims.Issued, expires: claims.Expires}, now)
	return token, claims, err
}

func (c *Codec) VerifySession(value string, now time.Time) (SessionClaims, error) {
	record, err := c.lookup(value, "session", now)
	if err != nil || record.session == "" {
		return SessionClaims{}, fmt.Errorf("session is expired or invalid")
	}
	return SessionClaims{Session: record.session, Issued: record.issued, Expires: record.expires}, nil
}

func (c *Codec) MintContainment(session string, now time.Time, ttl, absoluteTTL time.Duration) (string, ContainmentClaims, error) {
	claims := ContainmentClaims{Session: session, Expires: now.Add(ttl).Unix(), Absolute: now.Add(absoluteTTL).Unix()}
	token, err := c.issue("containment", c.sessionKey, issuedRecord{kind: "containment", session: session, expires: claims.Expires, absolute: claims.Absolute}, now)
	return token, claims, err
}

func (c *Codec) VerifyContainment(value string, now time.Time) (ContainmentClaims, error) {
	record, err := c.lookup(value, "containment", now)
	if err != nil || record.session == "" || record.absolute <= now.Unix() {
		return ContainmentClaims{}, fmt.Errorf("containment token is expired or invalid")
	}
	return ContainmentClaims{Session: record.session, Expires: record.expires, Absolute: record.absolute}, nil
}

func (c *Codec) MintCanary(session, canaryID string, now time.Time) (string, CanaryClaims, error) {
	return c.MintCredential(session, canaryID, "", now)
}

func (c *Codec) MintCredential(session, canaryID, scheme string, now time.Time) (string, CanaryClaims, error) {
	return c.MintCredentialWithMetadata(session, canaryID, scheme, "lure", "", now)
}

func (c *Codec) MintCredentialWithMetadata(session, canaryID, scheme, purpose, sourceID string, now time.Time) (string, CanaryClaims, error) {
	if purpose == "" {
		purpose = "lure"
	}
	claims := CanaryClaims{Session: session, Canary: canaryID, Issued: now.Unix(), Purpose: purpose, SourceID: sourceID}
	record := issuedRecord{kind: "canary", session: session, id: canaryID, scheme: scheme, purpose: purpose, sourceID: sourceID, issued: claims.Issued, expires: now.Add(c.canaryTTL).Unix()}
	token, err := c.issue("canary", c.canaryKey, record, now)
	return token, claims, err
}

func (c *Codec) VerifyCredential(value string, now time.Time) (Credential, error) {
	record, err := c.lookup(value, "canary", now)
	if err != nil || record.session == "" || record.id == "" {
		return Credential{}, fmt.Errorf("credential is expired or invalid")
	}
	return Credential{Session: record.session, ID: record.id, Scheme: record.scheme, Purpose: record.purpose, SourceID: record.sourceID}, nil
}

func (c *Codec) FindCanaries(data []byte) []CanaryClaims {
	return c.FindCanariesAt(data, time.Now())
}

func (c *Codec) FindCanariesAt(data []byte, now time.Time) []CanaryClaims {
	candidates := tokenCandidates(data)
	out := make([]CanaryClaims, 0, 1)
	for _, candidate := range candidates {
		record, err := c.lookup(candidate, "canary", now)
		if err != nil || record.session == "" || record.id == "" {
			continue
		}
		if containsClaim(out, record.id) {
			continue
		}
		out = append(out, CanaryClaims{Session: record.session, Canary: record.id, Issued: record.issued, Purpose: record.purpose, SourceID: record.sourceID})
		if len(out) == maxTokenCandidates {
			break
		}
	}
	return out
}

func (c *Codec) issue(kind string, key []byte, record issuedRecord, now time.Time) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(now)
	if len(c.records) >= c.capacity {
		var oldestKey [tokenBytes]byte
		var oldest int64
		for key, candidate := range c.records {
			if oldest == 0 || candidate.issued < oldest || candidate.issued == oldest && candidate.expires < c.records[oldestKey].expires {
				oldestKey, oldest = key, candidate.issued
			}
		}
		if oldest != 0 {
			delete(c.records, oldestKey)
		} else {
			return "", fmt.Errorf("credential registry capacity reached")
		}
	}
	nonce := make([]byte, tokenBytes)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate credential: %w", err)
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(kind))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write(nonce)
	token := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	c.records[hashToken(token)] = record
	return token, nil
}

func (c *Codec) lookup(token, kind string, now time.Time) (issuedRecord, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(now)
	record, ok := c.records[hashToken(token)]
	if !ok || record.kind != kind || record.expires <= now.Unix() {
		return issuedRecord{}, fmt.Errorf("invalid credential")
	}
	return record, nil
}

func (c *Codec) prune(now time.Time) {
	nowUnix := now.Unix()
	for key, record := range c.records {
		if record.expires <= nowUnix || record.absolute > 0 && record.absolute <= nowUnix {
			delete(c.records, key)
		}
	}
}

func hashToken(token string) [tokenBytes]byte {
	return sha256.Sum256([]byte(token))
}

func tokenCandidates(data []byte) []string {
	out := make([]string, 0, 2)
	seen := map[string]bool{}
	start := -1
	for index, value := range data {
		if isTokenByte(value) {
			if start < 0 {
				start = index
			}
			continue
		}
		if start >= 0 {
			addCandidate(&out, seen, data[start:index])
			start = -1
		}
	}
	if start >= 0 {
		addCandidate(&out, seen, data[start:])
	}
	return out
}

func addCandidate(out *[]string, seen map[string]bool, candidate []byte) {
	if len(candidate) < 40 || len(candidate) > 128 || seen[string(candidate)] {
		return
	}
	seen[string(candidate)] = true
	*out = append(*out, string(candidate))
}

func containsClaim(values []CanaryClaims, id string) bool {
	for _, value := range values {
		if value.Canary == id {
			return true
		}
	}
	return false
}

func isTokenByte(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value >= '0' && value <= '9' || value == '-' || value == '_'
}

func SortedIDs(values []CanaryClaims) []string {
	ids := make([]string, 0, len(values))
	for _, value := range values {
		ids = append(ids, value.Canary)
	}
	sort.Strings(ids)
	return ids
}
