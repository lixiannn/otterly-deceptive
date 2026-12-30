package canary

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func testKeys() ([]byte, []byte) {
	return []byte("0123456789abcdef0123456789abcdef"), []byte("fedcba9876543210fedcba9876543210")
}

func TestSignedTokensAndTamperDetection(t *testing.T) {
	sessionKey, canaryKey := testKeys()
	codec, err := New(sessionKey, canaryKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()

	session, _, err := codec.MintSession("session-a", now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := codec.VerifySession(session, now.Add(30*time.Minute))
	if err != nil || claims.Session != "session-a" {
		t.Fatalf("VerifySession() = %+v, %v", claims, err)
	}
	if _, err := codec.VerifySession(session, now.Add(2*time.Hour)); err == nil {
		t.Fatal("expired session was accepted")
	}
	if _, err := codec.VerifySession(session+"x", now); err == nil {
		t.Fatal("tampered session was accepted")
	}

	containment, _, err := codec.MintContainment("session-a", now, 10*time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := codec.VerifyContainment(containment, now.Add(5*time.Minute)); err != nil {
		t.Fatalf("VerifyContainment() error = %v", err)
	}
	if _, err := codec.VerifyContainment(containment, now.Add(2*time.Hour)); err == nil {
		t.Fatal("expired containment was accepted")
	}
}

func TestCanaryReplayScanAndKeyParsing(t *testing.T) {
	sessionKey, canaryKey := testKeys()
	codec, _ := New(sessionKey, canaryKey)
	now := time.Now()
	token, _, err := codec.MintCanary("session-a", "canary-1", now)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"Authorization":"Bearer ` + token + `"}`)
	found := codec.FindCanaries(payload)
	if len(found) != 1 || found[0].Session != "session-a" || found[0].Canary != "canary-1" {
		t.Fatalf("FindCanaries() = %+v", found)
	}
	other, _ := New(sessionKey, []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
	if len(other.FindCanaries(payload)) != 0 {
		t.Fatal("canary verified with the wrong key")
	}

	raw := "raw-signing-secret-that-is-over-32-bytes"
	if key, err := ParseKey(raw); err != nil || string(key) != raw {
		t.Fatalf("ParseKey(raw) = %q, %v", key, err)
	}
	encoded := "base64:" + base64.StdEncoding.EncodeToString([]byte(raw))
	if key, err := ParseKey(encoded); err != nil || string(key) != raw {
		t.Fatalf("ParseKey(base64) = %q, %v", key, err)
	}
	if _, err := ParseKey(strings.Repeat("x", 31)); err == nil {
		t.Fatal("short signing key was accepted")
	}
}

func TestOpaqueCredentialsUseBoundedEphemeralRegistry(t *testing.T) {
	sessionKey, canaryKey := testKeys()
	now := time.Unix(1_800_000_000, 0).UTC()
	codec, err := NewWithOptions(sessionKey, canaryKey, 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	token, claims, err := codec.MintCredential("session-a", "issuer-record-9", "bearerAuth", now)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Session != "session-a" || claims.Canary != "issuer-record-9" {
		t.Fatalf("MintCredential() claims = %+v", claims)
	}
	if len(token) != 43 || strings.HasPrefix(token, "dcn1") || strings.Contains(token, ".") {
		t.Fatalf("token is not a bounded opaque value: %q", token)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) != 32 {
		t.Fatalf("opaque token encoding = %d bytes, %v", len(decoded), err)
	}
	credential, err := codec.VerifyCredential(token, now.Add(30*time.Minute))
	if err != nil || credential.Session != "session-a" || credential.ID != "issuer-record-9" || credential.Scheme != "bearerAuth" {
		t.Fatalf("VerifyCredential() = %+v, %v", credential, err)
	}
	if _, err := codec.VerifySession(token, now); err == nil {
		t.Fatal("canary credential was accepted as a session cookie")
	}
	found := codec.FindCanariesAt([]byte(`{"Authorization":"Bearer `+token+`"}`), now)
	if len(found) != 1 || found[0].Canary != "issuer-record-9" || found[0].Session != "session-a" {
		t.Fatalf("FindCanariesAt() = %+v", found)
	}

	replacement, _, err := codec.MintCredential("session-a", "issuer-record-10", "bearerAuth", now)
	if err != nil {
		t.Fatalf("registry eviction failed: %v", err)
	}
	if _, err := codec.VerifyCredential(token, now.Add(time.Minute)); err == nil {
		t.Fatal("oldest credential survived registry eviction")
	}
	if _, err := codec.VerifyCredential(replacement, now.Add(time.Minute)); err != nil {
		t.Fatalf("replacement credential was not retained: %v", err)
	}
	restarted, err := NewWithOptions(sessionKey, canaryKey, 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.VerifyCredential(replacement, now.Add(time.Minute)); err == nil {
		t.Fatal("credential survived registry restart")
	}
	expired := now.Add(2 * time.Hour)
	if _, err := codec.VerifyCredential(token, expired); err == nil {
		t.Fatal("expired credential was accepted")
	}
	if _, _, err := codec.MintCredential("session-a", "issuer-record-11", "bearerAuth", expired); err != nil {
		t.Fatalf("expired registry entry was not reclaimed: %v", err)
	}
}
