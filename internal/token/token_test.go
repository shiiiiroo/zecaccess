package token

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func TestTokenIssueAndVerify(t *testing.T) {
	priv, pub, kid, err := LoadOrGenerateKey("")
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	subjectKey := []byte("test-subject-key-32-bytes-long!")
	iss := NewIssuer(priv, pub, kid, subjectKey, 60)

	clientPub, clientPriv, _ := ed25519.GenerateKey(rand.Reader)
	tok, ttl, err := iss.IssueToken("ch_123", "device:valve-1", "operator", []string{"cmd:open"}, clientPub, "policyhash123")
	if err != nil {
		t.Fatalf("failed to issue token: %v", err)
	}
	if ttl != 60 {
		t.Fatalf("expected ttl 60, got %d", ttl)
	}

	claims, err := ParseAndVerifyToken(tok, pub)
	if err != nil {
		t.Fatalf("failed to verify token: %v", err)
	}

	if claims.Role != "operator" {
		t.Fatalf("expected role operator, got %s", claims.Role)
	}
	if len(claims.Audience) == 0 || claims.Audience[0] != "device:valve-1" {
		t.Fatalf("expected aud device:valve-1, got %v", claims.Audience)
	}
	if len(claims.Scope) == 0 || claims.Scope[0] != "cmd:open" {
		t.Fatalf("expected scope [cmd:open], got %v", claims.Scope)
	}

	expectedJKT, _ := ComputeThumbprint(clientPub)
	if claims.CNF.JKT != expectedJKT {
		t.Fatalf("expected cnf.jkt %s, got %s", expectedJKT, claims.CNF.JKT)
	}

	duration := claims.ExpiresAt.Time.Sub(claims.IssuedAt.Time)
	if duration != 60*time.Second {
		t.Fatalf("expected exp - iat = 60s, got %v", duration)
	}

	// Test PoP for Redeem
	challengeID := "ch_123"
	memoHash := "abcdef1234567890"
	sig := SignRedeem(clientPriv, challengeID, memoHash)

	if err := VerifyPoPSignature(clientPub, challengeID, memoHash, sig); err != nil {
		t.Fatalf("expected valid PoP signature, got err: %v", err)
	}

	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := VerifyPoPSignature(otherPub, challengeID, memoHash, sig); err == nil {
		t.Fatal("expected failure with mismatched key, but got success")
	}

	// Test X-PoP for Edge
	method := "POST"
	path := "/devices/valve-1/cmd"
	jti := claims.ID
	now := time.Now().Unix()

	xPop := BuildXPoP(clientPriv, method, path, jti, now)
	if err := VerifyXPoP(xPop, method, path, jti, claims.CNF.JKT, 5); err != nil {
		t.Fatalf("expected valid X-PoP, got err: %v", err)
	}

	// Stale timestamp
	staleXPop := BuildXPoP(clientPriv, method, path, jti, now-10)
	if err := VerifyXPoP(staleXPop, method, path, jti, claims.CNF.JKT, 5); err == nil {
		t.Fatal("expected stale timestamp error, got nil")
	}

	// Stolen token / key mismatch
	_, otherClientPriv, _ := ed25519.GenerateKey(rand.Reader)
	otherXPop := BuildXPoP(otherClientPriv, method, path, jti, now)
	if err := VerifyXPoP(otherXPop, method, path, jti, claims.CNF.JKT, 5); err == nil {
		t.Fatal("expected invalid thumbprint error, got nil")
	}
}
