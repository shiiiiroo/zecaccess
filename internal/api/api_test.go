package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"zecaccess/internal/challenge"
	"zecaccess/internal/policy"
	"zecaccess/internal/store"
	"zecaccess/internal/token"
	"zecaccess/internal/zcash/mock"
)

func setupAPITestServer(t *testing.T) (*Server, *mock.MockAdapter, ed25519.PublicKey, ed25519.PrivateKey) {
	st, err := store.Open(":memory:", []byte("receipt-key-32-bytes-test-key!12"))
	if err != nil {
		t.Fatalf("failed to open store: %v", err)
	}

	pol, err := policy.Load("../../policy/policy.yaml")
	if err != nil {
		t.Fatalf("failed to load policy: %v", err)
	}

	gatewayPriv, gatewayPub, kid, _ := token.LoadOrGenerateKey("")
	subjectKey := []byte("subject-key-32-bytes-test-key!12")
	iss := token.NewIssuer(gatewayPriv, gatewayPub, kid, subjectKey, 60)

	adapter := mock.NewMockAdapter("test-mock-seed-api", "regtest")
	clientPub, clientPriv, _ := ed25519.GenerateKey(rand.Reader)

	cfg := challenge.Config{
		ChallengeTTLSeconds: 900,
		TokenTTLSeconds:     60,
		MinConfirmations:    1,
		SubjectKey:          subjectKey,
	}

	mgr := challenge.NewManager(cfg, st, pol, iss, adapter)

	apiCfg := Config{
		AdminToken:  "test-admin-secret",
		MockControl: true,
		AdapterType: "mock",
	}

	srv := NewServer(apiCfg, mgr, st, iss, adapter, nil)
	return srv, adapter, clientPub, clientPriv
}

func TestAPI_EndToEndFlow(t *testing.T) {
	srv, adapter, clientPub, clientPriv := setupAPITestServer(t)

	// 1. Healthz
	req := httptest.NewRequest("GET", "/healthz", nil)
	w := httptest.NewRecorder()
	srv.Router().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 from healthz, got %d", w.Code)
	}

	// 2. Create Challenge
	clientPubB64 := base64.RawURLEncoding.EncodeToString(clientPub)
	createBody := map[string]interface{}{
		"resource":      "device:valve-1",
		"scope":         []string{"cmd:open"},
		"client_pubkey": clientPubB64,
	}
	bodyJSON, _ := json.Marshal(createBody)

	req = httptest.NewRequest("POST", "/v1/challenges", bytes.NewReader(bodyJSON))
	req.Header.Set("Idempotency-Key", "create-key-1")
	w = httptest.NewRecorder()
	srv.Router().ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 created, got %d: %s", w.Code, w.Body.String())
	}

	var chResp challenge.CreateChallengeResponse
	_ = json.Unmarshal(w.Body.Bytes(), &chResp)

	// Replay create challenge with same idempotency key -> same 200/201 response
	req = httptest.NewRequest("POST", "/v1/challenges", bytes.NewReader(bodyJSON))
	req.Header.Set("Idempotency-Key", "create-key-1")
	w = httptest.NewRecorder()
	srv.Router().ServeHTTP(w, req)
	if w.Code != http.StatusOK && w.Code != http.StatusCreated {
		t.Fatalf("expected 200/201 replay, got %d", w.Code)
	}

	// 3. Mock Pay
	payBody, _ := json.Marshal(map[string]interface{}{
		"memo":       chResp.Memo,
		"amount_zat": 50000,
	})
	req = httptest.NewRequest("POST", "/mock/v1/pay", bytes.NewReader(payBody))
	w = httptest.NewRecorder()
	srv.Router().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 from mock pay, got %d: %s", w.Code, w.Body.String())
	}

	// Mock Mine
	mineBody, _ := json.Marshal(map[string]interface{}{"n": 1})
	req = httptest.NewRequest("POST", "/mock/v1/mine", bytes.NewReader(mineBody))
	w = httptest.NewRecorder()
	srv.Router().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 from mock mine, got %d", w.Code)
	}

	// 4. Redeem without Idempotency-Key -> 400 IDEMPOTENCY_KEY_REQUIRED
	sig := token.SignRedeem(clientPriv, chResp.ChallengeID, "dummy")
	redeemBody, _ := json.Marshal(challenge.RedeemRequest{Signature: sig})

	req = httptest.NewRequest("POST", "/v1/challenges/"+chResp.ChallengeID+"/redeem", bytes.NewReader(redeemBody))
	w = httptest.NewRecorder()
	srv.Router().ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when missing idempotency key, got %d", w.Code)
	}

	// Fetch challenge memo_hash for proper signature
	chRec, err := srv.st.GetChallenge(chResp.ChallengeID)
	if err != nil {
		t.Fatalf("GetChallenge error: %v", err)
	}
	memoHashStr := string(chRec.MemoHash)
	validSig := token.SignRedeem(clientPriv, chResp.ChallengeID, memoHashStr)
	validRedeemBody, _ := json.Marshal(challenge.RedeemRequest{Signature: validSig})

	// 5. Redeem with Idempotency-Key -> 200 OK + JWT
	req = httptest.NewRequest("POST", "/v1/challenges/"+chResp.ChallengeID+"/redeem", bytes.NewReader(validRedeemBody))
	req.Header.Set("Idempotency-Key", "redeem-key-1")
	w = httptest.NewRecorder()
	srv.Router().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 from redeem, got %d: %s", w.Code, w.Body.String())
	}

	var redResp challenge.RedeemResponse
	_ = json.Unmarshal(w.Body.Bytes(), &redResp)
	if redResp.AccessToken == "" {
		t.Fatal("expected access_token in response")
	}

	// Replay redeem with same idempotency key -> same response
	req = httptest.NewRequest("POST", "/v1/challenges/"+chResp.ChallengeID+"/redeem", bytes.NewReader(validRedeemBody))
	req.Header.Set("Idempotency-Key", "redeem-key-1")
	w = httptest.NewRecorder()
	srv.Router().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 replay, got %d", w.Code)
	}
	var replayResp challenge.RedeemResponse
	_ = json.Unmarshal(w.Body.Bytes(), &replayResp)
	if replayResp.AccessToken != redResp.AccessToken {
		t.Fatalf("expected replayed access token to match")
	}

	// Redeem with different idempotency key -> 409 ALREADY_REDEEMED
	req = httptest.NewRequest("POST", "/v1/challenges/"+chResp.ChallengeID+"/redeem", bytes.NewReader(validRedeemBody))
	req.Header.Set("Idempotency-Key", "redeem-key-2")
	w = httptest.NewRecorder()
	srv.Router().ServeHTTP(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict, got %d: %s", w.Code, w.Body.String())
	}

	// 6. Audit Verify
	req = httptest.NewRequest("GET", "/v1/audit/verify", nil)
	req.Header.Set("Authorization", "Bearer test-admin-secret")
	w = httptest.NewRecorder()
	srv.Router().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 from audit verify, got %d: %s", w.Code, w.Body.String())
	}

	var verifyResp struct {
		Valid bool `json:"valid"`
		Count int  `json:"count"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &verifyResp)
	if !verifyResp.Valid || verifyResp.Count == 0 {
		t.Fatalf("expected valid audit chain with count > 0, got: %+v", verifyResp)
	}

	_ = adapter
}
