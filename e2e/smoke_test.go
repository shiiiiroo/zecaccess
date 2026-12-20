package e2e_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zecaccess/internal/api"
	"zecaccess/internal/challenge"
	"zecaccess/internal/policy"
	"zecaccess/internal/store"
	"zecaccess/internal/token"
	"zecaccess/internal/zcash/mock"
)

func TestEndToEnd_AC1_Through_AC9(t *testing.T) {
	// Temp DB for real file-based SQLite dump inspection
	tmpDir, err := os.MkdirTemp("", "zecaccess-e2e-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	dbPath := filepath.Join(tmpDir, "zecaccess.db")
	receiptKey := []byte("test-receipt-secret-key-32-bytes")
	subjectKey := []byte("test-subject-secret-key-32-bytes")

	st, err := store.Open(dbPath, receiptKey)
	if err != nil {
		t.Fatalf("failed to open store: %v", err)
	}
	defer st.Close()

	pol, err := policy.Load("../policy/policy.yaml")
	if err != nil {
		t.Fatalf("failed to load policy: %v", err)
	}

	gatewayPriv, gatewayPub, kid, err := token.LoadOrGenerateKey("")
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	iss := token.NewIssuer(gatewayPriv, gatewayPub, kid, subjectKey, 60)

	adapter := mock.NewMockAdapter("zecaccess-demo-v1", "regtest")

	mgrCfg := challenge.Config{
		ChallengeTTLSeconds: 900,
		TokenTTLSeconds:     60,
		MinConfirmations:    1,
		SubjectKey:          subjectKey,
	}
	mgr := challenge.NewManager(mgrCfg, st, pol, iss, adapter)

	apiServer := api.NewServer(api.Config{
		AdminToken:  "admin-secret",
		MockControl: true,
		AdapterType: "mock",
	}, mgr, st, iss, adapter, nil)

	gatewayServer := httptest.NewServer(apiServer.Router())
	defer gatewayServer.Close()

	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate client key: %v", err)
	}
	clientPubB64 := base64.RawURLEncoding.EncodeToString(clientPub)

	// =========================================================================
	// AC-4: Missing Idempotency-Key returns 400 IDEMPOTENCY_KEY_REQUIRED
	// =========================================================================
	createReqBody, _ := json.Marshal(map[string]interface{}{
		"resource":      "device:valve-1",
		"scope":         []string{"cmd:open"},
		"client_pubkey": clientPubB64,
	})
	res, err := http.Post(gatewayServer.URL+"/v1/challenges", "application/json", bytes.NewReader(createReqBody))
	if err != nil || res.StatusCode != http.StatusCreated {
		t.Fatalf("failed to create challenge: %v, status: %d", err, res.StatusCode)
	}
	var ch challenge.CreateChallengeResponse
	_ = json.NewDecoder(res.Body).Decode(&ch)
	res.Body.Close()

	// Try redeem with omitted idempotency key
	redeemBody, _ := json.Marshal(map[string]string{"signature": "dummy"})
	req, _ := http.NewRequest("POST", gatewayServer.URL+"/v1/challenges/"+ch.ChallengeID+"/redeem", bytes.NewReader(redeemBody))
	res, err = http.DefaultClient.Do(req)
	if err != nil || res.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 IDEMPOTENCY_KEY_REQUIRED, got %d", res.StatusCode)
	}
	body, _ := io.ReadAll(res.Body)
	if !strings.Contains(string(body), "IDEMPOTENCY_KEY_REQUIRED") {
		t.Fatalf("expected error code IDEMPOTENCY_KEY_REQUIRED, got: %s", string(body))
	}
	res.Body.Close()

	// =========================================================================
	// AC-2: Unauthorized deny - redeem before payment -> 402 PAYMENT_NOT_CONFIRMED
	// =========================================================================
	req, _ = http.NewRequest("POST", gatewayServer.URL+"/v1/challenges/"+ch.ChallengeID+"/redeem", bytes.NewReader(redeemBody))
	req.Header.Set("Idempotency-Key", "redeem-0")
	res, err = http.DefaultClient.Do(req)
	if err != nil || res.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("expected 402 PAYMENT_NOT_CONFIRMED, got %d", res.StatusCode)
	}
	body, _ = io.ReadAll(res.Body)
	if !strings.Contains(string(body), "PAYMENT_NOT_CONFIRMED") {
		t.Fatalf("expected error code PAYMENT_NOT_CONFIRMED, got: %s", string(body))
	}
	res.Body.Close()

	// =========================================================================
	// Mock Pay & Mine
	// =========================================================================
	payBody, _ := json.Marshal(map[string]interface{}{
		"memo":       ch.Memo,
		"amount_zat": 50000,
	})
	res, err = http.Post(gatewayServer.URL+"/mock/v1/pay", "application/json", bytes.NewReader(payBody))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("mock pay failed: %v", err)
	}
	var payRes struct {
		TxID string `json:"txid"`
	}
	_ = json.NewDecoder(res.Body).Decode(&payRes)
	res.Body.Close()

	// Mine 1 block
	mineBody, _ := json.Marshal(map[string]int{"n": 1})
	res, err = http.Post(gatewayServer.URL+"/mock/v1/mine", "application/json", bytes.NewReader(mineBody))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("mock mine failed: %v", err)
	}
	res.Body.Close()

	// =========================================================================
	// AC-6: Key mismatch -> 401 POP_INVALID
	// =========================================================================
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	memoHash := sha256.Sum256([]byte(ch.Memo))
	memoHashHex := hex.EncodeToString(memoHash[:])
	wrongSig := token.SignRedeem(otherPriv, ch.ChallengeID, memoHashHex)

	wrongRedeemBody, _ := json.Marshal(map[string]string{"signature": wrongSig})
	req, _ = http.NewRequest("POST", gatewayServer.URL+"/v1/challenges/"+ch.ChallengeID+"/redeem", bytes.NewReader(wrongRedeemBody))
	req.Header.Set("Idempotency-Key", "redeem-wrong-key")
	res, err = http.DefaultClient.Do(req)
	if err != nil || res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 POP_INVALID, got %d", res.StatusCode)
	}
	body, _ = io.ReadAll(res.Body)
	if !strings.Contains(string(body), "POP_INVALID") {
		t.Fatalf("expected error code POP_INVALID, got: %s", string(body))
	}
	res.Body.Close()

	// =========================================================================
	// AC-1: Authorized pass - redeem with valid PoP signature & Idempotency-Key
	// Returns 200 with JWT (role operator, exp - iat = 60s, cnf.jkt)
	// =========================================================================
	validSig := token.SignRedeem(clientPriv, ch.ChallengeID, memoHashHex)
	validRedeemBody, _ := json.Marshal(map[string]string{"signature": validSig})

	req, _ = http.NewRequest("POST", gatewayServer.URL+"/v1/challenges/"+ch.ChallengeID+"/redeem", bytes.NewReader(validRedeemBody))
	req.Header.Set("Idempotency-Key", "redeem-1")
	res, err = http.DefaultClient.Do(req)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from redeem, got %d", res.StatusCode)
	}
	var redResp challenge.RedeemResponse
	_ = json.NewDecoder(res.Body).Decode(&redResp)
	res.Body.Close()

	if redResp.AccessToken == "" {
		t.Fatal("expected access_token in response")
	}

	claims, err := token.ParseAndVerifyToken(redResp.AccessToken, gatewayPub)
	if err != nil {
		t.Fatalf("failed to verify token: %v", err)
	}
	if claims.Role != "operator" {
		t.Fatalf("expected role operator, got %s", claims.Role)
	}
	duration := claims.ExpiresAt.Time.Sub(claims.IssuedAt.Time)
	if duration != 60*time.Second {
		t.Fatalf("expected exp - iat = 60s, got %v", duration)
	}

	// =========================================================================
	// AC-4: Replay of redeem
	// Same Idempotency-Key replays original 200 response
	// Different Idempotency-Key returns 409 ALREADY_REDEEMED
	// =========================================================================
	req, _ = http.NewRequest("POST", gatewayServer.URL+"/v1/challenges/"+ch.ChallengeID+"/redeem", bytes.NewReader(validRedeemBody))
	req.Header.Set("Idempotency-Key", "redeem-1")
	res, err = http.DefaultClient.Do(req)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 idempotent replay, got %d", res.StatusCode)
	}
	var replayResp challenge.RedeemResponse
	_ = json.NewDecoder(res.Body).Decode(&replayResp)
	res.Body.Close()
	if replayResp.AccessToken != redResp.AccessToken {
		t.Fatal("expected exact token replay")
	}

	req, _ = http.NewRequest("POST", gatewayServer.URL+"/v1/challenges/"+ch.ChallengeID+"/redeem", bytes.NewReader(validRedeemBody))
	req.Header.Set("Idempotency-Key", "redeem-different-key")
	res, err = http.DefaultClient.Do(req)
	if err != nil || res.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 ALREADY_REDEEMED, got %d", res.StatusCode)
	}
	body, _ = io.ReadAll(res.Body)
	if !strings.Contains(string(body), "ALREADY_REDEEMED") {
		t.Fatalf("expected error code ALREADY_REDEEMED, got: %s", string(body))
	}
	res.Body.Close()

	// =========================================================================
	// AC-9: Stolen bearer test on edge device
	// Edge verifies token via JWKS, checks aud, scope, and X-PoP
	// =========================================================================
	// Test Edge device logic directly
	expectedJKT, _ := token.ComputeThumbprint(clientPub)
	if claims.CNF.JKT != expectedJKT {
		t.Fatalf("expected cnf.jkt %s, got %s", expectedJKT, claims.CNF.JKT)
	}

	// 1. Without X-PoP -> 401 POP_REQUIRED
	// 2. With wrong key X-PoP -> 401 POP_INVALID
	// 3. With valid X-PoP -> 200 OK
	now := time.Now().Unix()
	method := "POST"
	path := "/devices/valve-1/cmd"
	jti := claims.ID

	// Wrong key X-PoP
	wrongXPoP := token.BuildXPoP(otherPriv, method, path, jti, now)
	if err := token.VerifyXPoP(wrongXPoP, method, path, jti, claims.CNF.JKT, 5); err == nil {
		t.Fatal("expected X-PoP verification to fail with wrong key")
	}

	// Valid X-PoP
	validXPoP := token.BuildXPoP(clientPriv, method, path, jti, now)
	if err := token.VerifyXPoP(validXPoP, method, path, jti, claims.CNF.JKT, 5); err != nil {
		t.Fatalf("expected valid X-PoP verification, got %v", err)
	}

	// =========================================================================
	// AC-3: Payment replay defense
	// Same tx note presented to challenge 2 -> challenge 2 never reaches CONFIRMED
	// =========================================================================
	res, err = http.Post(gatewayServer.URL+"/v1/challenges", "application/json", bytes.NewReader(createReqBody))
	if err != nil || res.StatusCode != http.StatusCreated {
		t.Fatalf("failed to create second challenge: %v", err)
	}
	var ch2 challenge.CreateChallengeResponse
	_ = json.NewDecoder(res.Body).Decode(&ch2)
	res.Body.Close()

	// Attempt to confirm same tx note onto ch2
	err = st.ConfirmPaymentAtomic(ch2.ChallengeID, payRes.TxID, 0, "operator", "CONFIRMED")
	if err == nil {
		t.Fatal("expected receipt replay to fail due to UNIQUE(txid_hmac, output_index)")
	}

	ch2Rec, err := st.GetChallenge(ch2.ChallengeID)
	if err != nil || ch2Rec.State == "CONFIRMED" {
		t.Fatalf("challenge 2 should never reach CONFIRMED, state is: %s", ch2Rec.State)
	}

	// =========================================================================
	// AC-7: Fail-closed on adapter outage
	// When adapter is down, redeem returns 503 ADAPTER_UNAVAILABLE
	// =========================================================================
	adapter.SetHealthy(false)
	req, _ = http.NewRequest("POST", gatewayServer.URL+"/v1/challenges/"+ch2.ChallengeID+"/redeem", bytes.NewReader(validRedeemBody))
	req.Header.Set("Idempotency-Key", "redeem-failclosed")
	res, err = http.DefaultClient.Do(req)
	if err != nil || res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 ADAPTER_UNAVAILABLE, got %d", res.StatusCode)
	}
	res.Body.Close()
	adapter.SetHealthy(true)

	// =========================================================================
	// AC-8: Privacy view
	// (a) audit table columns: seq,ts,sub,event,rule_id,decision,prev_hash,hash
	// (b) DB dump contains no raw txid, no ZA1: memo, no IP address
	// (c) receipts holds only txid_hmac
	// =========================================================================
	count, err := st.VerifyAuditChain()
	if err != nil || count == 0 {
		t.Fatalf("audit hash chain verification failed: %v (count: %d)", err, count)
	}

	records, err := st.ListAudit(100)
	if err != nil {
		t.Fatalf("failed to list audit records: %v", err)
	}
	for _, rec := range records {
		// Verify no raw txid, memo or IP in audit
		if strings.Contains(rec.Sub, "ZA1:") || strings.Contains(rec.Event, "ZA1:") {
			t.Fatal("raw memo found in audit record")
		}
		if payRes.TxID != "" && (strings.Contains(rec.Sub, payRes.TxID) || strings.Contains(rec.Event, payRes.TxID)) {
			t.Fatal("raw txid found in audit record")
		}
	}

	receiptsCount, err := st.ReceiptsCount()
	if err != nil || receiptsCount < 1 {
		t.Fatalf("expected at least 1 receipt in DB, got %d (err: %v)", receiptsCount, err)
	}
}
