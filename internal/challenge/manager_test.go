package challenge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"zecaccess/internal/policy"
	"zecaccess/internal/store"
	"zecaccess/internal/token"
	"zecaccess/internal/zcash/mock"
)

func setupTestManager(t *testing.T) (*Manager, *mock.MockAdapter, ed25519.PublicKey, ed25519.PrivateKey) {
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

	adapter := mock.NewMockAdapter("test-mock-seed-1", "regtest")

	clientPub, clientPriv, _ := ed25519.GenerateKey(rand.Reader)

	cfg := Config{
		ChallengeTTLSeconds: 900,
		TokenTTLSeconds:     60,
		MinConfirmations:    1,
		SubjectKey:          subjectKey,
	}

	mgr := NewManager(cfg, st, pol, iss, adapter)
	return mgr, adapter, clientPub, clientPriv
}

func TestChallengeLifecycle(t *testing.T) {
	mgr, adapter, clientPub, clientPriv := setupTestManager(t)
	ctx := context.Background()

	clientPubB64 := base64.RawURLEncoding.EncodeToString(clientPub)
	createReq := CreateChallengeRequest{
		Resource:     "device:valve-1",
		Scope:        []string{"cmd:open"},
		ClientPubkey: clientPubB64,
	}

	resp, err := mgr.CreateChallenge(ctx, createReq)
	if err != nil {
		t.Fatalf("CreateChallenge failed: %v", err)
	}
	if resp.MinAmountZat != 50000 {
		t.Fatalf("expected min amount 50000, got %d", resp.MinAmountZat)
	}
	if resp.State != "CREATED" {
		t.Fatalf("expected state CREATED, got %s", resp.State)
	}

	// 1. Redeem before payment -> PAYMENT_NOT_CONFIRMED
	redeemReq := RedeemRequest{
		Signature: "invalidsig",
	}
	_, err = mgr.Redeem(ctx, resp.ChallengeID, redeemReq)
	if !errors.Is(err, ErrPaymentNotConfirmed) {
		t.Fatalf("expected ErrPaymentNotConfirmed, got %v", err)
	}

	// 2. Pay into mock adapter
	note, err := adapter.Pay([]byte(resp.Memo), 50000)
	if err != nil {
		t.Fatalf("mock pay failed: %v", err)
	}

	// Unmined note (0 confs) -> state becomes PAYMENT_SEEN
	_ = mgr.DetectPayments(ctx)
	chRec, _ := mgr.GetChallenge(ctx, resp.ChallengeID)
	if chRec.State != "PAYMENT_SEEN" {
		t.Fatalf("expected PAYMENT_SEEN, got %s", chRec.State)
	}

	// Mine 1 block (1 conf) -> state becomes CONFIRMED
	adapter.Mine(1)
	_ = mgr.DetectPayments(ctx)
	chRec, _ = mgr.GetChallenge(ctx, resp.ChallengeID)
	if chRec.State != "CONFIRMED" {
		t.Fatalf("expected CONFIRMED, got %s", chRec.State)
	}
	if chRec.Role != "operator" {
		t.Fatalf("expected role operator, got %s", chRec.Role)
	}

	// 3. Redeem with invalid signature -> POP_INVALID
	redeemReq.Signature = "bad_signature_value"
	_, err = mgr.Redeem(ctx, resp.ChallengeID, redeemReq)
	if !errors.Is(err, ErrPoPInvalid) {
		t.Fatalf("expected ErrPoPInvalid, got %v", err)
	}

	// 4. Redeem with valid signature -> 200 OK + JWT
	memoHashStr := string(chRec.MemoHash)
	validSig := token.SignRedeem(clientPriv, resp.ChallengeID, memoHashStr)
	redeemReq.Signature = validSig

	redeemResp, err := mgr.Redeem(ctx, resp.ChallengeID, redeemReq)
	if err != nil {
		t.Fatalf("Redeem failed: %v", err)
	}
	if redeemResp.AccessToken == "" || redeemResp.ExpiresIn != 60 {
		t.Fatalf("unexpected redeem response: %+v", redeemResp)
	}

	// 5. Replay of redeem on already redeemed challenge -> ALREADY_REDEEMED
	_, err = mgr.Redeem(ctx, resp.ChallengeID, redeemReq)
	if !errors.Is(err, ErrAlreadyRedeemed) {
		t.Fatalf("expected ErrAlreadyRedeemed, got %v", err)
	}

	// 6. Payment replay attack: another challenge using same txid note
	resp2, err := mgr.CreateChallenge(ctx, createReq)
	if err != nil {
		t.Fatalf("CreateChallenge 2 failed: %v", err)
	}

	// Directly attempt to confirm payment with same txid note
	err = mgr.st.ConfirmPaymentAtomic(resp2.ChallengeID, note.TxID, note.OutputIndex, "operator", "CONFIRMED")
	if err == nil {
		t.Fatal("expected receipt replay to be rejected by unique constraint")
	}
}

func TestChallengeExpiry(t *testing.T) {
	mgr, adapter, clientPub, _ := setupTestManager(t)
	ctx := context.Background()

	// Short TTL
	mgr.cfg.ChallengeTTLSeconds = 1
	clientPubB64 := base64.RawURLEncoding.EncodeToString(clientPub)
	resp, _ := mgr.CreateChallenge(ctx, CreateChallengeRequest{
		Resource:     "device:valve-1",
		Scope:        []string{"cmd:open"},
		ClientPubkey: clientPubB64,
	})

	time.Sleep(2100 * time.Millisecond)

	// Late pay
	_, _ = adapter.Pay([]byte(resp.Memo), 50000)
	adapter.Mine(1)

	_ = mgr.DetectPayments(ctx)
	chRec, _ := mgr.GetChallenge(ctx, resp.ChallengeID)
	if chRec.State != "EXPIRED" {
		t.Fatalf("expected EXPIRED, got %s", chRec.State)
	}

	_, err := mgr.Redeem(ctx, resp.ChallengeID, RedeemRequest{Signature: "sig"})
	if !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}
}
