package store

import (
	"testing"
)

func TestStoreAuditAndReceipts(t *testing.T) {
	receiptKey := []byte("secret-key-32-bytes-test-key123")
	st, err := Open(":memory:", receiptKey)
	if err != nil {
		t.Fatalf("failed to open store: %v", err)
	}
	defer st.Close()

	// Verify audit columns
	var cols string
	err = st.db.QueryRow("SELECT group_concat(name) FROM pragma_table_info('audit')").Scan(&cols)
	if err != nil {
		t.Fatalf("pragma check error: %v", err)
	}
	expectedCols := "seq,ts,sub,event,rule_id,decision,prev_hash,hash"
	if cols != expectedCols {
		t.Fatalf("expected audit columns %q, got %q", expectedCols, cols)
	}

	// Test Challenge
	chal := &ChallengeRecord{
		ID:           "ch_test_1",
		NonceHash:    []byte("noncehash"),
		MemoHash:     []byte("memohash"),
		Resource:     "device:valve-1",
		Scope:        "cmd:open",
		ClientPubkey: []byte("pubkey32bytespubkey32bytes123456"),
		MinAmountZat: 50000,
		State:        "CREATED",
		CreatedAt:    100,
		ExpiresAt:    1000,
		Role:         "",
	}
	if err := st.SaveChallenge(chal); err != nil {
		t.Fatalf("SaveChallenge error: %v", err)
	}

	gotChal, err := st.GetChallenge("ch_test_1")
	if err != nil || gotChal.Resource != "device:valve-1" {
		t.Fatalf("GetChallenge error: %v, got: %+v", err, gotChal)
	}

	// Test Payment confirmation and Receipt
	err = st.ConfirmPaymentAtomic("ch_test_1", "txid123", 0, "operator", "CONFIRMED")
	if err != nil {
		t.Fatalf("ConfirmPaymentAtomic error: %v", err)
	}

	// Replay of same payment note must fail!
	err = st.ConfirmPaymentAtomic("ch_test_2", "txid123", 0, "operator", "CONFIRMED")
	if err == nil {
		t.Fatal("expected duplicate receipt insertion to fail due to unique constraint")
	}

	// Test Audit chaining
	rec1, err := st.RecordAudit("sub_1", "CHALLENGE_CREATED", "none", "ALLOW")
	if err != nil {
		t.Fatalf("RecordAudit 1 error: %v", err)
	}
	if rec1.Seq != 1 {
		t.Fatalf("expected seq 1, got %d", rec1.Seq)
	}

	rec2, err := st.RecordAudit("sub_1", "TOKEN_ISSUED", "actuate-device", "ALLOW")
	if err != nil {
		t.Fatalf("RecordAudit 2 error: %v", err)
	}
	if rec2.Seq != 2 {
		t.Fatalf("expected seq 2, got %d", rec2.Seq)
	}

	count, err := st.VerifyAuditChain()
	if err != nil {
		t.Fatalf("VerifyAuditChain failed: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected 2 verified records, got %d", count)
	}

	// Test Tamper detection
	_, err = st.db.Exec("UPDATE audit SET decision = 'DENY' WHERE seq = 1")
	if err != nil {
		t.Fatalf("tamper update error: %v", err)
	}
	_, err = st.VerifyAuditChain()
	if err == nil {
		t.Fatal("expected VerifyAuditChain to fail after tampering")
	}
}

func TestStoreIdempotency(t *testing.T) {
	receiptKey := []byte("secret-key-32-bytes-test-key123")
	st, err := Open(":memory:", receiptKey)
	if err != nil {
		t.Fatalf("failed to open store: %v", err)
	}
	defer st.Close()

	key := "idem-key-1"
	route := "/v1/challenges"
	bodyHash := []byte("bodyhash1")
	resp := []byte(`{"challenge_id":"123"}`)

	if err := st.SaveIdem(key, route, bodyHash, resp); err != nil {
		t.Fatalf("SaveIdem error: %v", err)
	}

	rec, err := st.GetIdem(key, route)
	if err != nil {
		t.Fatalf("GetIdem error: %v", err)
	}
	if string(rec.Response) != string(resp) {
		t.Fatalf("unexpected response: %s", rec.Response)
	}

	_, err = st.GetIdem("nonexistent", route)
	if err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}
