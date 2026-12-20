package zcash_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"zecaccess/internal/zcash"
	"zecaccess/internal/zcash/mock"
	"zecaccess/internal/zcash/rpc"
)

func runAdapterContract(t *testing.T, adapter zcash.ZcashAdapter) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1. Health
	if err := adapter.Health(ctx); err != nil {
		t.Fatalf("Health check failed: %v", err)
	}

	// 2. Info
	net, tip, err := adapter.Info(ctx)
	if err != nil {
		t.Fatalf("Info failed: %v", err)
	}
	if net == "" {
		t.Fatal("expected non-empty network name")
	}
	if tip < 0 {
		t.Fatalf("expected non-negative tip, got %d", tip)
	}

	// 3. PayToAddress
	addr, err := adapter.PayToAddress(ctx)
	if err != nil {
		t.Fatalf("PayToAddress failed: %v", err)
	}
	if addr == "" {
		t.Fatal("expected non-empty receive address")
	}

	// 4. ListIncoming
	notes, err := adapter.ListIncoming(ctx, 0)
	if err != nil {
		t.Fatalf("ListIncoming failed: %v", err)
	}
	_ = notes
}

func TestContract_MockAdapter(t *testing.T) {
	m := mock.NewMockAdapter("contract-test-seed", "regtest")
	runAdapterContract(t, m)

	// Test simulated payment and mining
	memo := []byte("ZA1:testmemo123")
	note, err := m.Pay(memo, 50000)
	if err != nil {
		t.Fatalf("mock pay failed: %v", err)
	}
	if note.TxID == "" {
		t.Fatal("expected non-empty txid")
	}
	if note.AmountZat != 50000 {
		t.Fatalf("expected 50000 zat, got %d", note.AmountZat)
	}

	// Mine 2 blocks
	newTip := m.Mine(2)
	notes, err := m.ListIncoming(context.Background(), 0)
	if err != nil {
		t.Fatalf("ListIncoming failed: %v", err)
	}
	if len(notes) != 1 {
		t.Fatalf("expected 1 note, got %d", len(notes))
	}
	if notes[0].Confirmations < 2 {
		t.Fatalf("expected confirmations >= 2, got %d (tip %d)", notes[0].Confirmations, newTip)
	}

	// Test Unhealthy fail-closed behavior
	m.SetHealthy(false)
	ctx := context.Background()
	if err := m.Health(ctx); !errors.Is(err, zcash.ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable when unhealthy, got %v", err)
	}
	if _, _, err := m.Info(ctx); !errors.Is(err, zcash.ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable when unhealthy, got %v", err)
	}
	if _, err := m.ListIncoming(ctx, 0); !errors.Is(err, zcash.ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable when unhealthy, got %v", err)
	}
}

func TestContract_RPCAdapter(t *testing.T) {
	if os.Getenv("ADAPTER_UNDER_TEST") != "rpc" {
		t.Skip("skipping RPCAdapter contract test; set ADAPTER_UNDER_TEST=rpc to enable")
	}

	cfg := rpc.Config{
		URL:          os.Getenv("RPC_URL"),
		User:         os.Getenv("RPC_USER"),
		Password:     os.Getenv("RPC_PASS"),
		PayToAddress: os.Getenv("PAY_TO_ADDRESS"),
		IVK:          os.Getenv("IVK"),
	}

	adapter, err := rpc.NewRPCAdapter(cfg)
	if err != nil {
		t.Fatalf("failed to create RPC adapter: %v", err)
	}

	runAdapterContract(t, adapter)
}

func TestRPCAdapter_RejectsSpendingKey(t *testing.T) {
	cfg := rpc.Config{
		URL: "http://127.0.0.1:18232",
		IVK: "secret-extended-key-main1xyz",
	}
	_, err := rpc.NewRPCAdapter(cfg)
	if !errors.Is(err, rpc.ErrSpendingKeyRejected) {
		t.Fatalf("expected ErrSpendingKeyRejected, got %v", err)
	}
}
