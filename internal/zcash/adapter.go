package zcash

import (
	"context"
	"errors"
)

var (
	ErrUnavailable = errors.New("zcash adapter unavailable")
)

type Note struct {
	TxID          string // hex
	OutputIndex   uint32
	Pool          string // "orchard" | "sapling"
	AmountZat     uint64
	Memo          []byte // up to 512 bytes, trimmed
	Height        int64
	Confirmations int64
}

type ZcashAdapter interface {
	Info(ctx context.Context) (Network string, Tip int64, err error)
	PayToAddress(ctx context.Context) (string, error) // receive-only address
	ListIncoming(ctx context.Context, sinceHeight int64) ([]Note, error)
	Health(ctx context.Context) error
}
