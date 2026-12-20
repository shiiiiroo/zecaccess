package rpc

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"zecaccess/internal/zcash"
)

var (
	ErrSpendingKeyRejected = errors.New("security violation: spending keys are forbidden, incoming viewing keys only")
)

type Config struct {
	URL          string
	User         string
	Password     string
	PayToAddress string
	IVK          string // incoming viewing key only
	Timeout      time.Duration
}

type RPCAdapter struct {
	cfg        Config
	httpClient *http.Client
}

func NewRPCAdapter(cfg Config) (*RPCAdapter, error) {
	// Key hygiene: reject spending keys explicitly
	if err := validateIVK(cfg.IVK); err != nil {
		return nil, err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	return &RPCAdapter{
		cfg: cfg,
		httpClient: &http.Client{
			Timeout: timeout,
		},
	}, nil
}

func validateIVK(ivk string) error {
	if ivk == "" {
		return nil
	}
	lower := strings.ToLower(ivk)
	// Common Zcash spending key prefixes and indicators
	if strings.HasPrefix(lower, "secret-extended-key") ||
		strings.HasPrefix(lower, "sk") ||
		strings.Contains(lower, "spend") {
		return ErrSpendingKeyRejected
	}
	return nil
}

type jsonRPCRequest struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      string        `json:"id"`
	Method  string        `json:"method"`
	Params  []interface{} `json:"params"`
}

type jsonRPCResponse struct {
	ID     string          `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *jsonRPCError   `json:"error"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (r *RPCAdapter) call(ctx context.Context, method string, params ...interface{}) (json.RawMessage, error) {
	if params == nil {
		params = []interface{}{}
	}

	reqBody, err := json.Marshal(jsonRPCRequest{
		JSONRPC: "1.0",
		ID:      "zecaccess",
		Method:  method,
		Params:  params,
	})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, "POST", r.cfg.URL, bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", zcash.ErrUnavailable, err)
	}
	req.Header.Set("Content-Type", "application/json")
	if r.cfg.User != "" || r.cfg.Password != "" {
		req.SetBasicAuth(r.cfg.User, r.cfg.Password)
	}

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", zcash.ErrUnavailable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 500 {
		return nil, fmt.Errorf("%w: server error %d", zcash.ErrUnavailable, resp.StatusCode)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", zcash.ErrUnavailable, err)
	}

	var rpcResp jsonRPCResponse
	if err := json.Unmarshal(data, &rpcResp); err != nil {
		return nil, fmt.Errorf("%w: %v", zcash.ErrUnavailable, err)
	}

	if rpcResp.Error != nil {
		return nil, fmt.Errorf("rpc error %d: %s", rpcResp.Error.Code, rpcResp.Error.Message)
	}

	return rpcResp.Result, nil
}

func (r *RPCAdapter) Info(ctx context.Context) (string, int64, error) {
	raw, err := r.call(ctx, "getblockchaininfo")
	if err != nil {
		return "", 0, fmt.Errorf("%w: %v", zcash.ErrUnavailable, err)
	}

	var info struct {
		Chain  string `json:"chain"`
		Blocks int64  `json:"blocks"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return "", 0, fmt.Errorf("%w: %v", zcash.ErrUnavailable, err)
	}

	return info.Chain, info.Blocks, nil
}

func (r *RPCAdapter) PayToAddress(ctx context.Context) (string, error) {
	if r.cfg.PayToAddress == "" {
		return "", fmt.Errorf("%w: no pay_to address configured", zcash.ErrUnavailable)
	}
	return r.cfg.PayToAddress, nil
}

func (r *RPCAdapter) ListIncoming(ctx context.Context, sinceHeight int64) ([]zcash.Note, error) {
	// Call z_listreceivedbyaddress with address and minconf 0
	raw, err := r.call(ctx, "z_listreceivedbyaddress", r.cfg.PayToAddress, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", zcash.ErrUnavailable, err)
	}

	type receivedItem struct {
		TxID          string  `json:"txid"`
		Amount        float64 `json:"amount"` // ZEC
		AmountZat     uint64  `json:"amountzat"`
		Memo          string  `json:"memo"` // hex encoded memo
		Confirmations int64   `json:"confirmations"`
		Pool          string  `json:"pool"`
		OutIndex      uint32  `json:"outindex"`
		BlockHeight   int64   `json:"blockheight"`
	}

	var items []receivedItem
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("%w: %v", zcash.ErrUnavailable, err)
	}

	var notes []zcash.Note
	for _, it := range items {
		if it.BlockHeight < sinceHeight && sinceHeight > 0 {
			continue
		}

		zat := it.AmountZat
		if zat == 0 && it.Amount > 0 {
			zat = uint64(it.Amount * 1e8)
		}

		memoBytes, _ := hex.DecodeString(it.Memo)
		pool := it.Pool
		if pool == "" {
			pool = "orchard"
		}

		notes = append(notes, zcash.Note{
			TxID:          it.TxID,
			OutputIndex:   it.OutIndex,
			Pool:          pool,
			AmountZat:     zat,
			Memo:          memoBytes,
			Height:        it.BlockHeight,
			Confirmations: it.Confirmations,
		})
	}

	return notes, nil
}

func (r *RPCAdapter) Health(ctx context.Context) error {
	_, err := r.call(ctx, "getblockcount")
	if err != nil {
		return fmt.Errorf("%w: %v", zcash.ErrUnavailable, err)
	}
	return nil
}
