package challenge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"zecaccess/internal/policy"
	"zecaccess/internal/store"
	"zecaccess/internal/token"
	"zecaccess/internal/zcash"
)

var (
	ErrNotFound             = errors.New("CHALLENGE_NOT_FOUND")
	ErrExpired              = errors.New("CHALLENGE_EXPIRED")
	ErrPaymentNotConfirmed  = errors.New("PAYMENT_NOT_CONFIRMED")
	ErrAlreadyRedeemed      = errors.New("ALREADY_REDEEMED")
	ErrIdemConflict         = errors.New("IDEMPOTENCY_KEY_CONFLICT")
	ErrIdemRequired         = errors.New("IDEMPOTENCY_KEY_REQUIRED")
	ErrPoPInvalid           = errors.New("POP_INVALID")
	ErrPolicyDenied         = errors.New("POLICY_DENIED")
	ErrAdapterUnavailable   = errors.New("ADAPTER_UNAVAILABLE")
	ErrBadRequest           = errors.New("BAD_REQUEST")
	ErrInvalidPubkey        = errors.New("INVALID_PUBKEY")
)

type Config struct {
	ChallengeTTLSeconds int
	TokenTTLSeconds     int
	MinConfirmations    int64
	SubjectKey          []byte
}

type Manager struct {
	cfg         Config
	st          *store.Store
	pol         *policy.Policy
	issuer      *token.Issuer
	adapter     zcash.ZcashAdapter
	stopCh      chan struct{}
	wg          sync.WaitGroup
	mu          sync.Mutex
}

func NewManager(cfg Config, st *store.Store, pol *policy.Policy, issuer *token.Issuer, adapter zcash.ZcashAdapter) *Manager {
	if cfg.ChallengeTTLSeconds <= 0 {
		cfg.ChallengeTTLSeconds = 900
	}
	if cfg.TokenTTLSeconds <= 0 {
		cfg.TokenTTLSeconds = 60
	}
	if cfg.MinConfirmations <= 0 {
		cfg.MinConfirmations = 1
	}

	return &Manager{
		cfg:     cfg,
		st:      st,
		pol:     pol,
		issuer:  issuer,
		adapter: adapter,
		stopCh:  make(chan struct{}),
	}
}

func (m *Manager) Start(pollInterval time.Duration) {
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		ticker := time.NewTicker(pollInterval)
		defer ticker.Stop()

		for {
			select {
			case <-m.stopCh:
				return
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = m.DetectPayments(ctx)
				cancel()
			}
		}
	}()
}

func (m *Manager) Stop() {
	close(m.stopCh)
	m.wg.Wait()
}

type CreateChallengeRequest struct {
	Resource     string   `json:"resource"`
	Scope        []string `json:"scope"`
	ClientPubkey string   `json:"client_pubkey"` // base64url encoded 32 bytes
}

type CreateChallengeResponse struct {
	ChallengeID      string `json:"challenge_id"`
	State            string `json:"state"`
	PayTo            string `json:"pay_to"`
	Memo             string `json:"memo"`
	MinAmountZat     uint64 `json:"min_amount_zat"`
	ExpiresAt        string `json:"expires_at"`
	MinConfirmations int64  `json:"min_confirmations"`
}

type RedeemRequest struct {
	Signature string `json:"signature"` // base64url encoded
}

type RedeemResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
}

func (m *Manager) CreateChallenge(ctx context.Context, req CreateChallengeRequest) (*CreateChallengeResponse, error) {
	if req.Resource == "" || len(req.Scope) == 0 || req.ClientPubkey == "" {
		return nil, fmt.Errorf("%w: missing required fields", ErrBadRequest)
	}

	pubkeyBytes, err := base64.RawURLEncoding.DecodeString(req.ClientPubkey)
	if err != nil {
		pubkeyBytes, err = base64.URLEncoding.DecodeString(req.ClientPubkey)
		if err != nil || len(pubkeyBytes) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: invalid client_pubkey", ErrInvalidPubkey)
		}
	}
	if len(pubkeyBytes) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: client_pubkey must be 32 bytes", ErrInvalidPubkey)
	}

	// Calculate min_amount_zat based on policy
	minAmt, err := m.pol.MinAmountFor(req.Resource, req.Scope)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPolicyDenied, err)
	}

	payTo, err := m.adapter.PayToAddress(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAdapterUnavailable, err)
	}

	// Generate 128-bit CSPRNG nonce
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	nonceB64 := base64.RawURLEncoding.EncodeToString(nonce)
	memoStr := fmt.Sprintf("ZA1:%s", nonceB64)

	// Hashes
	nonceHash := sha256.Sum256(nonce)
	memoHash := sha256.Sum256([]byte(memoStr))
	memoHashHex := hex.EncodeToString(memoHash[:])

	// ID
	idBytes := make([]byte, 12)
	_, _ = rand.Read(idBytes)
	challengeID := "ch_" + hex.EncodeToString(idBytes)

	now := time.Now().UTC()
	expiresAt := now.Add(time.Duration(m.cfg.ChallengeTTLSeconds) * time.Second)

	scopeJSON, _ := json.Marshal(req.Scope)

	rec := &store.ChallengeRecord{
		ID:           challengeID,
		NonceHash:    nonceHash[:],
		MemoHash:     []byte(memoHashHex),
		Resource:     req.Resource,
		Scope:        string(scopeJSON),
		ClientPubkey: pubkeyBytes,
		MinAmountZat: minAmt,
		State:        "CREATED",
		CreatedAt:    now.Unix(),
		ExpiresAt:    expiresAt.Unix(),
		Role:         "",
	}

	if err := m.st.SaveChallenge(rec); err != nil {
		return nil, fmt.Errorf("failed to save challenge: %w", err)
	}

	sub := token.ComputeSubject(m.cfg.SubjectKey, challengeID)
	_, _ = m.st.RecordAudit(sub, "CHALLENGE_CREATED", "none", "ALLOW")

	return &CreateChallengeResponse{
		ChallengeID:      challengeID,
		State:            "CREATED",
		PayTo:            payTo,
		Memo:             memoStr,
		MinAmountZat:     minAmt,
		ExpiresAt:        expiresAt.Format(time.RFC3339),
		MinConfirmations: m.cfg.MinConfirmations,
	}, nil
}

func (m *Manager) GetChallenge(ctx context.Context, id string) (*store.ChallengeRecord, error) {
	// Trigger quick detection
	_ = m.DetectPayments(ctx)

	c, err := m.st.GetChallenge(id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	// Check expiry
	now := time.Now().Unix()
	if c.ExpiresAt < now && c.State != "REDEEMED" && c.State != "EXPIRED" {
		_ = m.st.UpdateChallengeState(c.ID, "EXPIRED")
		c.State = "EXPIRED"
	}

	return c, nil
}

func (m *Manager) DetectPayments(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	notes, err := m.adapter.ListIncoming(ctx, 0)
	if err != nil {
		return err
	}

	now := time.Now().Unix()

	for _, note := range notes {
		trimmedMemo := bytes.TrimRight(note.Memo, "\x00 \t\r\n")
		memoStr := string(trimmedMemo)
		memoHash := sha256.Sum256([]byte(memoStr))
		memoHashHex := hex.EncodeToString(memoHash[:])

		c, err := m.st.FindChallengeByMemoHash([]byte(memoHashHex))
		if err != nil {
			// No matching challenge
			continue
		}

		sub := token.ComputeSubject(m.cfg.SubjectKey, c.ID)

		// Check if expired
		if now >= c.ExpiresAt {
			if c.State != "EXPIRED" && c.State != "REDEEMED" {
				_ = m.st.UpdateChallengeState(c.ID, "EXPIRED")
				_, _ = m.st.RecordAudit(sub, "ORPHAN_PAYMENT", "none", "DENY")
			}
			continue
		}

		// Check amount threshold
		if note.AmountZat < c.MinAmountZat {
			continue
		}

		// Check confirmations
		if note.Confirmations < m.cfg.MinConfirmations {
			if c.State == "CREATED" {
				_ = m.st.UpdateChallengeState(c.ID, "PAYMENT_SEEN")
			}
			continue
		}

		// Confirmed: derive role and transition atomically
		if c.State == "CREATED" || c.State == "PAYMENT_SEEN" {
			role, err := m.pol.RoleForAmount(note.AmountZat)
			if err != nil {
				continue
			}

			err = m.st.ConfirmPaymentAtomic(c.ID, note.TxID, note.OutputIndex, role, "CONFIRMED")
			if err != nil {
				// Replay of payment (or DB failure) -> cannot confirm
				continue
			}

			_, _ = m.st.RecordAudit(sub, "PAYMENT_CONFIRMED", "none", "ALLOW")
		}
	}

	return nil
}

func (m *Manager) Redeem(ctx context.Context, challengeID string, req RedeemRequest) (*RedeemResponse, error) {
	// Fail closed if adapter is down
	if err := m.adapter.Health(ctx); err != nil {
		return nil, ErrAdapterUnavailable
	}

	// Trigger detection
	_ = m.DetectPayments(ctx)

	c, err := m.st.GetChallenge(challengeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	now := time.Now().Unix()
	if c.ExpiresAt <= now {
		if c.State != "EXPIRED" && c.State != "REDEEMED" {
			_ = m.st.UpdateChallengeState(c.ID, "EXPIRED")
		}
		return nil, ErrExpired
	}

	if c.State == "REDEEMED" {
		return nil, ErrAlreadyRedeemed
	}

	if c.State != "CONFIRMED" {
		return nil, ErrPaymentNotConfirmed
	}

	sub := token.ComputeSubject(m.cfg.SubjectKey, c.ID)

	// Verify PoP Signature
	// sig is over "ZA1-REDEEM\n" || challenge_id || memo_hash
	memoHashStr := string(c.MemoHash)
	clientPub := ed25519.PublicKey(c.ClientPubkey)
	if err := token.VerifyPoPSignature(clientPub, c.ID, memoHashStr, req.Signature); err != nil {
		_, _ = m.st.RecordAudit(sub, "POP_VERIFY", "none", "DENY")
		return nil, ErrPoPInvalid
	}

	// Evaluate policy
	var scopes []string
	_ = json.Unmarshal([]byte(c.Scope), &scopes)

	evalCtx := policy.EvalContext{
		Role:             c.Role,
		Resource:         c.Resource,
		Actions:          scopes,
		ChallengeAgeSec:  now - c.CreatedAt,
		HasKeyBinding:    len(c.ClientPubkey) > 0,
		TLSClientPresent: false,
	}

	evalRes := m.pol.Evaluate(evalCtx)
	if evalRes.Decision == "DENY" {
		_ = m.st.UpdateChallengeState(c.ID, "REJECTED")
		_, _ = m.st.RecordAudit(sub, "POLICY_EVAL", evalRes.RuleID, "DENY")
		return nil, fmt.Errorf("%w: rule %s", ErrPolicyDenied, evalRes.RuleID)
	}

	// Commit REDEEMED transition atomically
	if err := m.st.CompleteRedeemAtomic(c.ID); err != nil {
		if errors.Is(err, store.ErrAlreadyExists) {
			return nil, ErrAlreadyRedeemed
		}
		return nil, err
	}

	// Issue Token
	tok, ttl, err := m.issuer.IssueToken(c.ID, c.Resource, c.Role, scopes, clientPub, m.pol.Hash)
	if err != nil {
		return nil, fmt.Errorf("failed to issue token: %w", err)
	}

	_, _ = m.st.RecordAudit(sub, "TOKEN_ISSUED", evalRes.RuleID, "ALLOW")

	return &RedeemResponse{
		AccessToken: tok,
		TokenType:   "Bearer",
		ExpiresIn:   ttl,
	}, nil
}
