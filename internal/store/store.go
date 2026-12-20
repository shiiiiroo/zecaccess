package store

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound       = errors.New("record not found")
	ErrAlreadyExists  = errors.New("record already exists / duplicate")
	ErrIdemConflict   = errors.New("idempotency key conflict: body mismatch")
	ErrReceiptReplay  = errors.New("payment output already used for another receipt")
	ErrAuditTampered  = errors.New("audit log hash chain verification failed")
)

type ChallengeRecord struct {
	ID           string
	NonceHash    []byte
	MemoHash     []byte
	Resource     string
	Scope        string
	ClientPubkey []byte
	MinAmountZat uint64
	State        string
	CreatedAt    int64
	ExpiresAt    int64
	Role         string
}

type ReceiptRecord struct {
	TxidHMAC    []byte
	OutputIndex uint32
	ChallengeID string
	Tier        string
	SeenAt      int64
}

type IdemRecord struct {
	Key       string
	Route     string
	BodyHash  []byte
	Response  []byte
	CreatedAt int64
}

type AuditRecord struct {
	Seq      int64  `json:"seq"`
	Ts       int64  `json:"ts"`
	Sub      string `json:"sub"`
	Event    string `json:"event"`
	RuleID   string `json:"rule_id"`
	Decision string `json:"decision"`
	PrevHash []byte `json:"prev_hash"`
	Hash     []byte `json:"hash"`
}

type Store struct {
	db         *sql.DB
	receiptKey []byte
	mu         sync.Mutex // lock for audit chaining and serialized critical operations
}

func Open(dbPath string, receiptKey []byte) (*Store, error) {
	if dbPath != ":memory:" {
		dir := filepath.Dir(dbPath)
		if err := os.MkdirAll(dir, 0755); err != nil {
			return nil, fmt.Errorf("failed to create db directory: %w", err)
		}
	}

	dsn := dbPath
	if dbPath != ":memory:" {
		// WAL mode and busy timeout for concurrent safety
		dsn = fmt.Sprintf("%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)", dbPath)
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open sqlite database: %w", err)
	}

	s := &Store{
		db:         db,
		receiptKey: receiptKey,
	}

	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migration failed: %w", err)
	}

	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	// Table definitions strictly following specification:
	// Audit table columns MUST be exactly: seq,ts,sub,event,rule_id,decision,prev_hash,hash
	schema := `
CREATE TABLE IF NOT EXISTS challenges (
  id TEXT PRIMARY KEY,
  nonce_hash BLOB,
  memo_hash BLOB,
  resource TEXT,
  scope TEXT,
  client_pubkey BLOB,
  min_amount_zat INTEGER,
  state TEXT,
  created_at INTEGER,
  expires_at INTEGER,
  role TEXT
);

CREATE TABLE IF NOT EXISTS receipts (
  txid_hmac BLOB,
  output_index INTEGER,
  challenge_id TEXT UNIQUE,
  tier TEXT,
  seen_at INTEGER,
  PRIMARY KEY (txid_hmac, output_index)
);

CREATE TABLE IF NOT EXISTS idem (
  key TEXT,
  route TEXT,
  body_hash BLOB,
  response BLOB,
  created_at INTEGER,
  PRIMARY KEY (key, route)
);

CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER,
  sub TEXT,
  event TEXT,
  rule_id TEXT,
  decision TEXT,
  prev_hash BLOB,
  hash BLOB
);
`
	_, err := s.db.Exec(schema)
	return err
}

func (s *Store) TxidHMAC(txid string) []byte {
	mac := hmac.New(sha256.New, s.receiptKey)
	mac.Write([]byte(txid))
	return mac.Sum(nil)
}

// Challenges
func (s *Store) SaveChallenge(c *ChallengeRecord) error {
	query := `
INSERT INTO challenges (id, nonce_hash, memo_hash, resource, scope, client_pubkey, min_amount_zat, state, created_at, expires_at, role)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`
	_, err := s.db.Exec(query,
		c.ID, c.NonceHash, c.MemoHash, c.Resource, c.Scope,
		c.ClientPubkey, c.MinAmountZat, c.State, c.CreatedAt, c.ExpiresAt, c.Role,
	)
	return err
}

func (s *Store) GetChallenge(id string) (*ChallengeRecord, error) {
	query := `
SELECT id, nonce_hash, memo_hash, resource, scope, client_pubkey, min_amount_zat, state, created_at, expires_at, role
FROM challenges WHERE id = ?
`
	var c ChallengeRecord
	row := s.db.QueryRow(query, id)
	err := row.Scan(
		&c.ID, &c.NonceHash, &c.MemoHash, &c.Resource, &c.Scope,
		&c.ClientPubkey, &c.MinAmountZat, &c.State, &c.CreatedAt, &c.ExpiresAt, &c.Role,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) UpdateChallengeState(id string, state string) error {
	query := `UPDATE challenges SET state = ? WHERE id = ?`
	res, err := s.db.Exec(query, state, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) FindChallengeByMemoHash(memoHash []byte) (*ChallengeRecord, error) {
	query := `
SELECT id, nonce_hash, memo_hash, resource, scope, client_pubkey, min_amount_zat, state, created_at, expires_at, role
FROM challenges WHERE memo_hash = ?
`
	var c ChallengeRecord
	row := s.db.QueryRow(query, memoHash)
	err := row.Scan(
		&c.ID, &c.NonceHash, &c.MemoHash, &c.Resource, &c.Scope,
		&c.ClientPubkey, &c.MinAmountZat, &c.State, &c.CreatedAt, &c.ExpiresAt, &c.Role,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) ListOpenChallenges() ([]ChallengeRecord, error) {
	query := `
SELECT id, nonce_hash, memo_hash, resource, scope, client_pubkey, min_amount_zat, state, created_at, expires_at, role
FROM challenges WHERE state IN ('CREATED', 'PAYMENT_SEEN')
`
	rows, err := s.db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []ChallengeRecord
	for rows.Next() {
		var c ChallengeRecord
		if err := rows.Scan(
			&c.ID, &c.NonceHash, &c.MemoHash, &c.Resource, &c.Scope,
			&c.ClientPubkey, &c.MinAmountZat, &c.State, &c.CreatedAt, &c.ExpiresAt, &c.Role,
		); err != nil {
			return nil, err
		}
		list = append(list, c)
	}
	return list, nil
}

// ConfirmPaymentAtomic checks if receipt already exists, inserts receipt, and transitions challenge state.
// All executed in a single DB transaction with BEGIN IMMEDIATE.
func (s *Store) ConfirmPaymentAtomic(challengeID string, txid string, outputIdx uint32, tier string, newState string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	txidHMAC := s.TxidHMAC(txid)
	now := time.Now().Unix()

	// 1. Insert receipt (enforces unique (txid_hmac, output_index) AND unique challenge_id)
	receiptQuery := `
INSERT INTO receipts (txid_hmac, output_index, challenge_id, tier, seen_at)
VALUES (?, ?, ?, ?, ?)
`
	if _, err := tx.Exec(receiptQuery, txidHMAC, outputIdx, challengeID, tier, now); err != nil {
		return fmt.Errorf("%w: %v", ErrReceiptReplay, err)
	}

	// 2. Update challenge state and role
	updateQuery := `UPDATE challenges SET state = ?, role = ? WHERE id = ?`
	res, err := tx.Exec(updateQuery, newState, tier, challengeID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}

	return tx.Commit()
}

// CompleteRedeemAtomic transitions challenge to REDEEMED inside transaction.
func (s *Store) CompleteRedeemAtomic(challengeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var state string
	row := tx.QueryRow(`SELECT state FROM challenges WHERE id = ?`, challengeID)
	if err := row.Scan(&state); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}

	if state == "REDEEMED" {
		return ErrAlreadyExists
	}

	_, err = tx.Exec(`UPDATE challenges SET state = 'REDEEMED' WHERE id = ?`, challengeID)
	if err != nil {
		return err
	}

	return tx.Commit()
}

// Idempotency
func (s *Store) GetIdem(key, route string) (*IdemRecord, error) {
	query := `SELECT key, route, body_hash, response, created_at FROM idem WHERE key = ? AND route = ?`
	var r IdemRecord
	row := s.db.QueryRow(query, key, route)
	err := row.Scan(&r.Key, &r.Route, &r.BodyHash, &r.Response, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) SaveIdem(key, route string, bodyHash []byte, response []byte) error {
	now := time.Now().Unix()
	query := `INSERT INTO idem (key, route, body_hash, response, created_at) VALUES (?, ?, ?, ?, ?)`
	_, err := s.db.Exec(query, key, route, bodyHash, response, now)
	return err
}

// Audit Log (Hash Chained)
// Canonical format for row: seq|ts|sub|event|rule_id|decision
// Hash = SHA256(prev_hash || canonical_row)
func (s *Store) RecordAudit(sub, event, ruleID, decision string) (*AuditRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Get latest row for prev_hash and next seq
	var lastSeq int64
	var lastHash []byte
	row := s.db.QueryRow(`SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1`)
	err := row.Scan(&lastSeq, &lastHash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("failed to fetch latest audit record: %w", err)
	}

	nextSeq := lastSeq + 1
	now := time.Now().Unix()

	prevHash := lastHash
	if len(prevHash) == 0 {
		// Genesis hash
		empty := sha256.Sum256([]byte("genesis"))
		prevHash = empty[:]
	}

	canonical := fmt.Sprintf("%d|%d|%s|%s|%s|%s", nextSeq, now, sub, event, ruleID, decision)
	h := sha256.New()
	h.Write(prevHash)
	h.Write([]byte(canonical))
	currHash := h.Sum(nil)

	query := `
INSERT INTO audit (ts, sub, event, rule_id, decision, prev_hash, hash)
VALUES (?, ?, ?, ?, ?, ?, ?)
`
	res, err := s.db.Exec(query, now, sub, event, ruleID, decision, prevHash, currHash)
	if err != nil {
		return nil, fmt.Errorf("failed to insert audit row: %w", err)
	}
	insertedSeq, _ := res.LastInsertId()

	return &AuditRecord{
		Seq:      insertedSeq,
		Ts:       now,
		Sub:      sub,
		Event:    event,
		RuleID:   ruleID,
		Decision: decision,
		PrevHash: prevHash,
		Hash:     currHash,
	}, nil
}

func (s *Store) ListAudit(limit int) ([]AuditRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	query := `
SELECT seq, ts, sub, event, rule_id, decision, prev_hash, hash
FROM audit ORDER BY seq ASC LIMIT ?
`
	rows, err := s.db.Query(query, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []AuditRecord
	for rows.Next() {
		var a AuditRecord
		if err := rows.Scan(&a.Seq, &a.Ts, &a.Sub, &a.Event, &a.RuleID, &a.Decision, &a.PrevHash, &a.Hash); err != nil {
			return nil, err
		}
		records = append(records, a)
	}
	return records, nil
}

// VerifyAuditChain traverses all audit records and recomputes hashes.
func (s *Store) VerifyAuditChain() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rows, err := s.db.Query(`SELECT seq, ts, sub, event, rule_id, decision, prev_hash, hash FROM audit ORDER BY seq ASC`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	var expectedPrev []byte
	empty := sha256.Sum256([]byte("genesis"))
	expectedPrev = empty[:]

	count := 0
	for rows.Next() {
		var a AuditRecord
		if err := rows.Scan(&a.Seq, &a.Ts, &a.Sub, &a.Event, &a.RuleID, &a.Decision, &a.PrevHash, &a.Hash); err != nil {
			return 0, err
		}

		// Check prev_hash matches
		if hex.EncodeToString(a.PrevHash) != hex.EncodeToString(expectedPrev) {
			return count, fmt.Errorf("%w: seq %d prev_hash mismatch", ErrAuditTampered, a.Seq)
		}

		// Recompute hash
		canonical := fmt.Sprintf("%d|%d|%s|%s|%s|%s", a.Seq, a.Ts, a.Sub, a.Event, a.RuleID, a.Decision)
		h := sha256.New()
		h.Write(a.PrevHash)
		h.Write([]byte(canonical))
		computed := h.Sum(nil)

		if hex.EncodeToString(a.Hash) != hex.EncodeToString(computed) {
			return count, fmt.Errorf("%w: seq %d hash mismatch", ErrAuditTampered, a.Seq)
		}

		expectedPrev = a.Hash
		count++
	}

	return count, nil
}

func (s *Store) ReceiptsCount() (int, error) {
	var count int
	err := s.db.QueryRow(`SELECT count(*) FROM receipts`).Scan(&count)
	return count, err
}
