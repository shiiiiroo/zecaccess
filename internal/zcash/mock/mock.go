package mock

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sync"
	"time"

	"zecaccess/internal/zcash"
)

type MockAdapter struct {
	mu          sync.RWMutex
	seed        string
	network     string
	address     string
	tip         int64
	counter     uint64
	notes       []zcash.Note
	isHealthy   bool
	nowFunc     func() time.Time
}

func NewMockAdapter(seed string, network string) *MockAdapter {
	if seed == "" {
		seed = "zecaccess-demo-v1"
	}
	if network == "" {
		network = "regtest"
	}

	h := sha256.Sum256([]byte("addr:" + seed))
	addr := "u1mock" + hex.EncodeToString(h[:16])

	return &MockAdapter{
		seed:      seed,
		network:   network,
		address:   addr,
		tip:       100, // initial tip
		counter:   0,
		notes:     make([]zcash.Note, 0),
		isHealthy: true,
		nowFunc:   time.Now,
	}
}

func (m *MockAdapter) SetHealthy(healthy bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.isHealthy = healthy
}

func (m *MockAdapter) Info(ctx context.Context) (string, int64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.isHealthy {
		return "", 0, zcash.ErrUnavailable
	}
	return m.network, m.tip, nil
}

func (m *MockAdapter) PayToAddress(ctx context.Context) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.isHealthy {
		return "", zcash.ErrUnavailable
	}
	return m.address, nil
}

func (m *MockAdapter) ListIncoming(ctx context.Context, sinceHeight int64) ([]zcash.Note, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.isHealthy {
		return nil, zcash.ErrUnavailable
	}

	var result []zcash.Note
	for _, n := range m.notes {
		if n.Height >= sinceHeight {
			var confs int64
			if n.Height <= m.tip && n.Height > 0 {
				confs = m.tip - n.Height + 1
			}
			copyNote := n
			copyNote.Confirmations = confs
			result = append(result, copyNote)
		}
	}
	return result, nil
}

func (m *MockAdapter) Health(ctx context.Context) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.isHealthy {
		return zcash.ErrUnavailable
	}
	return nil
}

// Control Surface Methods:

// Pay records an incoming simulated note and returns it.
func (m *MockAdapter) Pay(memo []byte, amountZat uint64) (*zcash.Note, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.isHealthy {
		return nil, zcash.ErrUnavailable
	}

	m.counter++

	// txid = sha256(seed || counter)
	h := sha256.New()
	h.Write([]byte(m.seed))
	var cBytes [8]byte
	binary.BigEndian.PutUint64(cBytes[:], m.counter)
	h.Write(cBytes[:])
	txid := hex.EncodeToString(h.Sum(nil))

	note := zcash.Note{
		TxID:          txid,
		OutputIndex:   0,
		Pool:          "orchard",
		AmountZat:     amountZat,
		Memo:          memo,
		Height:        m.tip + 1, // pending next block
		Confirmations: 0,         // unconfirmed until mined
	}

	m.notes = append(m.notes, note)
	return &note, nil
}

// Mine advances tip by n blocks.
func (m *MockAdapter) Mine(n int64) int64 {
	m.mu.Lock()
	defer m.mu.Unlock()

	if n <= 0 {
		n = 1
	}
	m.tip += n
	return m.tip
}
