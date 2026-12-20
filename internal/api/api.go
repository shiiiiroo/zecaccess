package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"zecaccess/internal/challenge"
	"zecaccess/internal/store"
	"zecaccess/internal/token"
	"zecaccess/internal/zcash"
	"zecaccess/internal/zcash/mock"
)

type Config struct {
	AdminToken  string
	MockControl bool
	AdapterType string
}

type Server struct {
	cfg     Config
	mgr     *challenge.Manager
	st      *store.Store
	iss     *token.Issuer
	adapter zcash.ZcashAdapter
	router  chi.Router
}

type APIErrorResponse struct {
	Error APIError `json:"error"`
}

type APIError struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id"`
}

func writeJSON(w http.ResponseWriter, status int, val interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(val)
}

func writeError(w http.ResponseWriter, status int, code, msg, reqID string) {
	if reqID == "" {
		reqID = uuid.New().String()
	}
	writeJSON(w, status, APIErrorResponse{
		Error: APIError{
			Code:      code,
			Message:   msg,
			RequestID: reqID,
		},
	})
}

func NewServer(cfg Config, mgr *challenge.Manager, st *store.Store, iss *token.Issuer, adapter zcash.ZcashAdapter, webHandler http.Handler) *Server {
	s := &Server{
		cfg:     cfg,
		mgr:     mgr,
		st:      st,
		iss:     iss,
		adapter: adapter,
	}

	r := chi.NewRouter()

	// Health endpoints
	r.Get("/healthz", s.handleHealthz)
	r.Get("/readyz", s.handleReadyz)

	// JWKS
	r.Get("/.well-known/jwks.json", s.handleJWKS)

	// Challenges API
	r.Route("/v1", func(r chi.Router) {
		r.Post("/challenges", s.handleCreateChallenge)
		r.Get("/challenges/{id}", s.handleGetChallenge)
		r.Post("/challenges/{id}/redeem", s.handleRedeem)

		// Admin audit endpoints
		r.Get("/audit", s.requireAdmin(s.handleListAudit))
		r.Get("/audit/verify", s.requireAdmin(s.handleVerifyAudit))
	})

	// Mock control surface
	if cfg.MockControl && cfg.AdapterType == "mock" {
		r.Route("/mock/v1", func(r chi.Router) {
			r.Post("/pay", s.handleMockPay)
			r.Post("/mine", s.handleMockMine)
		})
	}

	// Web UI if provided
	if webHandler != nil {
		r.Handle("/*", webHandler)
	}

	s.router = r
	return s
}

func (s *Server) Router() http.Handler {
	return s.router
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		token := strings.TrimPrefix(authHeader, "Bearer ")
		if s.cfg.AdminToken != "" && token != s.cfg.AdminToken {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "admin token required", "")
			return
		}
		next(w, r)
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if err := s.adapter.Health(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "ADAPTER_UNAVAILABLE", err.Error(), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.iss.JWKS())
}

func (s *Server) handleCreateChallenge(w http.ResponseWriter, r *http.Request) {
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "failed to read body", "")
		return
	}

	bodyHash := sha256.Sum256(bodyBytes)
	idemKey := r.Header.Get("Idempotency-Key")

	route := "/v1/challenges"
	if idemKey != "" {
		existing, err := s.st.GetIdem(idemKey, route)
		if err == nil {
			if !bytes.Equal(existing.BodyHash, bodyHash[:]) {
				writeError(w, http.StatusConflict, "IDEMPOTENCY_KEY_CONFLICT", "idempotency key reused with different body", "")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(existing.Response)
			return
		}
	}

	var req challenge.CreateChallengeRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "malformed JSON body", "")
		return
	}

	resp, err := s.mgr.CreateChallenge(r.Context(), req)
	if err != nil {
		if errors.Is(err, challenge.ErrInvalidPubkey) {
			writeError(w, http.StatusBadRequest, "INVALID_PUBKEY", err.Error(), "")
			return
		}
		if errors.Is(err, challenge.ErrBadRequest) {
			writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error(), "")
			return
		}
		if errors.Is(err, challenge.ErrPolicyDenied) {
			writeError(w, http.StatusForbidden, "POLICY_DENIED", err.Error(), "")
			return
		}
		if errors.Is(err, challenge.ErrAdapterUnavailable) {
			writeError(w, http.StatusServiceUnavailable, "ADAPTER_UNAVAILABLE", err.Error(), "")
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error(), "")
		return
	}

	respBytes, _ := json.Marshal(resp)
	if idemKey != "" {
		_ = s.st.SaveIdem(idemKey, route, bodyHash[:], respBytes)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(respBytes)
}

func (s *Server) handleGetChallenge(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	c, err := s.mgr.GetChallenge(r.Context(), id)
	if err != nil {
		if errors.Is(err, challenge.ErrNotFound) {
			writeError(w, http.StatusNotFound, "CHALLENGE_NOT_FOUND", "challenge not found", "")
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error(), "")
		return
	}

	var scopes []string
	_ = json.Unmarshal([]byte(c.Scope), &scopes)

	resp := map[string]interface{}{
		"challenge_id":   c.ID,
		"state":          c.State,
		"resource":       c.Resource,
		"scope":          scopes,
		"min_amount_zat": c.MinAmountZat,
		"created_at":     c.CreatedAt,
		"expires_at":     c.ExpiresAt,
		"role":           c.Role,
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRedeem(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	idemKey := r.Header.Get("Idempotency-Key")
	if idemKey == "" {
		writeError(w, http.StatusBadRequest, "IDEMPOTENCY_KEY_REQUIRED", "Idempotency-Key header is required for redeem", "")
		return
	}

	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "failed to read body", "")
		return
	}

	bodyHash := sha256.Sum256(bodyBytes)
	route := "/v1/challenges/" + id + "/redeem"

	// Check idempotency table
	existing, err := s.st.GetIdem(idemKey, route)
	if err == nil {
		if !bytes.Equal(existing.BodyHash, bodyHash[:]) {
			writeError(w, http.StatusConflict, "IDEMPOTENCY_KEY_CONFLICT", "idempotency key reused with different body", "")
			return
		}
		// Replay stored 200 response
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(existing.Response)
		return
	}

	var req challenge.RedeemRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "malformed JSON body", "")
		return
	}

	resp, err := s.mgr.Redeem(r.Context(), id, req)
	if err != nil {
		if errors.Is(err, challenge.ErrNotFound) {
			writeError(w, http.StatusNotFound, "CHALLENGE_NOT_FOUND", "challenge not found", "")
			return
		}
		if errors.Is(err, challenge.ErrExpired) {
			writeError(w, http.StatusGone, "CHALLENGE_EXPIRED", "challenge expired", "")
			return
		}
		if errors.Is(err, challenge.ErrAlreadyRedeemed) {
			writeError(w, http.StatusConflict, "ALREADY_REDEEMED", "challenge already redeemed", "")
			return
		}
		if errors.Is(err, challenge.ErrPaymentNotConfirmed) {
			writeError(w, http.StatusPaymentRequired, "PAYMENT_NOT_CONFIRMED", "payment not confirmed or insufficient", "")
			return
		}
		if errors.Is(err, challenge.ErrPoPInvalid) {
			writeError(w, http.StatusUnauthorized, "POP_INVALID", "invalid proof-of-possession signature", "")
			return
		}
		if errors.Is(err, challenge.ErrPolicyDenied) {
			writeError(w, http.StatusForbidden, "POLICY_DENIED", err.Error(), "")
			return
		}
		if errors.Is(err, challenge.ErrAdapterUnavailable) {
			writeError(w, http.StatusServiceUnavailable, "ADAPTER_UNAVAILABLE", "zcash adapter unavailable", "")
			return
		}
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error(), "")
		return
	}

	respBytes, _ := json.Marshal(resp)
	// Save successful 200 response in idempotency store
	_ = s.st.SaveIdem(idemKey, route, bodyHash[:], respBytes)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBytes)
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	limitStr := r.URL.Query().Get("limit")
	limit := 50
	if limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 {
			limit = l
		}
	}

	records, err := s.st.ListAudit(limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error(), "")
		return
	}

	type jsonAudit struct {
		Seq      int64  `json:"seq"`
		Ts       int64  `json:"ts"`
		Sub      string `json:"sub"`
		Event    string `json:"event"`
		RuleID   string `json:"rule_id"`
		Decision string `json:"decision"`
		PrevHash string `json:"prev_hash"`
		Hash     string `json:"hash"`
	}

	var jsonRecords []jsonAudit
	for _, rec := range records {
		jsonRecords = append(jsonRecords, jsonAudit{
			Seq:      rec.Seq,
			Ts:       rec.Ts,
			Sub:      rec.Sub,
			Event:    rec.Event,
			RuleID:   rec.RuleID,
			Decision: rec.Decision,
			PrevHash: hex.EncodeToString(rec.PrevHash),
			Hash:     hex.EncodeToString(rec.Hash),
		})
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"records": jsonRecords,
	})
}

func (s *Server) handleVerifyAudit(w http.ResponseWriter, r *http.Request) {
	count, err := s.st.VerifyAuditChain()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"valid": false,
			"error": err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"valid": true,
		"count": count,
	})
}

// Mock Control Handlers
func (s *Server) handleMockPay(w http.ResponseWriter, r *http.Request) {
	mockAdapter, ok := s.adapter.(*mock.MockAdapter)
	if !ok {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "mock adapter not active", "")
		return
	}

	var req struct {
		Memo      string `json:"memo"`
		AmountZat uint64 `json:"amount_zat"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid body", "")
		return
	}

	note, err := mockAdapter.Pay([]byte(req.Memo), req.AmountZat)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error(), "")
		return
	}

	// Trigger detection
	_ = s.mgr.DetectPayments(r.Context())

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"txid":         note.TxID,
		"output_index": note.OutputIndex,
		"amount_zat":   note.AmountZat,
		"height":       note.Height,
	})
}

func (s *Server) handleMockMine(w http.ResponseWriter, r *http.Request) {
	mockAdapter, ok := s.adapter.(*mock.MockAdapter)
	if !ok {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "mock adapter not active", "")
		return
	}

	var req struct {
		N int64 `json:"n"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.N <= 0 {
		req.N = 1
	}

	newTip := mockAdapter.Mine(req.N)

	// Trigger detection
	_ = s.mgr.DetectPayments(r.Context())

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"tip": newTip,
	})
}
