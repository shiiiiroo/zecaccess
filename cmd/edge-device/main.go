package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"zecaccess/internal/token"
)

type Config struct {
	JWKSURL    string
	Listen     string
	RequireCNF bool
}

type EdgeService struct {
	cfg       Config
	mu        sync.RWMutex
	keys      map[string]ed25519.PublicKey
	lastFetch time.Time
}

func main() {
	jwksURL := os.Getenv("JWKS_URL")
	if jwksURL == "" {
		jwksURL = "http://127.0.0.1:8080/.well-known/jwks.json"
	}
	listen := os.Getenv("LISTEN")
	if listen == "" {
		listen = ":9090"
	}

	requireCNF := true
	if os.Getenv("REQUIRE_CNF") == "0" {
		requireCNF = false
		log.Println("WARN bearer-only mode: stolen tokens are usable until exp")
	}

	svc := &EdgeService{
		cfg: Config{
			JWKSURL:    jwksURL,
			Listen:     listen,
			RequireCNF: requireCNF,
		},
		keys: make(map[string]ed25519.PublicKey),
	}

	r := chi.NewRouter()

	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	r.Route("/devices/valve-1", func(r chi.Router) {
		r.Post("/cmd", svc.handleValveCmd)
		r.Get("/telemetry", svc.handleValveTelemetry)
	})

	log.Printf("[INFO] Edge Device listening on %s (REQUIRE_CNF=%v)", listen, requireCNF)
	if err := http.ListenAndServe(listen, r); err != nil {
		log.Fatalf("[FATAL] Edge server error: %v", err)
	}
}

func (s *EdgeService) fetchJWKS() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(s.cfg.JWKSURL)
	if err != nil {
		return fmt.Errorf("failed to fetch JWKS: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read JWKS body: %w", err)
	}

	keys, err := token.ParseJWKS(body)
	if err != nil {
		return fmt.Errorf("failed to parse JWKS: %w", err)
	}

	s.keys = keys
	s.lastFetch = time.Now()
	return nil
}

func (s *EdgeService) getKey(kid string) (ed25519.PublicKey, error) {
	s.mu.RLock()
	if time.Since(s.lastFetch) > 5*time.Minute || len(s.keys) == 0 {
		s.mu.RUnlock()
		if err := s.fetchJWKS(); err != nil {
			return nil, err
		}
		s.mu.RLock()
	}

	key, ok := s.keys[kid]
	if !ok {
		// Key not found in cache, force refetch once
		s.mu.RUnlock()
		if err := s.fetchJWKS(); err != nil {
			return nil, err
		}
		s.mu.RLock()
		key, ok = s.keys[kid]
		if !ok {
			// If kid is empty and there's at least one key, use the first key
			if kid == "" && len(s.keys) > 0 {
				for _, v := range s.keys {
					s.mu.RUnlock()
					return v, nil
				}
			}
			s.mu.RUnlock()
			return nil, fmt.Errorf("public key not found for kid: %s", kid)
		}
	}
	s.mu.RUnlock()
	return key, nil
}

func (s *EdgeService) verifyRequest(r *http.Request, requiredAction string) (*token.Claims, error) {
	if !s.cfg.RequireCNF {
		log.Println("WARN bearer-only mode: stolen tokens are usable until exp")
	}

	// 1. Extract Bearer token
	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(authHeader, "Bearer ") {
		return nil, &edgeError{Status: http.StatusUnauthorized, Code: "TOKEN_INVALID", Message: "Bearer token required"}
	}
	rawToken := strings.TrimPrefix(authHeader, "Bearer ")

	// Extract kid from token header
	kid := ""
	parts := strings.Split(rawToken, ".")
	if len(parts) >= 2 {
		headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err == nil {
			var h struct {
				Kid string `json:"kid"`
			}
			_ = json.Unmarshal(headerJSON, &h)
			kid = h.Kid
		}
	}

	key, err := s.getKey(kid)
	if err != nil {
		return nil, &edgeError{Status: http.StatusUnauthorized, Code: "TOKEN_INVALID", Message: "failed to retrieve JWKS"}
	}

	// 2. Verify token signature and claims
	claims, err := token.ParseAndVerifyToken(rawToken, key)
	if err != nil {
		return nil, &edgeError{Status: http.StatusUnauthorized, Code: "TOKEN_INVALID", Message: err.Error()}
	}

	// 3. Audience check
	if len(claims.Audience) == 0 || claims.Audience[0] != "device:valve-1" {
		return nil, &edgeError{Status: http.StatusUnauthorized, Code: "TOKEN_INVALID", Message: "audience mismatch"}
	}

	// 4. Expiration check with ±5s leeway
	now := time.Now()
	if claims.ExpiresAt != nil && now.After(claims.ExpiresAt.Add(5*time.Second)) {
		return nil, &edgeError{Status: http.StatusUnauthorized, Code: "TOKEN_INVALID", Message: "token expired"}
	}
	if claims.IssuedAt != nil && now.Before(claims.IssuedAt.Add(-5*time.Second)) {
		return nil, &edgeError{Status: http.StatusUnauthorized, Code: "TOKEN_INVALID", Message: "token used before iat"}
	}

	// 5. Scope check
	hasScope := false
	for _, sc := range claims.Scope {
		if sc == requiredAction || sc == "*" {
			hasScope = true
			break
		}
	}
	if !hasScope {
		return nil, &edgeError{Status: http.StatusForbidden, Code: "SCOPE_DENIED", Message: fmt.Sprintf("action %q not in scope", requiredAction)}
	}

	// 6. X-PoP check (default REQUIRE_CNF=1)
	if s.cfg.RequireCNF {
		xPoP := r.Header.Get("X-PoP")
		if xPoP == "" {
			return nil, &edgeError{Status: http.StatusUnauthorized, Code: "POP_REQUIRED", Message: "X-PoP header required"}
		}

		err := token.VerifyXPoP(xPoP, r.Method, r.URL.Path, claims.ID, claims.CNF.JKT, 5)
		if err != nil {
			return nil, &edgeError{Status: http.StatusUnauthorized, Code: "POP_INVALID", Message: err.Error()}
		}
	}

	return claims, nil
}

func (s *EdgeService) handleValveCmd(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action string `json:"action"`
	}
	bodyBytes, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(bodyBytes, &body)
	action := body.Action
	if action == "" {
		action = "cmd:open"
	}

	claims, err := s.verifyRequest(r, action)
	if err != nil {
		if edgeErr, ok := err.(*edgeError); ok {
			writeEdgeError(w, edgeErr.Status, edgeErr.Code, edgeErr.Message)
			return
		}
		writeEdgeError(w, http.StatusUnauthorized, "TOKEN_INVALID", err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "ok",
		"device": "valve-1",
		"action": action,
		"sub":    claims.Subject,
		"role":   claims.Role,
	})
}

func (s *EdgeService) handleValveTelemetry(w http.ResponseWriter, r *http.Request) {
	claims, err := s.verifyRequest(r, "telemetry:read")
	if err != nil {
		if edgeErr, ok := err.(*edgeError); ok {
			writeEdgeError(w, edgeErr.Status, edgeErr.Code, edgeErr.Message)
			return
		}
		writeEdgeError(w, http.StatusUnauthorized, "TOKEN_INVALID", err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"device": "valve-1",
		"sub":    claims.Subject,
		"telemetry": map[string]interface{}{
			"pressure_psi": 42.5,
			"flow_rate":    18.2,
			"status":       "normal",
		},
	})
}

type edgeError struct {
	Status  int
	Code    string
	Message string
}

func (e *edgeError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeEdgeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]interface{}{
		"error": map[string]string{
			"code":    code,
			"message": msg,
		},
		"code": code,
	})
}
