package token

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

var (
	ErrInvalidSignature  = errors.New("invalid signature")
	ErrInvalidThumbprint = errors.New("key thumbprint mismatch")
	ErrStaleTimestamp    = errors.New("timestamp outside valid window")
	ErrMalformedPoP      = errors.New("malformed X-PoP header")
)

type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	X   string `json:"x"`
}

type JWKS struct {
	Keys []JWK `json:"keys"`
}

type CNF struct {
	JKT string `json:"jkt"`
}

type Claims struct {
	Role  string   `json:"role"`
	Scope []string `json:"scope"`
	CNF   CNF      `json:"cnf"`
	Pol   string   `json:"pol"`
	jwt.RegisteredClaims
}

type Issuer struct {
	PrivateKey ed25519.PrivateKey
	PublicKey  ed25519.PublicKey
	Kid        string
	SubjectKey []byte
	TokenTTL   time.Duration
}

func LoadOrGenerateKey(path string) (ed25519.PrivateKey, ed25519.PublicKey, string, error) {
	if path != "" {
		if data, err := os.ReadFile(path); err == nil {
			block, _ := pem.Decode(data)
			if block != nil {
				key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
				if err == nil {
					if priv, ok := key.(ed25519.PrivateKey); ok {
						pub := priv.Public().(ed25519.PublicKey)
						kid := ComputeKeyID(pub)
						return priv, pub, kid, nil
					}
				}
			}
		}
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, "", fmt.Errorf("failed to generate ed25519 key: %w", err)
	}
	kid := ComputeKeyID(pub)

	if path != "" {
		dir := filepath.Dir(path)
		_ = os.MkdirAll(dir, 0700)
		pkcs8Bytes, err := x509.MarshalPKCS8PrivateKey(priv)
		if err == nil {
			pemBlock := &pem.Block{
				Type:  "PRIVATE KEY",
				Bytes: pkcs8Bytes,
			}
			_ = os.WriteFile(path, pem.EncodeToMemory(pemBlock), 0600)
		}
	}

	return priv, pub, kid, nil
}

func ComputeKeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(h[:16])
}

func NewIssuer(priv ed25519.PrivateKey, pub ed25519.PublicKey, kid string, subjectKey []byte, tokenTTLSeconds int) *Issuer {
	if tokenTTLSeconds <= 0 {
		tokenTTLSeconds = 60
	}
	return &Issuer{
		PrivateKey: priv,
		PublicKey:  pub,
		Kid:        kid,
		SubjectKey: subjectKey,
		TokenTTL:   time.Duration(tokenTTLSeconds) * time.Second,
	}
}

func (iss *Issuer) JWKS() JWKS {
	x := base64.RawURLEncoding.EncodeToString(iss.PublicKey)
	return JWKS{
		Keys: []JWK{
			{
				Kty: "OKP",
				Crv: "Ed25519",
				Kid: iss.Kid,
				X:   x,
			},
		},
	}
}

// ComputeSubject returns pseudonym sub = base64url(HMAC-SHA256(SUBJECT_KEY, challenge_id))
func ComputeSubject(subjectKey []byte, challengeID string) string {
	mac := hmac.New(sha256.New, subjectKey)
	mac.Write([]byte(challengeID))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// ComputeThumbprint computes RFC 7638 OKP thumbprint for Ed25519 public key.
// Canonical JSON: {"crv":"Ed25519","kty":"OKP","x":"<x_b64url>"}
func ComputeThumbprint(pub ed25519.PublicKey) (string, error) {
	xB64 := base64.RawURLEncoding.EncodeToString(pub)
	canonical := fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":"%s"}`, xB64)
	h := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(h[:]), nil
}

// ComputeThumbprintFromB64 computes RFC 7638 thumbprint directly from base64url encoded public key.
func ComputeThumbprintFromB64(xB64 string) string {
	canonical := fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":"%s"}`, xB64)
	h := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// IssueToken signs a capability JWT
func (iss *Issuer) IssueToken(challengeID, resource, role string, scopes []string, clientPubkey ed25519.PublicKey, policyHash string) (string, int64, error) {
	now := time.Now().Truncate(time.Second)
	exp := now.Add(iss.TokenTTL)

	sub := ComputeSubject(iss.SubjectKey, challengeID)
	jkt, err := ComputeThumbprint(clientPubkey)
	if err != nil {
		return "", 0, fmt.Errorf("failed to compute thumbprint: %w", err)
	}

	jti := uuid.New().String()

	claims := Claims{
		Role:  role,
		Scope: scopes,
		CNF: CNF{
			JKT: jkt,
		},
		Pol: policyHash,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "zecaccess-gateway",
			Subject:   sub,
			Audience:  jwt.ClaimStrings{resource},
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        jti,
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	token.Header["kid"] = iss.Kid

	signed, err := token.SignedString(iss.PrivateKey)
	if err != nil {
		return "", 0, fmt.Errorf("failed to sign token: %w", err)
	}

	return signed, int64(iss.TokenTTL.Seconds()), nil
}

// VerifyPoPSignature verifies Ed25519 signature over "ZA1-REDEEM\n" || challenge_id || memo_hash
func VerifyPoPSignature(clientPubkey ed25519.PublicKey, challengeID string, memoHash string, sigB64 string) error {
	sigBytes, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		// Try standard URLEncoding with padding fallback
		sigBytes, err = base64.URLEncoding.DecodeString(sigB64)
		if err != nil {
			return ErrInvalidSignature
		}
	}

	payload := fmt.Sprintf("ZA1-REDEEM\n%s%s", challengeID, memoHash)
	if !ed25519.Verify(clientPubkey, []byte(payload), sigBytes) {
		return ErrInvalidSignature
	}
	return nil
}

// SignRedeem creates the client PoP signature for redeeming
func SignRedeem(clientPriv ed25519.PrivateKey, challengeID string, memoHash string) string {
	payload := fmt.Sprintf("ZA1-REDEEM\n%s%s", challengeID, memoHash)
	sig := ed25519.Sign(clientPriv, []byte(payload))
	return base64.RawURLEncoding.EncodeToString(sig)
}

// BuildXPoP generates an X-PoP header value: <ts>.<x_b64url>.<sig_b64url>
// payload = METHOD || "\n" || path || "\n" || jti || "\n" || ts
func BuildXPoP(clientPriv ed25519.PrivateKey, method, path, jti string, nowUnix int64) string {
	if nowUnix == 0 {
		nowUnix = time.Now().Unix()
	}
	tsStr := strconv.FormatInt(nowUnix, 10)
	pub := clientPriv.Public().(ed25519.PublicKey)
	xB64 := base64.RawURLEncoding.EncodeToString(pub)

	payload := fmt.Sprintf("%s\n%s\n%s\n%s", strings.ToUpper(method), path, jti, tsStr)
	sig := ed25519.Sign(clientPriv, []byte(payload))
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)

	return fmt.Sprintf("%s.%s.%s", tsStr, xB64, sigB64)
}

// VerifyXPoP verifies the X-PoP header on edge device:
// Format: <ts>.<x_b64url>.<sig_b64url>
// Checks:
// 1. abs(now - ts) <= 5 seconds
// 2. ComputeThumbprint(x) == expectedJKT
// 3. ed25519.Verify(x, METHOD || "\n" || path || "\n" || jti || "\n" || ts, sig)
func VerifyXPoP(xPoPHeader, method, path, jti, expectedJKT string, leewaySec int64) error {
	if leewaySec <= 0 {
		leewaySec = 5
	}
	parts := strings.Split(xPoPHeader, ".")
	if len(parts) != 3 {
		return ErrMalformedPoP
	}

	tsStr, xB64, sigB64 := parts[0], parts[1], parts[2]

	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return ErrMalformedPoP
	}

	now := time.Now().Unix()
	if int64(math.Abs(float64(now-ts))) > leewaySec {
		return ErrStaleTimestamp
	}

	xBytes, err := base64.RawURLEncoding.DecodeString(xB64)
	if err != nil || len(xBytes) != ed25519.PublicKeySize {
		return ErrMalformedPoP
	}
	pub := ed25519.PublicKey(xBytes)

	// Check thumbprint matches cnf.jkt
	jkt := ComputeThumbprintFromB64(xB64)
	if jkt != expectedJKT {
		return ErrInvalidThumbprint
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return ErrMalformedPoP
	}

	payload := fmt.Sprintf("%s\n%s\n%s\n%s", strings.ToUpper(method), path, jti, tsStr)
	if !ed25519.Verify(pub, []byte(payload), sigBytes) {
		return ErrInvalidSignature
	}

	return nil
}

// ParseAndVerifyToken verifies token using public key
func ParseAndVerifyToken(tokenString string, pub ed25519.PublicKey) (*Claims, error) {
	parsed, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodEd25519); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return pub, nil
	})
	if err != nil {
		return nil, err
	}

	claims, ok := parsed.Claims.(*Claims)
	if !ok || !parsed.Valid {
		return nil, errors.New("invalid claims")
	}

	return claims, nil
}

// ParseJWKS parses a JWKS JSON and returns public key by kid or first key
func ParseJWKS(jwksJSON []byte) (map[string]ed25519.PublicKey, error) {
	var jwks JWKS
	if err := json.Unmarshal(jwksJSON, &jwks); err != nil {
		return nil, err
	}

	result := make(map[string]ed25519.PublicKey)
	for _, key := range jwks.Keys {
		if key.Kty == "OKP" && key.Crv == "Ed25519" {
			pubBytes, err := base64.RawURLEncoding.DecodeString(key.X)
			if err != nil || len(pubBytes) != ed25519.PublicKeySize {
				continue
			}
			result[key.Kid] = ed25519.PublicKey(pubBytes)
		}
	}

	return result, nil
}
