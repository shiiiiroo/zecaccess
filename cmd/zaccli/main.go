package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"zecaccess/internal/token"
)

func getGatewayURL() string {
	u := os.Getenv("ZACC_GATEWAY")
	if u == "" {
		u = "http://127.0.0.1:8080"
	}
	return strings.TrimRight(u, "/")
}

func getAdminToken() string {
	t := os.Getenv("ADMIN_TOKEN")
	if t == "" {
		t = "change-me"
	}
	return t
}

func loadKey(path string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read key file %s: %w", path, err)
	}

	// Try PEM decode
	block, _ := pem.Decode(data)
	if block != nil {
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err == nil {
			if priv, ok := k.(ed25519.PrivateKey); ok {
				return priv, priv.Public().(ed25519.PublicKey), nil
			}
		}
	}

	// Try base64url or raw string
	str := strings.TrimSpace(string(data))
	raw, err := base64.RawURLEncoding.DecodeString(str)
	if err == nil && len(raw) == ed25519.PrivateKeySize {
		priv := ed25519.PrivateKey(raw)
		return priv, priv.Public().(ed25519.PublicKey), nil
	}
	raw, err = base64.StdEncoding.DecodeString(str)
	if err == nil && len(raw) == ed25519.PrivateKeySize {
		priv := ed25519.PrivateKey(raw)
		return priv, priv.Public().(ed25519.PublicKey), nil
	}

	// Raw 64 bytes
	if len(data) == ed25519.PrivateKeySize {
		priv := ed25519.PrivateKey(data)
		return priv, priv.Public().(ed25519.PublicKey), nil
	}

	return nil, nil, fmt.Errorf("unrecognized key format in %s", path)
}

func saveKey(path string, priv ed25519.PrivateKey) error {
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	block := &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: pkcs8,
	}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0600)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: zaccli <command> [options]\n")
		fmt.Fprintf(os.Stderr, "Commands: keygen, challenge, redeem, mock-pay, mock-mine, call, audit, health\n")
		os.Exit(1)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "keygen":
		handleKeygen(args)
	case "challenge":
		handleChallenge(args)
	case "redeem":
		handleRedeem(args)
	case "mock-pay":
		handleMockPay(args)
	case "mock-mine":
		handleMockMine(args)
	case "call":
		handleCall(args)
	case "audit":
		handleAudit(args)
	case "health":
		handleHealth(args)
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", cmd)
		os.Exit(1)
	}
}

func handleKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	outFile := fs.String("out", "demo.key", "Output private key file")
	_ = fs.Parse(args)

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error generating key: %v\n", err)
		os.Exit(1)
	}

	if err := saveKey(*outFile, priv); err != nil {
		fmt.Fprintf(os.Stderr, "Error saving key: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Generated Ed25519 key to %s\n", *outFile)
}

func handleChallenge(args []string) {
	fs := flag.NewFlagSet("challenge", flag.ExitOnError)
	resource := fs.String("resource", "device:valve-1", "Resource name")
	scope := fs.String("scope", "cmd:open", "Requested scope/action")
	keyFile := fs.String("key", "demo.key", "Client private key file")
	idemKey := fs.String("idem-key", "", "Idempotency key")
	outFile := fs.String("out", "", "Output challenge JSON file")
	_ = fs.Parse(args)

	_, pub, err := loadKey(*keyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading key: %v\n", err)
		os.Exit(1)
	}

	clientPubB64 := base64.RawURLEncoding.EncodeToString(pub)

	reqBody := map[string]interface{}{
		"resource":      *resource,
		"scope":         strings.Split(*scope, ","),
		"client_pubkey": clientPubB64,
	}
	bodyBytes, _ := json.Marshal(reqBody)

	req, err := http.NewRequest("POST", getGatewayURL()+"/v1/challenges", bytes.NewReader(bodyBytes))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating request: %v\n", err)
		os.Exit(1)
	}
	req.Header.Set("Content-Type", "application/json")
	if *idemKey != "" {
		req.Header.Set("Idempotency-Key", *idemKey)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error sending request: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		fmt.Fprintf(os.Stderr, "Challenge error %d: %s\n", resp.StatusCode, string(respBytes))
		os.Exit(1)
	}

	if *outFile != "" {
		if err := os.WriteFile(*outFile, respBytes, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing to %s: %v\n", *outFile, err)
			os.Exit(1)
		}
	}
	fmt.Println(string(respBytes))
}

func handleRedeem(args []string) {
	fs := flag.NewFlagSet("redeem", flag.ExitOnError)
	challengeFile := fs.String("challenge", "ch.json", "Challenge JSON file")
	keyFile := fs.String("key", "demo.key", "Client private key file")
	idemKey := fs.String("idem-key", "", "Idempotency key")
	omitIdemKey := fs.Bool("omit-idem-key", false, "Omit idempotency key header")
	printToken := fs.Bool("print-token", false, "Print token only")
	_ = fs.Parse(args)

	chData, err := os.ReadFile(*challengeFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading challenge file: %v\n", err)
		os.Exit(1)
	}

	var ch struct {
		ChallengeID string `json:"challenge_id"`
		Memo        string `json:"memo"`
	}
	if err := json.Unmarshal(chData, &ch); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing challenge JSON: %v\n", err)
		os.Exit(1)
	}

	priv, _, err := loadKey(*keyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading key: %v\n", err)
		os.Exit(1)
	}

	// Compute memo_hash = hex(sha256(memo))
	memoHash := sha256.Sum256([]byte(ch.Memo))
	memoHashHex := hex.EncodeToString(memoHash[:])

	// Sign redeem: "ZA1-REDEEM\n" || challenge_id || memo_hash
	sig := token.SignRedeem(priv, ch.ChallengeID, memoHashHex)

	redeemBody := map[string]string{
		"signature": sig,
	}
	bodyBytes, _ := json.Marshal(redeemBody)

	url := fmt.Sprintf("%s/v1/challenges/%s/redeem", getGatewayURL(), ch.ChallengeID)
	req, err := http.NewRequest("POST", url, bytes.NewReader(bodyBytes))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating request: %v\n", err)
		os.Exit(1)
	}
	req.Header.Set("Content-Type", "application/json")

	if !*omitIdemKey && *idemKey != "" {
		req.Header.Set("Idempotency-Key", *idemKey)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error sending request: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		var errResp struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
			Code string `json:"code"`
		}
		_ = json.Unmarshal(respBytes, &errResp)
		code := errResp.Error.Code
		if code == "" {
			code = errResp.Code
		}
		if code == "" {
			code = fmt.Sprintf("HTTP_%d", resp.StatusCode)
		}
		fmt.Fprintf(os.Stderr, "%s: %s\n", code, string(respBytes))
		os.Exit(1)
	}

	var successResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(respBytes, &successResp)

	if *printToken {
		fmt.Println(successResp.AccessToken)
	} else {
		fmt.Println(string(respBytes))
	}
}

func handleMockPay(args []string) {
	fs := flag.NewFlagSet("mock-pay", flag.ExitOnError)
	challengeFile := fs.String("challenge", "ch.json", "Challenge JSON file")
	amount := fs.Uint64("amount", 50000, "Amount in zatoshis")
	printTxID := fs.Bool("print-txid", false, "Print txid only")
	_ = fs.Parse(args)

	chData, err := os.ReadFile(*challengeFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading challenge file: %v\n", err)
		os.Exit(1)
	}

	var ch struct {
		Memo string `json:"memo"`
	}
	_ = json.Unmarshal(chData, &ch)

	payBody := map[string]interface{}{
		"memo":       ch.Memo,
		"amount_zat": *amount,
	}
	bodyBytes, _ := json.Marshal(payBody)

	req, err := http.NewRequest("POST", getGatewayURL()+"/mock/v1/pay", bytes.NewReader(bodyBytes))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating request: %v\n", err)
		os.Exit(1)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error sending request: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		fmt.Fprintf(os.Stderr, "Mock pay error: %s\n", string(respBytes))
		os.Exit(1)
	}

	var res struct {
		TxID string `json:"txid"`
	}
	_ = json.Unmarshal(respBytes, &res)

	if *printTxID {
		fmt.Println(res.TxID)
	} else {
		fmt.Println(string(respBytes))
	}
}

func handleMockMine(args []string) {
	fs := flag.NewFlagSet("mock-mine", flag.ExitOnError)
	n := fs.Int64("n", 1, "Number of blocks to mine")
	_ = fs.Parse(args)

	mineBody := map[string]interface{}{
		"n": *n,
	}
	bodyBytes, _ := json.Marshal(mineBody)

	req, err := http.NewRequest("POST", getGatewayURL()+"/mock/v1/mine", bytes.NewReader(bodyBytes))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating request: %v\n", err)
		os.Exit(1)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error sending request: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		fmt.Fprintf(os.Stderr, "Mock mine error: %s\n", string(respBytes))
		os.Exit(1)
	}
	fmt.Println(string(respBytes))
}

func handleCall(args []string) {
	fs := flag.NewFlagSet("call", flag.ExitOnError)
	tokenStr := fs.String("token", "", "JWT access token")
	keyFile := fs.String("key", "demo.key", "Client private key file")
	noPoP := fs.Bool("no-pop", false, "Omit X-PoP header")
	_ = fs.Parse(args)

	rest := fs.Args()
	if len(rest) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: zaccli call --token <jwt> --key <keyfile> [--no-pop] <METHOD> <URL> [BODY]\n")
		os.Exit(1)
	}

	method := strings.ToUpper(rest[0])
	targetURL := rest[1]
	var bodyReader io.Reader
	if len(rest) >= 3 {
		bodyReader = strings.NewReader(rest[2])
	}

	req, err := http.NewRequest(method, targetURL, bodyReader)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating request: %v\n", err)
		os.Exit(1)
	}
	if bodyReader != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	if *tokenStr != "" {
		req.Header.Set("Authorization", "Bearer "+*tokenStr)
	}

	if !*noPoP && *tokenStr != "" {
		priv, _, err := loadKey(*keyFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading key: %v\n", err)
			os.Exit(1)
		}

		u, err := url.Parse(targetURL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing URL: %v\n", err)
			os.Exit(1)
		}

		// Extract jti from token
		jti := ""
		parts := strings.Split(*tokenStr, ".")
		if len(parts) >= 2 {
			claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err == nil {
				var c struct {
					JTI string `json:"jti"`
				}
				_ = json.Unmarshal(claimsJSON, &c)
				jti = c.JTI
			}
		}

		xPop := token.BuildXPoP(priv, method, u.Path, jti, time.Now().Unix())
		req.Header.Set("X-PoP", xPop)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error sending request: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		var errResp struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
			Code string `json:"code"`
		}
		_ = json.Unmarshal(respBytes, &errResp)
		code := errResp.Error.Code
		if code == "" {
			code = errResp.Code
		}
		if code == "" {
			code = fmt.Sprintf("HTTP_%d", resp.StatusCode)
		}
		fmt.Fprintf(os.Stderr, "%s: %s\n", code, string(respBytes))
		os.Exit(1)
	}

	fmt.Println(string(respBytes))
}

func handleAudit(args []string) {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	verify := fs.Bool("verify", false, "Verify hash chain")
	_ = fs.Parse(args)

	if *verify {
		req, _ := http.NewRequest("GET", getGatewayURL()+"/v1/audit/verify", nil)
		req.Header.Set("Authorization", "Bearer "+getAdminToken())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error contacting gateway: %v\n", err)
			os.Exit(1)
		}
		defer resp.Body.Close()

		var res struct {
			Valid bool   `json:"valid"`
			Count int    `json:"count"`
			Error string `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&res)

		if !res.Valid {
			fmt.Fprintf(os.Stderr, "audit verify: FAIL (%s)\n", res.Error)
			os.Exit(1)
		}
		fmt.Printf("audit verify: OK (count: %d)\n", res.Count)
	} else {
		req, _ := http.NewRequest("GET", getGatewayURL()+"/v1/audit?limit=50", nil)
		req.Header.Set("Authorization", "Bearer "+getAdminToken())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error contacting gateway: %v\n", err)
			os.Exit(1)
		}
		defer resp.Body.Close()
		io.Copy(os.Stdout, resp.Body)
	}
}

func handleHealth(args []string) {
	resp, err := http.Get(getGatewayURL() + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "Health check failed\n")
		os.Exit(1)
	}
	fmt.Println("OK")
}
