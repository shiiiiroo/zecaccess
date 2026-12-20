package main

import (
	"context"
	_ "embed"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/caarlos0/env/v10"

	"zecaccess/internal/api"
	"zecaccess/internal/challenge"
	"zecaccess/internal/policy"
	"zecaccess/internal/store"
	"zecaccess/internal/token"
	"zecaccess/internal/zcash"
	"zecaccess/internal/zcash/mock"
	"zecaccess/internal/zcash/rpc"
	"zecaccess/web"
)

type Config struct {
	Adapter               string `env:"ADAPTER" envDefault:"mock"`
	MockControl           bool   `env:"MOCK_CONTROL" envDefault:"true"`
	MockSeed              string `env:"MOCK_SEED" envDefault:"zecaccess-demo-v1"`
	Network               string `env:"NETWORK" envDefault:"regtest"`
	PayToAddress          string `env:"PAY_TO_ADDRESS"`
	IVK                   string `env:"IVK"`
	RPCURL                string `env:"RPC_URL" envDefault:"http://127.0.0.1:18232"`
	RPCUser               string `env:"RPC_USER"`
	RPCPass               string `env:"RPC_PASS"`
	MinConfs              int64  `env:"MIN_CONFS" envDefault:"1"`
	ChallengeTTLSeconds   int    `env:"CHALLENGE_TTL_SECONDS" envDefault:"900"`
	TokenTTLSeconds       int    `env:"TOKEN_TTL_SECONDS" envDefault:"60"`
	RequireCNF            int    `env:"REQUIRE_CNF" envDefault:"1"`
	PolicyFile            string `env:"POLICY_FILE" envDefault:"./policy/policy.yaml"`
	SigningKeyFile        string `env:"SIGNING_KEY_FILE" envDefault:"./data/signing.key"`
	SubjectKey            string `env:"SUBJECT_KEY" envDefault:"change-me-32-bytes-subject-key!!"`
	ReceiptKey            string `env:"RECEIPT_KEY" envDefault:"change-me-32-bytes-receipt-key!!"`
	AdminToken            string `env:"ADMIN_TOKEN" envDefault:"change-me"`
	DBPath                string `env:"DB_PATH" envDefault:"./data/zecaccess.db"`
	Listen                string `env:"LISTEN" envDefault:":8080"`
}

func main() {
	var cfg Config
	if err := env.Parse(&cfg); err != nil {
		log.Fatalf("failed to parse environment variables: %v", err)
	}

	// 1. Policy Loader (Fail-closed: gateway refuses to start if invalid or unknown keys)
	pol, err := policy.Load(cfg.PolicyFile)
	if err != nil {
		log.Fatalf("[FATAL] Policy configuration error: %v", err)
	}
	log.Printf("[INFO] Policy loaded successfully from %s (hash: %s)", cfg.PolicyFile, pol.Hash)

	// 2. Storage
	st, err := store.Open(cfg.DBPath, []byte(cfg.ReceiptKey))
	if err != nil {
		log.Fatalf("[FATAL] Failed to initialize storage: %v", err)
	}
	defer st.Close()
	log.Printf("[INFO] Database initialized at %s", cfg.DBPath)

	// 3. Token Signing Key (Key hygiene)
	privKey, pubKey, kid, err := token.LoadOrGenerateKey(cfg.SigningKeyFile)
	if err != nil {
		log.Fatalf("[FATAL] Failed to load/generate signing key: %v", err)
	}
	iss := token.NewIssuer(privKey, pubKey, kid, []byte(cfg.SubjectKey), cfg.TokenTTLSeconds)
	log.Printf("[INFO] Token issuer ready (kid: %s, ttl: %ds)", kid, cfg.TokenTTLSeconds)

	// 4. Zcash Adapter
	var adapter zcash.ZcashAdapter
	if cfg.Adapter == "rpc" {
		rpcAdapter, err := rpc.NewRPCAdapter(rpc.Config{
			URL:          cfg.RPCURL,
			User:         cfg.RPCUser,
			Password:     cfg.RPCPass,
			PayToAddress: cfg.PayToAddress,
			IVK:          cfg.IVK,
		})
		if err != nil {
			log.Fatalf("[FATAL] Failed to initialize RPC adapter: %v", err)
		}
		adapter = rpcAdapter
		log.Printf("[INFO] RPC adapter active against %s", cfg.RPCURL)
	} else {
		// Mock adapter is default
		mockAdapter := mock.NewMockAdapter(cfg.MockSeed, cfg.Network)
		adapter = mockAdapter
		fmt.Println("=======================================================================")
		fmt.Println(" [WARN] MOCK ADAPTER ACTIVE - Seeded deterministic simulation for demo")
		fmt.Printf(" [WARN] Seed: %s, Network: %s, Mock Control: %v\n", cfg.MockSeed, cfg.Network, cfg.MockControl)
		fmt.Println("=======================================================================")
	}

	// 5. Challenge Manager
	mgrCfg := challenge.Config{
		ChallengeTTLSeconds: cfg.ChallengeTTLSeconds,
		TokenTTLSeconds:     cfg.TokenTTLSeconds,
		MinConfirmations:    cfg.MinConfs,
		SubjectKey:          []byte(cfg.SubjectKey),
	}
	mgr := challenge.NewManager(mgrCfg, st, pol, iss, adapter)
	mgr.Start(2 * time.Second)
	defer mgr.Stop()

	// 6. Web UI Handler
	webHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(web.IndexHTML)
			return
		}
		http.NotFound(w, r)
	})

	// 7. API Server
	apiCfg := api.Config{
		AdminToken:  cfg.AdminToken,
		MockControl: cfg.MockControl,
		AdapterType: cfg.Adapter,
	}
	srv := api.NewServer(apiCfg, mgr, st, iss, adapter, webHandler)

	httpServer := &http.Server{
		Addr:         cfg.Listen,
		Handler:      srv.Router(),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("[INFO] ZecAccess Gateway listening on %s", cfg.Listen)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[FATAL] HTTP server error: %v", err)
		}
	}()

	// Graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	log.Println("[INFO] Shutting down gateway...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(ctx)
	log.Println("[INFO] Gateway stopped cleanly")
}
