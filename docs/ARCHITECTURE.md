# Architecture: ZecAccess

ZecAccess is an authorization gateway for edge/IoT devices and service-to-service communication backed by shielded Zcash payments.

## Component Overview

```
Client / Device (zaccli)
       │
       ├─ (1) POST /v1/challenges {resource, scope, client_pubkey}
       │      ──> Gateway (Go/Chi, Policy, SQLite)
       │
       ├─ (2) Shielded Zcash Transfer w/ Memo "ZA1:<nonce>"
       │      ──> Zcash Network / MockAdapter
       │
       ├─ (3) POST /v1/challenges/{id}/redeem (PoP signature)
       │      ──> Gateway verifies PoP & Policy, returns Ed25519 JWT (60s)
       │
       └─ (4) Request + Bearer JWT + X-PoP
              ──> Edge Device Service (verifies JWKS & Key Binding)
```

## Core Components

1. **ZecAccess Gateway (`cmd/gateway`)**:
   - Manages challenge lifecycle: `CREATED -> PAYMENT_SEEN -> CONFIRMED -> REDEEMED / REJECTED / EXPIRED`.
   - Validates incoming notes via `ZcashAdapter` using IVK only (no spending keys).
   - Enforces YAML policy rules (deny-overrides).
   - Publishes public key set at `/.well-known/jwks.json`.
   - Logs tamper-evident hash-chained audit records.

2. **Edge Device (`cmd/edge-device`)**:
   - Resource server verifying capability tokens offline via JWKS.
   - Enforces key binding (`REQUIRE_CNF=1` by default) via `X-PoP` header: `<ts>.<x_b64url>.<sig_b64url>`.

3. **Zaccli CLI (`cmd/zaccli`)**:
   - Client CLI managing keypair generation, challenges, payments, redemptions, edge calls, and audit verification.

4. **Storage (`internal/store`)**:
   - Pure Go SQLite (`modernc.org/sqlite`).
   - Receipts store only `HMAC-SHA256(RECEIPT_KEY, txid)` to guarantee single-use notes without persisting raw chain data.
