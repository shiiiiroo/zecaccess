# ZecAccess: Testing & Usage Guide

A comprehensive, step-by-step runbook for building, running, testing, and verifying the ZecAccess system.

---

## 1. Prerequisites

- **Go 1.22+** (Go 1.23 recommended)
- **Make** & **Bash** (or Git Bash / WSL on Windows)
- *(Optional)* **Docker & Docker Compose**

---

## 2. Quick Setup & Configuration

Clone the repository and copy the environment template:

```bash
cp .env.example .env
```

Default `.env` configuration runs with the deterministic **mock adapter** and mock control enabled on loopback (`http://127.0.0.1:8080`).

---

## 3. Automated Test Suites

### 3.1 Unit, Contract & Integration Tests

Run the full Go test suite covering all Acceptance Criteria (AC-1 through AC-9):

```bash
# Run all package tests (policy, store, token, zcash, challenge, api, e2e)
go test ./... -v
```

### 3.2 Zcash Adapter Contract Conformance

To verify the common interface conformance across adapter implementations:

```bash
# Run adapter contract tests (MockAdapter + RPCAdapter if configured)
go test ./internal/zcash/... -run Contract -v
```

### 3.3 End-to-End Deterministic Smoke Test (`scripts/smoke.sh`)

The smoke test runs completely offline, executing key generation, challenge creation, payment simulation, block mining, token redemption, edge actuation with Proof-of-Possession, stolen token rejection, replay defense, audit verification, and database privacy inspection:

```bash
# Build binaries
go build -o bin/ ./cmd/...

# Start Gateway and Edge Device in the background, or run via make:
make smoke
```

---

## 4. Manual Running Options

### Option A: Local Binaries (Fastest for Development)

In **Terminal 1** (ZecAccess Gateway):
```bash
go build -o bin/ ./cmd/...
./bin/gateway
```
*(On Windows: `./bin/gateway.exe`)*  
The Gateway will start listening on `http://127.0.0.1:8080` and log the loud mock adapter banner.

In **Terminal 2** (Edge Device Service):
```bash
./bin/edge-device
```
*(On Windows: `./bin/edge-device.exe`)*  
The Edge Device will start listening on `http://127.0.0.1:9090` and fetch keys from `http://127.0.0.1:8080/.well-known/jwks.json`.

---

### Option B: Docker Compose

```bash
# Start all containers in the background
docker compose up -d --build

# Inspect logs
docker compose logs -f gateway edge

# Stop containers
docker compose down -v
```

---

## 5. Interactive Web Dashboard

Once the gateway is running, navigate to:
**`http://127.0.0.1:8080/`**

The embedded single-page UI allows you to visually execute the entire lifecycle:
1. **Request Access Challenge:** Enter a resource (e.g., `device:valve-1`) and action (`cmd:open`), generate a demo client key, and click **Create Challenge**.
2. **Shielded Payment (Mock Control):** Review the issued `ZA1:...` memo and click **Send Shielded Tx** with 50,000 zatoshis, followed by **Mine 1 Block**.
3. **Redeem for Capability Token:** Click **Redeem Token** to receive an EdDSA JWT with a 60-second lifetime and key thumbprint (`cnf.jkt`).
4. **Audit Log:** Click **Verify Hash Chain** to recalculate the tamper-evident SHA-256 audit log.

---

## 6. Step-by-Step CLI Walkthrough (`zaccli`)

Run these commands using the CLI binary (`bin/zaccli` or `bin/zaccli.exe`):

### Step 1: Generate Client Key Pair
```bash
./bin/zaccli keygen --out demo.key
```

### Step 2: Request an Access Challenge
```bash
./bin/zaccli challenge \
  --resource device:valve-1 \
  --scope cmd:open \
  --key demo.key \
  --idem-key create-1 \
  --out ch.json
```
Inspect `ch.json` to view the issued `challenge_id`, `memo`, `min_amount_zat: 50000`, and `expires_at`.

### Step 3: Verify Payment Requirement (AC-2)
Attempting to redeem before payment is confirmed will fail with HTTP 402:
```bash
./bin/zaccli redeem --challenge ch.json --key demo.key --idem-key redeem-0
# Output: PAYMENT_NOT_CONFIRMED: ... (exit code 1)
```

### Step 4: Send Shielded Payment (Mock Adapter)
```bash
TXID=$(./bin/zaccli mock-pay --challenge ch.json --amount 50000 --print-txid)
echo "Generated TxID: $TXID"
```

### Step 5: Mine 1 Block
Advance the chain height so the payment achieves required confirmations (`MIN_CONFS=1`):
```bash
./bin/zaccli mock-mine --n 1
```

### Step 6: Redeem Confirmed Payment for Capability Token (AC-1)
Redeem with client Proof-of-Possession and an Idempotency-Key:
```bash
TOKEN=$(./bin/zaccli redeem --challenge ch.json --key demo.key --idem-key redeem-1 --print-token)
echo "JWT Token: $TOKEN"
```

### Step 7: Idempotent Replay (AC-4)
Calling redeem again with the **same** idempotency key and body returns the exact same token:
```bash
TOKEN_REPLAY=$(./bin/zaccli redeem --challenge ch.json --key demo.key --idem-key redeem-1 --print-token)
[ "$TOKEN" = "$TOKEN_REPLAY" ] && echo "Idempotent replay match!"
```

### Step 8: Authorized Edge Device Actuation (AC-1)
Send an authorized request with Bearer JWT and `X-PoP` header:
```bash
./bin/zaccli call \
  --token "$TOKEN" \
  --key demo.key \
  POST "http://127.0.0.1:9090/devices/valve-1/cmd" '{"action":"cmd:open"}'
# Response: {"action":"cmd:open","device":"valve-1","role":"operator","status":"ok","sub":"..."}
```

### Step 9: Stolen Bearer Rejection (AC-9)
Calling the edge device without the client key's Proof-of-Possession (`--no-pop`) will fail:
```bash
./bin/zaccli call \
  --token "$TOKEN" \
  --no-pop \
  POST "http://127.0.0.1:9090/devices/valve-1/cmd" '{"action":"cmd:open"}'
# Output: POP_REQUIRED: ... (exit code 1)
```

### Step 10: Double-Redeem Defense (AC-4)
Calling redeem with a **different** idempotency key on an already redeemed challenge fails:
```bash
./bin/zaccli redeem --challenge ch.json --key demo.key --idem-key redeem-2
# Output: ALREADY_REDEEMED: ... (exit code 1)
```

### Step 11: Verify Tamper-Evident Audit Chain
Verify the cryptographic integrity of the SHA-256 audit log:
```bash
./bin/zaccli audit --verify
# Output: audit verify: OK (count: ...)
```

---

## 7. Privacy Invariant Verification (`scripts/privacy-check.sh`)

To verify that the database leak prevention model holds:
1. Audit table has only `seq,ts,sub,event,rule_id,decision,prev_hash,hash` columns.
2. The SQLite database dump contains **no raw transaction IDs**.
3. The SQLite database dump contains **no raw memos** (`ZA1:`).
4. The SQLite database dump contains **no IP-like strings**.
5. The `receipts` table holds only `txid_hmac`.

Run:
```bash
bash scripts/privacy-check.sh "$TXID"
# Expected output:
# privacy-check: OK (audit columns, no raw txid/memo/IP; receipts hold txid_hmac only)
```
