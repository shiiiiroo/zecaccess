# ZecAccess

**Pay to prove. Nothing stored.** A shielded Zcash payment becomes a 60-second, key-bound access token for edge/IoT devices and service-to-service calls. No accounts, no API keys, no card numbers.

> **Honest scope:** no custom ZK proofs. The shielded payment *is* the proof of authorization.
> Pseudonymous to resource servers, but **not anonymous to the gateway operator**.

## How it works

```
 client ──1. challenge──▶ gateway   (receive-only address, 50 000 zat, one-time memo ZA1:<nonce>)
 client ──2. shielded pay (memo)──▶ chain
 client ──3. redeem + Ed25519 proof-of-possession──▶ gateway ──▶ 60 s EdDSA JWT (cnf.jkt)
 client ──4. call + X-PoP──▶ edge device   (verifies token offline via JWKS)
```

- **Challenge:** 128-bit CSPRNG nonce, TTL (default 15 min), bound to the client's Ed25519 public key.
- **Redeem:** signature over `"ZA1-REDEEM\n" || challenge_id || hex(sha256(memo))`. The token lives exactly 60 s and carries `cnf.jkt` (RFC 7638 thumbprint).
- **Edge:** checks the token against published keys and a fresh `X-PoP` header. A stolen token alone is rejected (`401 POP_REQUIRED`).
- **Replay:** one payment buys one token (`409 ALREADY_REDEEMED`); receipts store only `txid_hmac`.
- **Audit:** append-only SHA-256 hash chain with no raw txids, memos or IPs.
- **Policy:** YAML RBAC/ABAC, deny-overrides, fail-closed.

## Judge quickstart (offline, ~2 min, no Zcash node, no network)

With Docker:

```bash
git clone https://github.com/shiiiiroo/zecaccess.git && cd zecaccess
cp .env.example .env
make smoke
```

Without Docker (Go 1.24+):

```bash
git clone https://github.com/shiiiiroo/zecaccess.git && cd zecaccess
cp .env.example .env
go build -o bin/ ./cmd/...
set -a; . ./.env; set +a
./bin/gateway &
LISTEN=:9090 JWKS_URL=http://127.0.0.1:8080/.well-known/jwks.json ./bin/edge-device &
bash scripts/smoke.sh
```

Expected: `audit verify: OK`, `privacy-check: OK` and the final line `SMOKE OK`.
Run `go test ./...` for the unit and end-to-end tests.

## Try it in the browser

Open `http://127.0.0.1:8080/` and click through the same flow:

1. **New Demo Key** creates a real Ed25519 key with WebCrypto (the private key never leaves the tab), then **Create Challenge**.
2. **Send Shielded Tx** and **Mine 1 Block** (mock chain).
3. **Redeem Token** signs the proof in the browser and shows the 60-second JWT.
4. **Verify Hash Chain** checks the audit log.

The dashboard needs a browser with Ed25519 in WebCrypto (recent Chrome, Edge, Firefox or Safari). The admin token in the audit card is the demo default; change it in real use.

## How Zcash is used

- **Shielded payment as proof:** a one-time memo (`ZA1:<nonce_b64url>`) binds a payment to one challenge.
- **Viewing key only:** the gateway scans incoming notes and holds **zero spending keys**.
- **Confirmations and replay defense:** confirmation depth is enforced; receipts are `UNIQUE(txid_hmac, output_index)`.
- **One adapter contract:** a deterministic `MockAdapter` (default, offline) and an `RPCAdapter` (regtest/testnet) share one interface. The RPC contract test runs with `ADAPTER_UNDER_TEST=rpc` and is skipped otherwise.

## Project layout

| Path | What |
|---|---|
| `cmd/gateway` | challenge, redeem, audit API and the web dashboard |
| `cmd/edge-device` | offline token and PoP verification, device actions |
| `cmd/zaccli` | client CLI (keygen, challenge, redeem, call, audit) |
| `internal/` | challenge manager, token, policy, audit chain, Zcash adapters, storage |
| `policy/policy.yaml` | RBAC/ABAC rules |
| `scripts/` | `smoke.sh`, `privacy-check.sh` |
| `docs/` | testing guide, presentation notes, demo-video guide |

Docs: [TESTING_AND_USAGE](docs/TESTING_AND_USAGE.md) · [PRESENTATION](docs/PRESENTATION.md) · [DEMO_VIDEO_GUIDE](docs/DEMO_VIDEO_GUIDE.md)

## Known limitations

- The mock chain is deterministic, not a real blockchain; mainnet is not claimed.
- RPC/regtest is covered by a contract test only; offline judging uses the mock.
- No custodial funds or refunds.
- The gateway operator observes amount, memo, request timing and IP.
- Reorg handling is confirmation-depth based.

## Team

Dilnaz Shakirova · Asel Nurzhankyzy

Built for Zcash Build Weekend.

## License

[MIT](LICENSE)
