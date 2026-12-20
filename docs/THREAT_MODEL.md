# Security & Threat Model

## Assets
- Incoming Viewing Key (IVK)
- Gateway Ed25519 signing key
- Subject HMAC key (`SUBJECT_KEY`) & Receipt HMAC key (`RECEIPT_KEY`)
- Audit chain integrity
- Payer identity confidentiality

## Threat Analysis

| Threat | Mitigation | Residual Risk |
|---|---|---|
| Payment Replay Across Challenges | Nonce memo requirement; DB `UNIQUE(txid_hmac, output_index)` | None if DB intact |
| Nonce Front-Running | PoP signature over challenge ID + memo hash with registered key | Attacker can only donate funds |
| Token Theft | 60s TTL, `X-PoP` header enforced by default (`REQUIRE_CNF=1`), `aud`, `cnf` | Window until `exp` (≤60s) if resource server runs `REQUIRE_CNF=0` |
| Double Redeem Race | Single atomic DB transaction, `BEGIN IMMEDIATE` | None |
| Adapter Outage / Stall | Fail closed (503 `ADAPTER_UNAVAILABLE`) | Temporary downtime |
| DB Compromise | No raw txid (only HMAC), no memo (only hash), no IP, pseudonymous subjects | Timing analysis if attacker has external telemetry |

## Private vs. Visible
- **Private from Resource Servers & DB Readers**: Payer address, wallet identity, raw txid, memo text, exact payment amount.
- **Visible to Gateway Operator at Runtime**: Payment amount, memo content, request IP, session timing.
- **Private on Chain**: Shielded pool hides payer, recipient, amount, and memo.
