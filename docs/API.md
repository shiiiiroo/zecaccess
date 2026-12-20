# ZecAccess API Specification

All endpoints communicate via JSON (`Content-Type: application/json`).

## Endpoints

### 1. Create Challenge
`POST /v1/challenges`
- Header: `Idempotency-Key` (recommended)
- Request:
  ```json
  {
    "resource": "device:valve-1",
    "scope": ["cmd:open"],
    "client_pubkey": "<base64url ed25519 public key>"
  }
  ```
- Response (201):
  ```json
  {
    "challenge_id": "ch_...",
    "state": "CREATED",
    "pay_to": "u1mock...",
    "memo": "ZA1:<nonce>",
    "min_amount_zat": 50000,
    "expires_at": "2026-12-20T10:15:00Z",
    "min_confirmations": 1
  }
  ```

### 2. Poll Challenge
`GET /v1/challenges/{id}`
- Response (200):
  ```json
  {
    "challenge_id": "ch_...",
    "state": "CONFIRMED",
    "resource": "device:valve-1",
    "scope": ["cmd:open"],
    "min_amount_zat": 50000,
    "role": "operator"
  }
  ```

### 3. Redeem Token
`POST /v1/challenges/{id}/redeem`
- Header: `Idempotency-Key` (required)
- Request:
  ```json
  {
    "signature": "<ed25519 signature over 'ZA1-REDEEM\n' || challenge_id || memo_hash>"
  }
  ```
- Response (200):
  ```json
  {
    "access_token": "<jwt>",
    "token_type": "Bearer",
    "expires_in": 60
  }
  ```

### 4. Public Keys (JWKS)
`GET /.well-known/jwks.json`

### 5. Audit Log (Admin)
`GET /v1/audit?limit=50`
`GET /v1/audit/verify`
- Header: `Authorization: Bearer <ADMIN_TOKEN>`

### 6. Mock Control Surface (Local Mock Only)
`POST /mock/v1/pay`
- Body: `{"memo": "ZA1:...", "amount_zat": 50000}`
`POST /mock/v1/mine`
- Body: `{"n": 1}`
