#!/bin/bash
set -euo pipefail
export ZACC_GATEWAY=${ZACC_GATEWAY:-http://127.0.0.1:8080}
export ZACC_EDGE=${ZACC_EDGE:-http://127.0.0.1:9090}

if [ -f "bin/zaccli.exe" ]; then
  Z="bin/zaccli.exe"
else
  Z="bin/zaccli"
fi

expect_err() {
  code="$1"
  shift
  if out=$("$@" 2>&1); then
    echo "FAIL: expected $code"
    exit 1
  fi
  echo "$out" | grep -q "$code" || { echo "FAIL: expected $code, got: $out"; exit 1; }
}

$Z keygen --out demo.key
$Z challenge --resource device:valve-1 --scope cmd:open --key demo.key --idem-key create-1 --out ch.json
expect_err PAYMENT_NOT_CONFIRMED $Z redeem --challenge ch.json --key demo.key --idem-key redeem-0   # 402
expect_err IDEMPOTENCY_KEY_REQUIRED $Z redeem --challenge ch.json --key demo.key --omit-idem-key    # 400
TXID=$($Z mock-pay --challenge ch.json --amount 50000 --print-txid); echo "$TXID" > .last_txid
grep -q "^$(cat scripts/expected_txid.txt)" <<<"$TXID"   # deterministic for the fixed MOCK_SEED
$Z mock-mine --n 1
T1=$($Z redeem --challenge ch.json --key demo.key --idem-key redeem-1 --print-token)
T2=$($Z redeem --challenge ch.json --key demo.key --idem-key redeem-1 --print-token)
[ "$T1" = "$T2" ]                                                                                    # idempotent replay
$Z call --token "$T1" --key demo.key POST "$ZACC_EDGE/devices/valve-1/cmd" '{"action":"cmd:open"}'   # 200
expect_err POP_REQUIRED $Z call --token "$T1" --no-pop POST "$ZACC_EDGE/devices/valve-1/cmd" '{"action":"cmd:open"}'  # 401
expect_err ALREADY_REDEEMED $Z redeem --challenge ch.json --key demo.key --idem-key redeem-2         # 409
$Z audit --verify
bash scripts/privacy-check.sh "$TXID"
echo "SMOKE OK"
