#!/bin/bash
set -euo pipefail

export ZACC_GATEWAY=${ZACC_GATEWAY:-http://127.0.0.1:8080}
export ZACC_EDGE=${ZACC_EDGE:-http://127.0.0.1:9090}

if [ -f "bin/zaccli.exe" ]; then
  Z="bin/zaccli.exe"
else
  Z="bin/zaccli"
fi

pause() {
  echo ""
  echo ">>> [Press ENTER to continue to next demo step] <<<"
  read -r
}

echo "=========================================================="
echo "      ZecAccess: 3-Minute Demo Live Recording Run"
echo "=========================================================="
pause

echo "--- STEP 1: Generate Client Key Pair ---"
$Z keygen --out demo.key
pause

echo "--- STEP 2: Request Access Challenge for device:valve-1 ---"
$Z challenge --resource device:valve-1 --scope cmd:open --key demo.key --idem-key create-1 --out ch.json
pause

echo "--- STEP 3: Attempt Redeem Before Payment (Expect 402) ---"
$Z redeem --challenge ch.json --key demo.key --idem-key redeem-0 2>&1 || true
pause

echo "--- STEP 4: Send Shielded Payment (50,000 zatoshis) ---"
TXID=$($Z mock-pay --challenge ch.json --amount 50000 --print-txid)
echo "Broadcasted TxID: $TXID"
pause

echo "--- STEP 5: Mine 1 Block (Reach Required Confirmations) ---"
$Z mock-mine --n 1
pause

echo "--- STEP 6: Redeem Confirmed Payment for 60s Capability Token ---"
TOKEN=$($Z redeem --challenge ch.json --key demo.key --idem-key redeem-1 --print-token)
echo "Issued Capability Token (JWT):"
echo "$TOKEN"
pause

echo "--- STEP 7: Actuate Valve with Proof-of-Possession (200 OK) ---"
$Z call --token "$TOKEN" --key demo.key POST "$ZACC_EDGE/devices/valve-1/cmd" '{"action":"cmd:open"}'
pause

echo "--- STEP 8: Stolen Bearer Attack (No PoP Signature, Expect 401) ---"
$Z call --token "$TOKEN" --no-pop POST "$ZACC_EDGE/devices/valve-1/cmd" '{"action":"cmd:open"}' 2>&1 || true
pause

echo "--- STEP 9: Double-Redeem Replay Defense (Expect 409) ---"
$Z redeem --challenge ch.json --key demo.key --idem-key redeem-2 2>&1 || true
pause

echo "--- STEP 10: Verify Tamper-Evident Audit Chain & Database Privacy ---"
$Z audit --verify
bash scripts/privacy-check.sh "$TXID"

echo ""
echo "=========================================================="
echo "                 DEMO COMPLETED SUCCESSFULLY!             "
echo "=========================================================="
