#!/bin/bash
set -euo pipefail

RPC_URL="${RPC_URL:-http://127.0.0.1:18232}"
RPC_USER="${RPC_USER:-zec}"
RPC_PASS="${RPC_PASS:-zec}"

echo "Waiting for Zcash regtest node at $RPC_URL..."
for i in {1..30}; do
  if curl -s --user "$RPC_USER:$RPC_PASS" --data-binary '{"jsonrpc":"1.0","id":"curl","method":"getblockchaininfo","params":[]}' -H 'content-type: text/plain;' "$RPC_URL" > /dev/null 2>&1; then
    echo "Zcash regtest RPC is online!"
    exit 0
  fi
  sleep 1
done

echo "Timed out waiting for Zcash regtest node."
exit 1
