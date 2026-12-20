#!/bin/bash
set -euo pipefail
TXID="$1"
DB="${DB_PATH:-./data/zecaccess.db}"

fail() { echo "PRIVACY CHECK FAIL: $1"; exit 1; }

run_sql() {
  local db="$1"
  local sql="$2"
  if command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "$db" "$sql"
  else
    python3 -c "import sqlite3, sys; con=sqlite3.connect('$db'); cur=con.cursor(); cur.execute('''$sql'''); rows=cur.fetchall(); print(','.join(str(c[0]) for c in rows) if len(rows)>0 and len(rows[0])==1 and '$sql'.startswith('select group_concat') else '\n'.join(','.join(str(x) for x in r) for r in rows))" 2>/dev/null || \
    python -c "import sqlite3, sys; con=sqlite3.connect('$db'); cur=con.cursor(); cur.execute('''$sql'''); rows=cur.fetchall(); print(','.join(str(c[0]) for c in rows) if len(rows)>0 and len(rows[0])==1 and '$sql'.startswith('select group_concat') else '\n'.join(','.join(str(x) for x in r) for r in rows))"
  fi
}

get_dump() {
  local db="$1"
  if command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "$db" .dump
  else
    python3 -c "import sqlite3; con=sqlite3.connect('$db'); print('\n'.join(con.iterdump()))" 2>/dev/null || \
    python -c "import sqlite3; con=sqlite3.connect('$db'); print('\n'.join(con.iterdump()))"
  fi
}

cols=$(run_sql "$DB" "select group_concat(name) from pragma_table_info('audit')")
[ "$cols" = "seq,ts,sub,event,rule_id,decision,prev_hash,hash" ] || fail "audit columns: $cols"

dump=$(get_dump "$DB")
grep -qiF "$TXID" <<<"$dump" && fail "raw txid in DB"
grep -qF 'ZA1:' <<<"$dump" && fail "raw memo in DB"
grep -qE '([0-9]{1,3}\.){3}[0-9]{1,3}' <<<"$dump" && fail "IP-like string in DB"

receipts_count=$(run_sql "$DB" "select count(*) from receipts")
[ "$receipts_count" -ge 1 ] || fail "no receipts"

echo "privacy-check: OK (audit columns, no raw txid/memo/IP; receipts hold txid_hmac only)"
