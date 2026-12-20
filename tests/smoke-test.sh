#!/usr/bin/env bash
# TraceVault v2 — automated end-to-end smoke test (isolated DB + port).
# Requires: curl, jq, sha256sum, sqlite3, python3 (+ project requirements).
set -euo pipefail
cd "$(dirname "$0")/.."

PORT="${TEST_PORT:-18087}"
BASE="http://127.0.0.1:${PORT}/api"
WORK="$(mktemp -d)"
DB="$WORK/test.db"
JAR="$WORK/cookies.txt"

cleanup() {
  kill "${PID:-}" 2>/dev/null || true
  wait "${PID:-}" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

TRACEVAULT_DB="$DB" TRACEVAULT_DEMO=1 PORT="$PORT" TRACEVAULT_HOST=127.0.0.1 \
  python3 -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT" --log-level warning \
  >"$WORK/server.log" 2>&1 &
PID=$!

for _ in $(seq 1 60); do curl -fsS "$BASE/health" >/dev/null 2>&1 && break; sleep .2; done
curl -fsS "$BASE/health" >/dev/null || { echo "server failed to start"; cat "$WORK/server.log"; exit 1; }

step(){ printf '\n== %s ==\n' "$1"; }
login(){ curl -fsS -c "$JAR.$2" -X POST "$BASE/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"$1\",\"password\":\"$3\"}"; }

step "login + session persistence (cookie & bearer)"
INV_JSON=$(login investigator inv "InvestigatorDemo!2026")
INV=$(jq -er .token <<<"$INV_JSON")
curl -fsS -b "$JAR.inv" "$BASE/me" | jq -e '.role=="INVESTIGATOR"' >/dev/null
curl -fsS -H "Authorization: Bearer $INV" "$BASE/me" | jq -e '.username=="investigator"' >/dev/null
echo "PASS login (cookie + bearer channels)"

step "demo seed overview + chain"
curl -fsS -b "$JAR.inv" "$BASE/overview" | jq -e \
  '.stats.cases_total==4 and .stats.evidence_total==8 and .stats.intact==7 and .stats.tampered==1 and .chain_valid==true' >/dev/null
echo "PASS overview stats + valid chain"

step "viewer RBAC → 403 + UNAUTHORIZED_ACTION_ATTEMPT audited"
VT=$(login viewer v ViewerDemo!2026 | jq -er .token)
for t in "POST /cases" "POST /evidence" "POST /evidence/EV-001/verify" \
         "POST /evidence/EV-001/transfer" "POST /compare" "GET /report" \
         "DELETE /evidence/EV-001" "DELETE /cases/CASE-001" "POST /users"; do
  m=${t%% *}; p=${t#* }
  code=$(curl -s -o "$WORK/r.json" -w '%{http_code}' -X "$m" -H "Authorization: Bearer $VT" \
    -H 'Content-Type: application/json' \
    -d '{"title":"x","incident":"y","lead":"z","summary":"","case_id":"CASE-001","custodian":"c","reason":"rr","username":"u","password":"longenoughpass123","role":"VIEWER"}' \
    "$BASE$p")
  [ "$code" = 403 ] || { echo "FAIL $t -> $code"; exit 1; }
done
sleep .3
N=$(curl -fsS -b "$JAR.inv" "$BASE/audit?action=UNAUTHORIZED_ACTION_ATTEMPT&limit=100" | jq -er .total_matching)
[ "$N" -ge 9 ] || { echo "FAIL expected >=9 UNAUTHORIZED events, got $N"; exit 1; }
echo "PASS $N UNAUTHORIZED_ACTION_ATTEMPT events in ledger"

step "login rate-limit / lockout"
for i in 1 2 3 4 5; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/login" -H 'Content-Type: application/json' \
    -d '{"username":"lock.probe","password":"WrongPass!2026"}')
  [ "$code" = 401 ] || { echo "FAIL attempt $i -> $code"; exit 1; }
done
code=$(curl -s -o "$WORK/r.json" -w '%{http_code}' -X POST "$BASE/login" -H 'Content-Type: application/json' \
  -d '{"username":"lock.probe","password":"WhateverPass!2026"}')
[ "$code" = 429 ] || { echo "FAIL expected 429 lockout, got $code"; exit 1; }
echo "PASS lockout after 5 failures (HTTP 429)"

step "case create + status transition"
CID=$(curl -fsS -b "$JAR.inv" -X POST "$BASE/cases" -H 'Content-Type: application/json' \
  -d '{"title":"Smoke case","incident":"Test","lead":"Analyst","summary":"exercise the workflow"}' | jq -er .id)
curl -fsS -b "$JAR.inv" -X PATCH "$BASE/cases/$CID/status" -H 'Content-Type: application/json' \
  -d '{"status":"UNDER_INVESTIGATION"}' | jq -e '.changed==true and .status=="UNDER_INVESTIGATION"' >/dev/null
curl -fsS -b "$JAR.inv" "$BASE/cases?q=Smoke" | jq -e --arg id "$CID" '.total==1 and .cases[0].id==$id' >/dev/null
echo "PASS case create/search/status ($CID)"

step "binary evidence upload → SHA-256 + metadata + verify INTACT"
printf 'abc\000xyz\377tracevault' > "$WORK/payload.bin"
EXPECTED=$(sha256sum "$WORK/payload.bin" | cut -d' ' -f1)
SIZE=$(wc -c < "$WORK/payload.bin")
REG=$(curl -fsS -b "$JAR.inv" -X POST "$BASE/evidence" \
  -F "case_id=$CID" -F 'kind=Binary' -F 'custodian=Analyst' -F 'name=payload.bin' \
  -F "file=@$WORK/payload.bin")
EID=$(jq -er .id <<<"$REG")
jq -e --arg h "$EXPECTED" --argjson n "$SIZE" '.baseline==$h and .bytes==$n and .entropy>0' <<<"$REG" >/dev/null
curl -fsS -b "$JAR.inv" -X POST "$BASE/evidence/$EID/verify" | jq -e \
  --arg h "$EXPECTED" '.status=="INTACT" and .observed==$h and (.forensic_note|contains("provenance"))' >/dev/null
echo "PASS upload/verify INTACT ($EID)"

step "seeded tampered item + AES-GCM sealed item"
curl -fsS -b "$JAR.inv" -X POST "$BASE/evidence/EV-008/verify" | jq -e '.status=="TAMPERED" and .baseline!=.observed' >/dev/null
curl -fsS -b "$JAR.inv" -X POST "$BASE/evidence/EV-004/verify" | jq -e '.status=="INTACT"' >/dev/null
sealed=$(curl -fsS -b "$JAR.inv" "$BASE/evidence/EV-004" | jq -er .encrypted)
[ "$sealed" = "1" ] || { echo "FAIL EV-004 not sealed"; exit 1; }
echo "PASS tampered (EV-008) + sealed (EV-004) verification"

step "custody transfer + timeline"
curl -fsS -b "$JAR.inv" -X POST "$BASE/evidence/$EID/transfer" -H 'Content-Type: application/json' \
  -d '{"custodian":"Vault Operator","reason":"Secure storage"}' | jq -e \
  '.previous=="Analyst" and .current=="Vault Operator"' >/dev/null
curl -fsS -b "$JAR.inv" "$BASE/evidence/$EID/timeline" | jq -e \
  'any(.events[]; .action=="TRANSFERRED_CUSTODY" and .previous_custodian=="Analyst" and .new_custodian=="Vault Operator")' >/dev/null
echo "PASS transfer + timeline"

step "two-file comparator + record to custody log"
printf 'known-good baseline bytes' > "$WORK/base.bin"
printf 'known-good baseline bytes!' > "$WORK/suspect.bin"
CMP=$(curl -fsS -b "$JAR.inv" -X POST "$BASE/compare" \
  -F "baseline_file=@$WORK/base.bin" -F "target_file=@$WORK/suspect.bin")
jq -e '.verdict=="MISMATCH" and .baseline.bytes==25 and .target.bytes==26 and .baseline.entropy>0' <<<"$CMP" >/dev/null
BH=$(jq -er .baseline.sha256 <<<"$CMP"); TH=$(jq -er .target.sha256 <<<"$CMP")
curl -fsS -b "$JAR.inv" -X POST "$BASE/compare/record" -H 'Content-Type: application/json' \
  -d "{\"baseline_sha256\":\"$BH\",\"target_sha256\":\"$TH\",\"verdict\":\"MISMATCH\",\"reason\":\"smoke test divergence\"}" \
  | jq -e '.ok==true' >/dev/null
CMP2=$(curl -fsS -b "$JAR.inv" -X POST "$BASE/compare" \
  -F "baseline_file=@$WORK/base.bin" -F "baseline_text=" -F "target_file=@$WORK/base.bin")
jq -e '.verdict=="MATCH"' <<<"$CMP2" >/dev/null
curl -fsS -b "$JAR.inv" "$BASE/audit?action=COMPARISON_RESULT&limit=50" | jq -e \
  'any(.events[]; .reason=="smoke test divergence")' >/dev/null
echo "PASS compare MISMATCH/MATCH + recorded in ledger"

step "local IOC check"
curl -fsS -b "$JAR.inv" -X POST "$BASE/ioc/check" -H 'Content-Type: application/json' \
  -d '{"text":"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f from 185.220.101.1 to c2.example running mimikatz"}' \
  | jq -e '(.matches|length)>=4' >/dev/null
curl -fsS -b "$JAR.inv" -X POST "$BASE/ioc/check" -H 'Content-Type: application/json' \
  -d '{"text":"quarterly lab inventory sheet, nothing suspicious"}' | jq -e '.matches|length==0' >/dev/null
curl -fsS -b "$JAR.inv" "$BASE/ioc/watchlist" | jq -e '.total>=20' >/dev/null
curl -fsS -b "$JAR.inv" "$BASE/evidence?ioc=1" | jq -e '.total>=2' >/dev/null
echo "PASS IOC watchlist scan + evidence flags"

step "audit chain verification"
curl -fsS -b "$JAR.inv" -X POST "$BASE/audit/verify" | jq -e '.valid==true and .checked>20' >/dev/null
# append-only enforcement at the storage layer
if command -v sqlite3 >/dev/null; then
  if sqlite3 "$DB" "UPDATE audit SET reason='x' WHERE id=1" 2>/dev/null; then
    echo "FAIL audit UPDATE was not blocked"; exit 1
  fi
  echo "PASS storage rejects audit UPDATE (append-only trigger)"
fi
# real tamper detection: drop the guard trigger, corrupt one event, verify must
# fail; then restore the original value and the chain must validate again.
ORIG=$(python3 - "$DB" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1], isolation_level=None)
c.execute("DROP TRIGGER IF EXISTS audit_no_update")
r = c.execute("SELECT reason FROM audit WHERE id=1").fetchone()[0]
c.execute("UPDATE audit SET reason = 'tampered-by-smoke' WHERE id = 1")
print(r)
PY
)
VALID=$(curl -fsS -b "$JAR.inv" -X POST "$BASE/audit/verify" | jq -r .valid)
[ "$VALID" = "false" ] || { echo "FAIL tampering went undetected (valid=$VALID)"; exit 1; }
echo "PASS tamper detection (chain reported broken at event #1)"
python3 - "$DB" "$ORIG" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1], isolation_level=None)
c.execute("UPDATE audit SET reason = ? WHERE id = 1", (sys.argv[2],))
c.execute("CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit "
          "BEGIN SELECT RAISE(ABORT, 'append-only audit'); END;")
PY
VALID=$(curl -fsS -b "$JAR.inv" -X POST "$BASE/audit/verify" | jq -r .valid)
[ "$VALID" = "true" ] || { echo "FAIL chain did not recover after restore"; exit 1; }
echo "PASS chain re-validates after restore + trigger recreated"

step "report export + HMAC verification"
curl -fsS -b "$JAR.inv" -D "$WORK/hdr" -o "$WORK/report.json" "$BASE/report"
grep -qi 'content-disposition' "$WORK/hdr"
jq -e '.schema and .signature.alg=="HMAC-SHA256" and (.payload.events|length)>20 and .payload.chain_valid' \
  "$WORK/report.json" >/dev/null
curl -fsS -b "$JAR.inv" -X POST "$BASE/report/verify" -H 'Content-Type: application/json' \
  -d @"$WORK/report.json" | jq -e '.valid==true' >/dev/null
jq '.payload.stats.cases_total=9999' "$WORK/report.json" > "$WORK/bad.json"
curl -fsS -b "$JAR.inv" -X POST "$BASE/report/verify" -H 'Content-Type: application/json' \
  -d @"$WORK/bad.json" | jq -e '.valid==false' >/dev/null
echo "PASS signed report verifies; tampered copy rejected"

step "admin user management + session revocation + transactional delete"
AT=$(login admin a AdminDemo!2026 | jq -er .token)
# zero-trust step-up gate: privileged writes rejected until re-authenticated
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $AT" -X POST "$BASE/users" \
  -H 'Content-Type: application/json' \
  -d '{"username":"gate-probe","password":"GateProbe!123456","role":"VIEWER"}')
[ "$code" = 403 ] || { echo "FAIL user create not step-up gated (code=$code)"; exit 1; }
echo "PASS step-up gate blocks privileged action with 403"
curl -fsS -H "Authorization: Bearer $AT" -X POST "$BASE/auth/step-up" \
  -H 'Content-Type: application/json' -d '{"password":"AdminDemo!2026"}' \
  | jq -e '.ok==true' >/dev/null
echo "PASS step-up grants window after password re-auth"
curl -fsS -H "Authorization: Bearer $AT" -X POST "$BASE/users" -H 'Content-Type: application/json' \
  -d '{"username":"test-operator","password":"TestOperator!12345","role":"VIEWER"}' | jq -e '.created==true' >/dev/null
OP=$(login test-operator x TestOperator!12345 | jq -er .token)
curl -fsS -H "Authorization: Bearer $OP" "$BASE/me" | jq -e '.role=="VIEWER"' >/dev/null
curl -fsS -H "Authorization: Bearer $AT" -X POST "$BASE/users" -H 'Content-Type: application/json' \
  -d '{"username":"test-operator","password":"NewTestOperator!12345","role":"INVESTIGATOR"}' \
  | jq -e '.sessions_revoked>=1' >/dev/null
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $OP" "$BASE/me")
[ "$code" = 401 ] || { echo "FAIL old session still valid after role change"; exit 1; }
# investigator cannot delete (403)
code=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $INV" "$BASE/evidence/$EID")
[ "$code" = 403 ] || { echo "FAIL investigator delete not forbidden"; exit 1; }
# admin deletes the smoke case with linked evidence, transactionally
# (fresh step-up first — delete is a destructive, gated operation)
curl -fsS -H "Authorization: Bearer $AT" -X POST "$BASE/auth/step-up" \
  -H 'Content-Type: application/json' -d '{"password":"AdminDemo!2026"}' >/dev/null
BEFORE=$(curl -fsS -H "Authorization: Bearer $AT" "$BASE/evidence" | jq -er .total)
DEL=$(curl -fsS -H "Authorization: Bearer $AT" -X DELETE "$BASE/cases/$CID")
jq -e '.ok==true and .evidence_removed>=1' <<<"$DEL" >/dev/null
AFTER=$(curl -fsS -H "Authorization: Bearer $AT" "$BASE/evidence" | jq -er .total)
[ "$AFTER" -lt "$BEFORE" ] || { echo "FAIL evidence not removed with case"; exit 1; }
curl -fsS -H "Authorization: Bearer $AT" "$BASE/audit?action=DELETED_CASE&limit=10" | jq -e \
  --arg id "$CID" 'any(.events[]; .target==$id)' >/dev/null
curl -fsS -H "Authorization: Bearer $AT" -X POST "$BASE/audit/verify" | jq -e '.valid==true' >/dev/null
echo "PASS admin CRUD, session revocation, transactional delete, chain intact"

step "logout revokes session"
curl -fsS -b "$JAR.inv" -X POST "$BASE/logout" >/dev/null
code=$(curl -s -o /dev/null -w '%{http_code}' -b "$JAR.inv" "$BASE/me")
[ "$code" = 401 ] || { echo "FAIL session alive after logout"; exit 1; }
echo "PASS logout"

printf '\nPASS: all smoke tests — auth, lockout, RBAC+403 auditing, SHA-256, AES-GCM,\n'
printf '      transfers, comparator, IOC, chain integrity, signed reports,\n'
printf '      user management, transactional deletes, logout.\n'
