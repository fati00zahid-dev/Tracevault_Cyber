#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
make
work=$(mktemp -d)
port=${TEST_PORT:-18087}
base="http://127.0.0.1:$port/api"
TRACEVAULT_DB="$work/test.db" PORT="$port" ./tracevault >"$work/server.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; rm -rf "$work"' EXIT
for i in {1..50}; do curl -s "$base/me" >/dev/null && break; kill -0 "$pid"; sleep .1; done
login(){ curl -fsS "$base/login" -H 'Content-Type: application/json' -d "{\"username\":\"$1\",\"password\":\"$2\"}" | jq -er .token; }
inv=$(login investigator InvestigatorDemo!2026)
viewer=$(login viewer ViewerDemo!2026)
admin=$(login admin AdminDemo!2026)
get(){ curl -fsS "$base/$1" -H "Authorization: Bearer $2"; }
post(){ curl -fsS "$base/$1" -H "Authorization: Bearer $2" -H 'Content-Type: application/json' -d "$3"; }
get overview "$viewer" | jq -e '.open==3 and .total==8 and .intact==7 and .tampered==1' >/dev/null
for path in cases evidence verify transfer users; do
  status=$(curl -s -o /dev/null -w '%{http_code}' "$base/$path" -H "Authorization: Bearer $viewer" -d '{}')
  test "$status" = 403
done
cid=$(post cases "$inv" '{"title":"Smoke case","incident":"Test","lead":"Analyst","summary":"Exercise the workflow"}' | jq -er .id)
printf 'abc\000xyz\377' > "$work/payload.bin"
expected=$(sha256sum "$work/payload.bin" | cut -d' ' -f1)
registration=$(curl -fsS "$base/evidence" -H "Authorization: Bearer $inv" -F "case_id=$cid" -F 'kind=Binary' -F 'custodian=Analyst' -F "file=@$work/payload.bin")
eid=$(jq -er .id <<< "$registration")
jq -e --arg expected "$expected" '.baseline==$expected' <<< "$registration" >/dev/null
post verify "$inv" "{\"id\":\"$eid\"}" | jq -e --arg h "$expected" '.status=="INTACT" and .baseline==$h and .observed==$h and (.forensic_note|contains("provenance"))' >/dev/null
post verify "$inv" '{"id":"EV-008"}' | jq -e '.status=="TAMPERED" and .baseline!=.observed' >/dev/null
post transfer "$inv" "{\"id\":\"$eid\",\"custodian\":\"Vault Operator\",\"reason\":\"Secure storage\"}" | jq -e '.previous=="Analyst" and .current=="Vault Operator"' >/dev/null
get "evidence?id=$eid" "$viewer" | jq -e '.custodian=="Vault Operator"' >/dev/null
get report "$admin" | jq -e --arg id "$eid" '.chain_valid and any(.events[]; .action=="TRANSFERRED_CUSTODY" and .target==$id and .previous_custodian=="Analyst" and .new_custodian=="Vault Operator") and any(.events[]; .action=="VIEWED_RECORD" and .target==$id and .role=="VIEWER") and any(.events[]; .action=="EXPORTED_REPORT")' >/dev/null
post users "$admin" '{"username":"test-operator","password":"TestOperator!12345","role":"VIEWER"}' | jq -e .ok >/dev/null
operator=$(login test-operator TestOperator!12345)
get me "$operator" | jq -e '.role=="VIEWER"' >/dev/null
post users "$admin" '{"username":"test-operator","password":"NewTestOperator!12345","role":"INVESTIGATOR"}' | jq -e .ok >/dev/null
test "$(curl -s -o /dev/null -w '%{http_code}' "$base/me" -H "Authorization: Bearer $operator")" = 401
printf 'PASS: login, role restrictions, binary SHA-256, verification, custody, audit, export, and role update\n'
