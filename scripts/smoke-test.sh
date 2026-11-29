#!/usr/bin/env bash
# One-command local smoke test: builds and starts the REAL services (Java lint service + self-hosted external lint engine) with
# Docker Compose, then demonstrates PASS, FAIL and INDETERMINATE through the public API, the CLI exit codes, the
# reference CA flow, a lint-engine outage, and policy reload. Writes build/smoke/smoke-report.json.
#
#   scripts/smoke-test.sh            # build images if needed, run, leave services up
#   KEEP_UP=0 scripts/smoke-test.sh  # tear down afterwards
#
# Requires: docker (with compose v2), curl, python3, openssl, sha256sum.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
COMPOSE=(docker compose -f "$ROOT/deploy/docker-compose.yml")
export SMOKE_DIR="$ROOT/build/smoke" LINT_PORT=${LINT_PORT:-8443}
export TOOLS_UID=$(id -u) TOOLS_GID=$(id -g)
URL="http://127.0.0.1:$LINT_PORT"
mkdir -p "$SMOKE_DIR"
rm -f "$SMOKE_DIR"/*.json

# Per-run random tokens; only their SHA-256 reaches the service.
CA_TOKEN=$(openssl rand -hex 24); ADMIN_TOKEN=$(openssl rand -hex 24)
h() { printf %s "$1" | sha256sum | cut -d' ' -f1; }
export NIXI_LINT_CLIENTS_JSON="{\"nixi\":{\"lint\":{\"clients\":[{\"id\":\"smoke-ca\",\"tokenSha256\":\"$(h "$CA_TOKEN")\",\"roles\":[\"LINT\",\"APPROVE\"]},{\"id\":\"smoke-admin\",\"tokenSha256\":\"$(h "$ADMIN_TOKEN")\",\"roles\":[\"LINT\",\"ADMIN\"]}]}}}"
printf %s "$CA_TOKEN" > "$SMOKE_DIR/ca.token"; chmod 600 "$SMOKE_DIR/ca.token"

PASSED=0; FAILED=0; RESULTS=()
check() { # name expected actual
  if [ "$2" = "$3" ]; then PASSED=$((PASSED+1)); printf '  [ok]   %-62s %s\n' "$1" "$3"; RESULTS+=("{\"check\":\"$1\",\"expected\":\"$2\",\"actual\":\"$3\",\"ok\":true}")
  else FAILED=$((FAILED+1)); printf '  [FAIL] %-62s expected=%s actual=%s\n' "$1" "$2" "$3"; RESULTS+=("{\"check\":\"$1\",\"expected\":\"$2\",\"actual\":\"$3\",\"ok\":false}"); fi
}
field() { python3 -c "import json,sys; d=json.load(open(sys.argv[1])); v=d
for k in sys.argv[2].split('.'):
    v = None if v is None else (v.get(k) if isinstance(v, dict) else None)
print('null' if v is None else (str(v).lower() if isinstance(v,bool) else v))" "$1" "$2"; }

# lint <out> <type> <form> <phase> <profile> <file> [context-json]
lint() {
  local out=$1 type=$2 form=$3 phase=$4 profile=$5 file=$6 ctx=${7:-}
  python3 - "$type" "$form" "$phase" "$profile" "$file" "$ctx" "$(cat "$SMOKE_DIR/issuing-g2.sha256" 2>/dev/null || true)" > "$SMOKE_DIR/req.json" <<'PY'
import base64, json, sys
t, f, ph, prof, path, ctx, signer = sys.argv[1:8]
req = {"artifact": {"type": t, "form": f, "encoding": "BASE64_DER", "data": base64.b64encode(open(path, "rb").read()).decode()},
       "phase": ph, "profileId": prof, "requestApproval": True}
if signer.strip(): req["signerCertSha256"] = signer.strip()
if ctx: req["context"] = json.loads(ctx)
print(json.dumps(req))
PY
  curl -sS -o "$SMOKE_DIR/$out" -w '%{http_code}' -H "Authorization: Bearer $CA_TOKEN" -H 'Content-Type: application/json' \
       --data-binary @"$SMOKE_DIR/req.json" "$URL/v1/lint"
}

echo "== building and starting services (lint-engine + lint)"
if [ "${SKIP_BUILD:-0}" != "1" ]; then "${COMPOSE[@]}" build ${BUILD_ARGS:-}; fi
"${COMPOSE[@]}" up -d --wait --wait-timeout 300 lint-engine lint
check "readiness (policy loaded, lint engine verified)" UP "$(curl -s "$URL/actuator/health/readiness" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')"
check "unauthenticated request rejected" 401 "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$URL/v1/lint")"

echo "== generating SYNTHETIC fixtures"
"${COMPOSE[@]}" run --rm -T tools /app/tools/reference-ca.jar gen-fixtures --keys /keys --out /work >/dev/null

echo "== PASS / FAIL / INDETERMINATE through the public API"
code=$(lint pass.json PRECERTIFICATE TBS PRE_SIGN synthetic-demo-tls-server-dv "$SMOKE_DIR/tls-precert-valid.tbs.der")
check "PASS: valid precertificate TBS (HTTP)" 200 "$code"
check "PASS: verdict" PASS "$(field "$SMOKE_DIR/pass.json" verdict)"
check "PASS: signing permitted with approval" true "$(field "$SMOKE_DIR/pass.json" signingPermitted)"
check "PASS: lint engine completed all required linters" true "$(python3 -c "import json; print(str(all(e['completed'] for e in json.load(open('$SMOKE_DIR/pass.json'))['engines'])).lower())")"
lint fail.json PRECERTIFICATE TBS PRE_SIGN synthetic-demo-tls-server-dv "$SMOKE_DIR/tls-precert-400-days.tbs.der" >/dev/null
check "FAIL: 400-day precertificate" FAIL "$(field "$SMOKE_DIR/fail.json" verdict)"
check "FAIL: no approval issued" null "$(field "$SMOKE_DIR/fail.json" approval)"
lint dup.json PRECERTIFICATE TBS PRE_SIGN synthetic-demo-tls-server-dv "$SMOKE_DIR/tls-precert-duplicate-eku.tbs.der" >/dev/null
check "FAIL: duplicate extension" FAIL "$(field "$SMOKE_DIR/dup.json" verdict)"
code=$(lint ber.json PRECERTIFICATE TBS PRE_SIGN synthetic-demo-tls-server-dv "$SMOKE_DIR/tls-precert-not-der.tbs.der")
check "FAIL: BER (non-DER) artifact is an artifact defect (HTTP 200)" "200 FAIL" "$code $(field "$SMOKE_DIR/ber.json" verdict)"
code=$(lint garbage.json PRECERTIFICATE TBS PRE_SIGN synthetic-demo-tls-server-dv "$SMOKE_DIR/garbage.bin")
check "FAIL: garbage artifact (HTTP 200)" "200 FAIL" "$code $(field "$SMOKE_DIR/garbage.json" verdict)"
check "invalid API request is HTTP 400" 400 "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $CA_TOKEN" -H 'Content-Type: application/json' -d '{"phase":"PRE_SIGN"}' "$URL/v1/lint")"
lint indet.json CRL TBS PRE_SIGN synthetic-demo-subscriber-crl "$SMOKE_DIR/subscriber-crl.tbs.der" >/dev/null
check "INDETERMINATE: CRL without previous CRL number" INDETERMINATE "$(field "$SMOKE_DIR/indet.json" verdict)"
check "INDETERMINATE: signing held" false "$(field "$SMOKE_DIR/indet.json" signingPermitted)"
lint crlpass.json CRL TBS PRE_SIGN synthetic-demo-subscriber-crl "$SMOKE_DIR/subscriber-crl.tbs.der" '{"previousCrlNumber":"6"}' >/dev/null
check "PASS: same CRL with previous CRL number" PASS "$(field "$SMOKE_DIR/crlpass.json" verdict)"

echo "== CLI (remote mode) exit codes"
set +e
"${COMPOSE[@]}" run --rm -T tools /app/tools/leaf-checker-cli.jar lint --server http://lint:8443 --token-file /work/ca.token --in /work/tls-precert-valid.tbs.der \
  --type PRECERTIFICATE --phase PRE_SIGN --profile synthetic-demo-tls-server-dv > "$SMOKE_DIR/cli-pass.json"; rc_pass=$?
"${COMPOSE[@]}" run --rm -T tools /app/tools/leaf-checker-cli.jar lint --server http://lint:8443 --token-file /work/ca.token --in /work/tls-precert-400-days.tbs.der \
  --type PRECERTIFICATE --phase PRE_SIGN --profile synthetic-demo-tls-server-dv > "$SMOKE_DIR/cli-fail.json"; rc_fail=$?
"${COMPOSE[@]}" run --rm -T tools /app/tools/leaf-checker-cli.jar lint --server http://lint:8443 --token-file /work/ca.token --in /work/subscriber-crl.tbs.der \
  --type CRL --phase PRE_SIGN --profile synthetic-demo-subscriber-crl > "$SMOKE_DIR/cli-indet.json"; rc_ind=$?
set -e
check "CLI exit code PASS" 0 "$rc_pass"; check "CLI exit code FAIL" 10 "$rc_fail"; check "CLI exit code INDETERMINATE" 11 "$rc_ind"

echo "== reference CA: gated issuance of precert, certificate, OCSP response and CRL"
set +e
NIXI_LINT_TOKEN=$CA_TOKEN "${COMPOSE[@]}" run --rm -T -e NIXI_LINT_TOKEN tools /app/tools/reference-ca.jar demo --server http://lint:8443 --keys /keys --out /work/reference-ca \
  > "$SMOKE_DIR/reference-ca.json" 2> "$SMOKE_DIR/reference-ca.log"; rc_ca=$?
set -e
sed 's/^/    /' "$SMOKE_DIR/reference-ca.log" | grep -v "Picked up" || true
check "reference CA flow all steps as expected" 0 "$rc_ca"

echo "== worker outage: stop lint-engine"
"${COMPOSE[@]}" stop lint-engine >/dev/null
lint outage.json PRECERTIFICATE TBS PRE_SIGN synthetic-demo-tls-server-dv "$SMOKE_DIR/tls-precert-valid.tbs.der" >/dev/null
check "INDETERMINATE: valid TBS while the lint engine is down" INDETERMINATE "$(field "$SMOKE_DIR/outage.json" verdict)"
check "outage: no approval issued" null "$(field "$SMOKE_DIR/outage.json" approval)"
sleep 6 # readiness caches the engine verification for 5 s
check "outage: readiness reports DOWN" 503 "$(curl -s -o /dev/null -w '%{http_code}' "$URL/actuator/health/readiness")"
"${COMPOSE[@]}" start lint-engine >/dev/null
"${COMPOSE[@]}" up -d --wait --wait-timeout 300 lint-engine >/dev/null
# Like a load balancer, wait until the service reports ready again: readiness stays DOWN until the restarted
# engine's worker pools have answered canary lints (requests sent earlier are answered INDETERMINATE, signing held).
for _ in $(seq 1 120); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$URL/actuator/health/readiness")" = 200 ] && break; sleep 1; done
check "recovery: readiness UP again after warm-up" 200 "$(curl -s -o /dev/null -w '%{http_code}' "$URL/actuator/health/readiness")"
lint recovered.json PRECERTIFICATE TBS PRE_SIGN synthetic-demo-tls-server-dv "$SMOKE_DIR/tls-precert-valid.tbs.der" >/dev/null
check "PASS again after the lint engine recovers" PASS "$(field "$SMOKE_DIR/recovered.json" verdict)"

echo "== policy reload (ADMIN)"
check "policy reload" RELOADED "$(curl -s -X POST -H "Authorization: Bearer $ADMIN_TOKEN" "$URL/v1/admin/policy/reload" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')"
check "reload forbidden for CA token" 403 "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $CA_TOKEN" "$URL/v1/admin/policy/reload")"

echo "== audit log contains hashes, not artifacts"
"${COMPOSE[@]}" exec -T lint cat /audit/decisions.jsonl > "$SMOKE_DIR/audit.jsonl"
B64PREFIX=$(base64 -w0 "$SMOKE_DIR/tls-precert-valid.tbs.der" | cut -c1-48)
check "audit has records" yes "$([ -s "$SMOKE_DIR/audit.jsonl" ] && echo yes || echo no)"
check "audit/logs do not contain artifact bytes or tokens" clean "$( ( cat "$SMOKE_DIR/audit.jsonl"; "${COMPOSE[@]}" logs lint 2>&1 ) | grep -qE "$B64PREFIX|$CA_TOKEN" && echo leaked || echo clean)"

python3 - "$SMOKE_DIR/smoke-report.json" "$PASSED" "$FAILED" "$(IFS=,; echo "${RESULTS[*]}")" <<'PY'
import json, sys, datetime
out, p, f, rows = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
json.dump({"generated": datetime.datetime.now(datetime.timezone.utc).isoformat(), "passed": p, "failed": f, "checks": json.loads("[" + rows + "]")}, open(out, "w"), indent=2)
PY
echo "== smoke test: $PASSED passed, $FAILED failed (report: build/smoke/smoke-report.json)"
if [ "${KEEP_UP:-1}" = "0" ]; then "${COMPOSE[@]}" down -v >/dev/null; fi
[ "$FAILED" -eq 0 ]
