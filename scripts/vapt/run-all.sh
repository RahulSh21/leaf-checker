#!/usr/bin/env bash
# Re-runs the automated part of the VAPT self-assessment (see docs/VAPT_REPORT.md) against locally built images:
#   1. Trivy: both images (fails on fixable CRITICAL/HIGH), IaC under deploy/ (fails on HIGH/CRITICAL), repository secrets
#   2. a throw-away compose stack with random client tokens
#   3. OWASP ZAP API scan driven by the OpenAPI document (authenticated)
#   4. scripts/vapt/attack-suite.py (scripted manual attacks)
# Results: build/vapt/. Requires Docker and the images leaf-checker/service:0.1.0 and leaf-checker/lint-engine:1.54.0.
# Optional: TRIVY_ARGS for image/fs scans (e.g. "--db-repository mirror.gcr.io/aquasec/trivy-db:2" or, offline,
# "--skip-db-update --skip-java-db-update"), TRIVY_CONFIG_ARGS for IaC scans (e.g. "--skip-check-update"),
# TRIVY_CACHE (host directory).
set -euo pipefail
cd "$(dirname "$0")/../.."
OUT=build/vapt
mkdir -p "$OUT" build/fixtures
TRIVY_IMAGE=aquasec/trivy:0.69.1
ZAP_IMAGE=zaproxy/zap-stable:2.17.0
TRIVY_CACHE=${TRIVY_CACHE:-$PWD/build/trivy-cache}
mkdir -p "$TRIVY_CACHE"
PROJECT=lc-vapt
rc=0

trivy_run() {
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$TRIVY_CACHE:/root/.cache/trivy" -v "$PWD:/src:ro" -v "$PWD/$OUT:/out" \
    ${TRIVY_DOCKER_ARGS:-} "$TRIVY_IMAGE" "$@"
}
trivy() { trivy_run "$@" ${TRIVY_ARGS:-}; }
trivy_config() { trivy_run config "$@" ${TRIVY_CONFIG_ARGS:-}; }

echo "== 1. Trivy"
for img in leaf-checker/service:0.1.0 leaf-checker/lint-engine:1.54.0; do
  name=$(echo "$img" | tr '/:' '__')
  trivy image -q --scanners vuln --format json -o "/out/trivy-$name.json" "$img"
  if ! trivy image -q --scanners vuln --severity CRITICAL,HIGH --ignore-unfixed --exit-code 1 "$img"; then
    echo "FAIL: fixable CRITICAL/HIGH vulnerabilities in $img"; rc=1
  fi
done
# Kustomize overlays (deploy/k8s-staging) hold partial patches that only make sense merged with their base, so they
# are scanned as rendered manifests instead of file by file.
if ! trivy_config -q --severity HIGH,CRITICAL --exit-code 1 --skip-dirs /src/deploy/k8s-staging --format table /src/deploy; then
  echo "FAIL: HIGH/CRITICAL IaC findings"; rc=1
fi
trivy_config -q --skip-dirs /src/deploy/k8s-staging --format json -o /out/trivy-iac.json /src/deploy
mkdir -p "$OUT/rendered"
if command -v kubectl >/dev/null; then kubectl kustomize deploy/k8s-staging > "$OUT/rendered/k8s-staging.yaml"
elif command -v kustomize >/dev/null; then kustomize build deploy/k8s-staging > "$OUT/rendered/k8s-staging.yaml"
else echo "FAIL: kubectl or kustomize is needed to render deploy/k8s-staging for the IaC scan"; rc=1; fi
if [ -s "$OUT/rendered/k8s-staging.yaml" ]; then
  if ! trivy_config -q --severity HIGH,CRITICAL --exit-code 1 --format table "/out/rendered"; then
    echo "FAIL: HIGH/CRITICAL IaC findings in the rendered staging overlay"; rc=1
  fi
fi
# Repository secrets: only the SYNTHETIC demo keys under deploy/demo/keys are expected.
trivy fs -q --scanners secret --skip-dirs /src/build --skip-dirs /src/dist --skip-dirs /src/.cifuzz-corpus --format json -o /out/trivy-secrets.json /src
python3 -I - "$OUT/trivy-secrets.json" <<'EOF' || rc=1
import json, sys
d = json.load(open(sys.argv[1]))
bad = [r["Target"] for r in d.get("Results", []) for s in (r.get("Secrets") or []) if not r["Target"].startswith("deploy/demo/keys/")]
print("secrets outside deploy/demo/keys:", bad or "none")
sys.exit(1 if bad else 0)
EOF

echo "== 2. compose stack"
TOKEN=$(openssl rand -hex 24); RO=$(openssl rand -hex 24)
h() { printf %s "$1" | sha256sum | cut -d' ' -f1; }
export NIXI_LINT_CLIENTS_JSON="{\"nixi\":{\"lint\":{\"clients\":[{\"id\":\"ca\",\"tokenSha256\":\"$(h "$TOKEN")\",\"roles\":[\"LINT\",\"APPROVE\"]},{\"id\":\"reader\",\"tokenSha256\":\"$(h "$RO")\",\"roles\":[\"LINT\"]}]}}}"
COMPOSE=(docker compose -p "$PROJECT" -f deploy/docker-compose.yml)
trap '"${COMPOSE[@]}" down -v >/dev/null 2>&1 || true' EXIT
"${COMPOSE[@]}" up -d --wait --wait-timeout 600
for _ in $(seq 1 120); do [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8443/actuator/health/readiness)" = 200 ] && break; sleep 1; done
docker run --rm --entrypoint java -u "$(id -u):$(id -g)" -v "$PWD/deploy/demo/keys:/keys:ro" -v "$PWD/build/fixtures:/out" leaf-checker/service:0.1.0 \
  -jar /app/tools/reference-ca.jar gen-fixtures --keys /keys --out /out >/dev/null

echo "== 3. ZAP API scan"
mkdir -p "$OUT/zap" && chmod 777 "$OUT/zap"
docker run --rm --network "${PROJECT}_frontend" -v "$PWD/$OUT/zap:/zap/wrk:rw" -e ZAP_AUTH_HEADER=Authorization -e ZAP_AUTH_HEADER_VALUE="Bearer $TOKEN" \
  "$ZAP_IMAGE" zap-api-scan.py -t http://lint:8443/v1/openapi.yaml -f openapi -O http://lint:8443 -r zap-api.html -J zap-api.json -w zap-api.md -a \
  > "$OUT/zap/zap-console.txt" 2>&1 || true
grep -E "^(FAIL-NEW|WARN-NEW|FAIL-INPROG)" "$OUT/zap/zap-console.txt" || echo "ZAP: no FAIL/WARN"
# Known, analysed false positive: SQL Injection 40018 on artifact.data (no database; base64 decode errors differ) - see VAPT_REPORT.md
fails=$(sed -n 's/^FAIL-NEW: \([0-9]*\).*/\1/p' "$OUT/zap/zap-console.txt" | tail -1)
warns=$(grep -E "^WARN-NEW: " "$OUT/zap/zap-console.txt" | grep -v "\[40018\]" | grep -c . || true)
echo "ZAP: FAIL-NEW=${fails:-?}, unexplained WARN-NEW=${warns}"
if [ "${fails:-1}" != 0 ] || [ "$warns" != 0 ]; then echo "FAIL: ZAP findings need review"; rc=1; fi

echo "== 4. attack suite"
"${COMPOSE[@]}" restart lint >/dev/null   # fresh rate-limit buckets
for _ in $(seq 1 120); do [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8443/actuator/health/readiness)" = 200 ] && break; sleep 1; done
LC_TOKEN=$TOKEN LC_RO_TOKEN=$RO LC_FIXTURES=build/fixtures NO_PROXY=127.0.0.1,localhost python3 scripts/vapt/attack-suite.py "$OUT/attack-suite.json" || rc=1

echo "== VAPT automated checks: $([ $rc = 0 ] && echo PASSED || echo FAILED) (results in $OUT)"
exit $rc
