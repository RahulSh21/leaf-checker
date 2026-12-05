#!/usr/bin/env bash
# Integration acceptance test: the CA-product-neutral example CA (examples/generic-ca-python, built on the Python SDK)
# issues 7 certificate types through the REAL services and checks every refusal. Runs twice: with an Ed25519 and with
# an ES256 (EC P-256) approval key, so the Python verifier is checked against approvals signed by the Java service.
#
#   scripts/example-ca-test.sh           # images must exist (scripts/smoke-test.sh builds them)
#   KEEP_UP=1 scripts/example-ca-test.sh # leave the services running
#
# Requires: docker (compose v2), python3 with the `cryptography` package, openssl, sha256sum.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
export SMOKE_DIR="$ROOT/build/example-ca" LINT_PORT=${LINT_PORT:-8443}
TOOLS_UID=$(id -u); TOOLS_GID=$(id -g)
export TOOLS_UID TOOLS_GID
COMPOSE=(docker compose -p leaf-checker-example-ca -f "$ROOT/deploy/docker-compose.yml")
mkdir -p "$SMOKE_DIR"
CA_TOKEN=$(openssl rand -hex 24)
printf %s "$CA_TOKEN" > "$SMOKE_DIR/ca.token"; chmod 600 "$SMOKE_DIR/ca.token"
TOKEN_SHA256=$(printf %s "$CA_TOKEN" | sha256sum | cut -d' ' -f1)
export NIXI_LINT_CLIENTS_JSON="{\"nixi\":{\"lint\":{\"clients\":[{\"id\":\"example-ca\",\"tokenSha256\":\"$TOKEN_SHA256\",\"roles\":[\"LINT\",\"APPROVE\"]}]}}}"
cleanup() { if [ "${KEEP_UP:-0}" != "1" ]; then "${COMPOSE[@]}" down -v >/dev/null 2>&1 || true; fi; }
trap cleanup EXIT

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$SMOKE_DIR/approval-es256.key.pem" 2>/dev/null
chmod 644 "$SMOKE_DIR/approval-es256.key.pem"   # read by the container user; a throwaway test key
RC=0
for KEY in ed25519 es256; do
  if [ "$KEY" = es256 ]; then export APPROVAL_KEY_FILE="$SMOKE_DIR/approval-es256.key.pem"; else unset APPROVAL_KEY_FILE; fi
  echo "== approval key: $KEY"
  "${COMPOSE[@]}" up -d --wait --wait-timeout 300 --force-recreate lint-engine lint >/dev/null
  if [ ! -d "$SMOKE_DIR/fixtures" ]; then
    "${COMPOSE[@]}" run --rm -T tools /app/tools/reference-ca.jar gen-fixtures --keys /keys --out /work/fixtures >/dev/null
  fi
  python3 "$ROOT/examples/generic-ca-python/example_ca.py" --self-test --url "http://127.0.0.1:$LINT_PORT" \
    --token-file "$SMOKE_DIR/ca.token" --fixtures "$SMOKE_DIR/fixtures" --keys "$ROOT/deploy/demo/keys" \
    --out "$SMOKE_DIR/example-ca-$KEY.json" || RC=1
done
exit $RC
