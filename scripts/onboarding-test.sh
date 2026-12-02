#!/usr/bin/env bash
# CA onboarding acceptance test with an independent (non-NIXI, non-synthetic) CA hierarchy:
#
#   1. creates "Example Trust" with openssl: Root R1 (P-384) -> TLS Issuing CA G1 (P-256),
#      S-MIME Issuing CA G1 (P-256), Code Signing CA G1 (RSA 3072)
#   2. onboards it into a COPY of the policy with scripts/policy-admin.py: bundle, three profiles from templates,
#      authorization evidence and profile review -> activation PRODUCTION
#   3. starts the real services in production mode (only PRODUCTION profiles allowed, fresh approval key)
#   4. issues a TLS OV precertificate, an S/MIME mailbox certificate and a code signing certificate through the example
#      CA (Python SDK): TBS built from the onboarded CA, PRE_SIGN, SigningGuard, signed with the CA key, POST_SIGN
#   5. negative checks: a rogue CA with the same name, a profile the CA is not authorized for, a profile still
#      missing evidence, and a synthetic demo profile in production mode
#
# This is the same procedure a customer follows for its own CA (docs/INSTALLATION_AND_USAGE.md Part C), automated.
#   scripts/onboarding-test.sh           # images must exist (scripts/smoke-test.sh builds them)
# Requires: docker (compose v2), python3 with `cryptography`, openssl, sha256sum.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
W="$ROOT/build/onboarding"
PY=(python3 "$ROOT/scripts/policy-admin.py")
COMPOSE=(docker compose -p leaf-checker-onboarding -f "$ROOT/deploy/docker-compose.yml")
LINT_PORT=${LINT_PORT:-8443}
rm -rf "$W/pki" "$W/policy"; mkdir -p "$W/pki"
cd "$W/pki"

echo "== 1. Example Trust CA hierarchy (openssl)"
URLS='crlDistributionPoints=URI:http://crl.example.net/root-r1.crl
authorityInfoAccess=caIssuers;URI:http://repo.example.net/root-r1.der
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign,digitalSignature'
cat > ext.cnf <<EOF
[root]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[tls]
$URLS
extendedKeyUsage=serverAuth
certificatePolicies=2.23.140.1.2.2
[smime]
$URLS
extendedKeyUsage=emailProtection
certificatePolicies=2.23.140.1.5.1.3
[cs]
$URLS
extendedKeyUsage=codeSigning
certificatePolicies=2.23.140.1.4.1
EOF
O="/C=IN/O=Example Trust Services Pvt Ltd"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out root.key 2>/dev/null
openssl req -x509 -new -key root.key -sha384 -days 3650 -subj "$O/CN=Example Trust Root R1" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out root.pem
issue_ca() { # name key-type cn
  if [ "$2" = rsa ]; then openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$1.key" 2>/dev/null
  else openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1.key" 2>/dev/null; fi
  openssl req -new -key "$1.key" -subj "$O/CN=$3" -out "$1.csr"
  openssl x509 -req -in "$1.csr" -CA root.pem -CAkey root.key -sha384 -days 1825 -set_serial "0x$(openssl rand -hex 16)" \
    -extfile ext.cnf -extensions "$1" -out "$1.pem" 2>/dev/null
}
issue_ca tls ec "Example Trust TLS Issuing CA G1"
issue_ca smime ec "Example Trust SMIME Issuing CA G1"
issue_ca cs rsa "Example Trust Code Signing CA G1"
openssl verify -CAfile root.pem tls.pem smime.pem cs.pem
# a rogue CA with the same name as the TLS issuing CA, NOT in the bundle
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out rogue-root.key 2>/dev/null
openssl req -x509 -new -key rogue-root.key -sha384 -days 365 -subj "/C=IN/O=Rogue/CN=Rogue Root" -addext "basicConstraints=critical,CA:TRUE" -out rogue-root.pem
sed -i 's/^\[tls\]$/[tls]/' ext.cnf
cp tls.csr rogue.csr
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out rogue.key 2>/dev/null
openssl req -new -key rogue.key -subj "$O/CN=Example Trust TLS Issuing CA G1" -out rogue.csr
openssl x509 -req -in rogue.csr -CA rogue-root.pem -CAkey rogue-root.key -sha384 -days 365 -set_serial 7 -extfile ext.cnf -extensions tls -out rogue.pem 2>/dev/null

echo "== 2. onboarding with policy-admin (copy of the shipped policy)"
cp -r "$ROOT/deploy/policy" "$W/policy"
P="$W/policy"
cat > bundle.json <<'EOF'
{
  "id": "example-trust",
  "version": "2026.12.0",
  "description": "Example Trust Services: Root R1 > TLS / SMIME / Code Signing issuing CAs (test hierarchy)",
  "certificates": [
    {"name": "Example Trust Root R1", "file": "root.pem", "role": "ROOT", "authorizedProfiles": []},
    {"name": "Example Trust TLS Issuing CA G1", "file": "tls.pem", "role": "INTERMEDIATE",
     "authorizedProfiles": ["exampletrust-tls-server-ov", "exampletrust-tls-server-dv"], "issuanceNotBefore": "2026-01-01T00:00:00Z", "issuanceNotAfter": null},
    {"name": "Example Trust SMIME Issuing CA G1", "file": "smime.pem", "role": "INTERMEDIATE",
     "authorizedProfiles": ["exampletrust-smime-mv-strict"], "issuanceNotBefore": "2026-01-01T00:00:00Z", "issuanceNotAfter": null},
    {"name": "Example Trust Code Signing CA G1", "file": "cs.pem", "role": "INTERMEDIATE",
     "authorizedProfiles": ["exampletrust-code-signing-ov"], "issuanceNotBefore": "2026-01-01T00:00:00Z", "issuanceNotAfter": null}
  ]
}
EOF
"${PY[@]}" bundle --policy "$P" bundle.json
mkprofile() { # template id program title issuer
  "${PY[@]}" profile --policy "$P" --template "$1" --id "$2" --bundle example-trust --trust-program "$3" --title "$4" \
    --hierarchy "Example Trust Root R1 > $5" --issuer "$5" >/dev/null
}
mkprofile synthetic-demo-tls-server-ov exampletrust-tls-server-ov PUBLIC_WEBPKI "Example Trust: TLS server OV" "Example Trust TLS Issuing CA G1"
mkprofile synthetic-demo-tls-server-dv exampletrust-tls-server-dv PUBLIC_WEBPKI "Example Trust: TLS server DV (not yet authorized)" "Example Trust TLS Issuing CA G1"
mkprofile synthetic-demo-smime-mv-strict exampletrust-smime-mv-strict PUBLIC_SMIME "Example Trust: S/MIME mailbox strict" "Example Trust SMIME Issuing CA G1"
mkprofile synthetic-demo-code-signing-ov exampletrust-code-signing-ov PUBLIC_CODESIGNING "Example Trust: code signing OV" "Example Trust Code Signing CA G1"
for id in exampletrust-tls-server-ov exampletrust-smime-mv-strict exampletrust-code-signing-ov; do   # DV stays EVIDENCE_MISSING
  "${PY[@]}" authorize --policy "$P" --id "$id" --evidence "TEST ONLY: onboarding acceptance test, no real audit" \
    --evidence "TEST ONLY: Example Trust CPS v0.1 lists $id" --approver "onboarding-test.sh" >/dev/null
  "${PY[@]}" verify --policy "$P" --id "$id" --review "TEST ONLY: automated onboarding acceptance test" >/dev/null
done
"${PY[@]}" status --policy "$P" | grep -E "exampletrust|activation" || true

echo "== 3. services in production mode"
CA_TOKEN=$(openssl rand -hex 24); printf %s "$CA_TOKEN" > "$W/ca.token"; chmod 600 "$W/ca.token"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$W/approval.key.pem" 2>/dev/null; chmod 644 "$W/approval.key.pem"
TOKEN_SHA256=$(printf %s "$CA_TOKEN" | sha256sum | cut -d' ' -f1)
export NIXI_LINT_CLIENTS_JSON="{\"nixi\":{\"lint\":{\"clients\":[{\"id\":\"example-trust-ca\",\"tokenSha256\":\"$TOKEN_SHA256\",\"roles\":[\"LINT\",\"APPROVE\"]}]}}}"
export APPROVAL_KEY_FILE="$W/approval.key.pem" LEAF_CHECKER_POLICY_DIR="$P" NIXI_LINT_ALLOWED_ACTIVATIONS=PRODUCTION
cleanup() { if [ "${KEEP_UP:-0}" != "1" ]; then "${COMPOSE[@]}" down -v >/dev/null 2>&1 || true; fi; }
trap cleanup EXIT
"${COMPOSE[@]}" up -d --wait --wait-timeout 300 --force-recreate lint-engine lint >/dev/null

echo "== 4-5. issuance through the example CA and negative checks"
python3 "$ROOT/examples/generic-ca-python/onboarding_check.py" --url "http://127.0.0.1:$LINT_PORT" --token-file "$W/ca.token" \
  --pki "$W/pki" --out "$W/onboarding-result.json"
