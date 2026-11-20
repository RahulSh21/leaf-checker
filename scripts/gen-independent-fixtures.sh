#!/usr/bin/env bash
# Generates certificates with OpenSSL (independent of Bouncy Castle and of this code base). Expected outcomes are
# written by hand from the cited requirements in fixtures/independent/expected.json, not computed by the linter.
set -euo pipefail
cd "$(dirname "$0")/../fixtures/independent"
rm -f *.der *.pem *.cnf
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key.pem -out ca.pem -days 3650 \
  -subj "/C=IN/O=SYNTHETIC OPENSSL ORACLE/CN=SYNTHETIC OpenSSL Oracle CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -addext "subjectKeyIdentifier=hash" 2>/dev/null
mk() { # name days extensions [keyspec]
  local name=$1 days=$2 ext=$3 key=${4:-ec}
  if [ "$key" = rsa1024 ]; then openssl genrsa -out "$name.key.pem" 1024 2>/dev/null; else openssl ecparam -name prime256v1 -genkey -noout -out "$name.key.pem"; fi
  openssl req -new -key "$name.key.pem" -subj "/CN=www.synthetic-oracle-nixi.in" -out "$name.csr" 2>/dev/null
  printf '%b\n' "$ext" > "$name.cnf"
  openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca.key.pem -set_serial "0x$(openssl rand -hex 16)" -days "$days" \
    -extfile "$name.cnf" -out "$name.pem" 2>/dev/null
  openssl x509 -in "$name.pem" -outform DER -out "$name.der"
  rm -f "$name.csr" "$name.key.pem"
}
BASE='authorityKeyIdentifier=keyid:always\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\ncertificatePolicies=2.23.140.1.2.1'
mk valid-90d 90 "$BASE\nsubjectAltName=DNS:www.synthetic-oracle-nixi.in"
mk validity-400d 400 "$BASE\nsubjectAltName=DNS:www.synthetic-oracle-nixi.in"
mk no-san 90 "$BASE"
mk ca-true-leaf 90 "$BASE\nsubjectAltName=DNS:www.synthetic-oracle-nixi.in\nbasicConstraints=critical,CA:TRUE"
mk private-ip 90 "$BASE\nsubjectAltName=DNS:www.synthetic-oracle-nixi.in,IP:10.0.0.1"
mk bad-wildcard 90 "$BASE\nsubjectAltName=DNS:foo.*.synthetic-oracle-nixi.in"
mk rsa1024 90 "$BASE\nsubjectAltName=DNS:www.synthetic-oracle-nixi.in" rsa1024
mk email-eku 90 "authorityKeyIdentifier=keyid:always\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,emailProtection\ncertificatePolicies=2.23.140.1.2.1\nsubjectAltName=DNS:www.synthetic-oracle-nixi.in"
mk ku-certsign 90 "authorityKeyIdentifier=keyid:always\nkeyUsage=critical,digitalSignature,keyCertSign\nextendedKeyUsage=serverAuth\ncertificatePolicies=2.23.140.1.2.1\nsubjectAltName=DNS:www.synthetic-oracle-nixi.in"
mk cn-not-in-san 90 "$BASE\nsubjectAltName=DNS:other.synthetic-oracle-nixi.in"
rm -f *.cnf ca.key.pem
openssl x509 -in ca.pem -outform DER -out ca.der
# Independent signature/path oracle: openssl verify results
for f in *.pem; do [ "$f" = ca.pem ] && continue; printf '%s %s\n' "${f%.pem}" "$(openssl verify -CAfile ca.pem "$f" >/dev/null 2>&1 && echo OK || echo FAIL)"; done > openssl-verify.txt
openssl version > openssl-version.txt
echo "generated $(ls *.der | wc -l) DER files"
