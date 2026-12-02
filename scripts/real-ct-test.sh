#!/usr/bin/env bash
# Real-world Certificate Transparency test: verifies the embedded SCTs of a REAL, publicly logged TLS certificate
# against the REAL Chrome CT log list, through the real services in production mode.
#
#   scripts/real-ct-test.sh [domain]          # default www.example.com; images must exist
#
# Steps:
#   1. downloads the Chrome log list v3 from www.gstatic.com and verifies its signature under the pinned Google key
#      (config/chrome-ct-log-list-pubkey.pem), installing it into a COPY of the policy (scripts/update-ct-log-list.sh)
#   2. fetches a current final certificate for <domain> with embedded SCTs, its issuing CA and root, from crt.sh
#   3. onboards that chain as a TEST bundle with a TLS OV profile (evidence marked TEST ONLY)
#   4. POST_SIGN lints the certificate and reports the CT-SCT-VERIFIED check, then the same certificate with one SCT
#      signature byte flipped (must not verify)
#
# Only CT-SCT-VERIFIED is asserted: a real CA's certificate is not expected to match the template profile field by
# field (that is what your own profile is for). Needs network access to www.gstatic.com and crt.sh.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
DOMAIN=${1:-www.example.com}
W="$ROOT/build/real-ct"
PIN="$ROOT/config/chrome-ct-log-list-pubkey.pem"
COMPOSE=(docker compose -p leaf-checker-real-ct -f "$ROOT/deploy/docker-compose.yml")
LINT_PORT=${LINT_PORT:-8443}
rm -rf "$W"; mkdir -p "$W/certs"

echo "== 1. real Chrome CT log list (signature verified under $PIN)"
cp -r "$ROOT/deploy/policy" "$W/policy"
"$ROOT/scripts/update-ct-log-list.sh" "$W/policy" "$PIN" | grep -E "log list version|REFUSED"

echo "== 2. real certificate for $DOMAIN from crt.sh"
python3 -I - "$DOMAIN" "$W/certs" <<'PY'
import json, subprocess, sys, time, urllib.parse, urllib.request
domain, out = sys.argv[1], sys.argv[2]

def get(url, tries=4):
    for i in range(tries):
        try:
            with urllib.request.urlopen(url, timeout=90) as r:
                return r.read()
        except Exception as e:  # crt.sh is often busy (502/503)
            if i == tries - 1:
                raise
            time.sleep(10 * (i + 1))

def text(pem_path):
    return subprocess.run(["openssl", "x509", "-in", pem_path, "-noout", "-text"], capture_output=True, text=True, check=True).stdout

def ext(pem_path, name):
    r = subprocess.run(["openssl", "x509", "-in", pem_path, "-noout", "-ext", name], capture_output=True, text=True)
    return r.stdout.strip().splitlines()[-1].replace(":", "").replace("keyid", "").strip() if r.returncode == 0 and r.stdout.strip() else ""

entries = json.loads(get("https://crt.sh/?q=" + urllib.parse.quote(domain) + "&output=json&exclude=expired"))
entries.sort(key=lambda e: e["not_before"], reverse=True)
leaf = None
for e in entries[:20]:
    p = f"{out}/leaf-{e['id']}.pem"
    open(p, "wb").write(get(f"https://crt.sh/?d={e['id']}"))
    t = text(p)
    if "Poison" not in t and "Signed Certificate Timestamp" in t:
        leaf = p
        print("leaf  crt.sh id", e["id"], "|", e["issuer_name"], "| notBefore", e["not_before"])
        break
if not leaf:
    sys.exit("no current final certificate with embedded SCTs found for " + domain + " on crt.sh (some CAs, e.g. Let's Encrypt, "
             "log only precertificates; try a domain whose CA also logs final certificates, e.g. www.digicert.com)")
chain, cur = [], leaf
for depth in range(4):
    aki = ext(cur, "authorityKeyIdentifier")
    cands = json.loads(get(f"https://crt.sh/?ski={aki}&output=json"))
    nxt = None
    for c in cands:  # prefer the self-signed certificate if this key is a root, else the newest
        p = f"{out}/ca-{c['id']}.pem"
        open(p, "wb").write(get(f"https://crt.sh/?d={c['id']}"))
        if subprocess.run(["openssl", "verify", "-partial_chain", "-CAfile", p, cur], capture_output=True).returncode == 0:
            selfsigned = ext(p, "authorityKeyIdentifier") in ("", aki)
            if nxt is None or selfsigned:
                nxt = (p, selfsigned)
            if selfsigned:
                break
    if nxt is None:
        sys.exit("issuer of %s not found on crt.sh" % cur)
    chain.append(nxt[0])
    print("ca    ", subprocess.run(["openssl", "x509", "-in", nxt[0], "-noout", "-subject"], capture_output=True, text=True).stdout.strip(),
          "(root)" if nxt[1] else "")
    if nxt[1]:
        break
    cur = nxt[0]
json.dump({"leaf": leaf, "issuing": chain[0], "root": chain[-1], "chain": chain}, open(f"{out}/chain.json", "w"))
PY
python3 -I - "$W/certs/chain.json" "$W" <<'PY'
import json, sys, subprocess
c = json.load(open(sys.argv[1])); w = sys.argv[2]
subprocess.run(["openssl", "x509", "-in", c["leaf"], "-outform", "der", "-out", f"{w}/leaf.der"], check=True)
certs = [{"name": "Real root", "file": c["root"], "role": "ROOT", "authorizedProfiles": []}]
for i, p in enumerate(c["chain"][:-1][::-1]):
    issuing = p == c["issuing"]
    certs.append({"name": "Real issuing CA" if issuing else f"Real intermediate {i}", "file": p, "role": "INTERMEDIATE",
                  "authorizedProfiles": ["realct-tls-server-ov"] if issuing else []})
json.dump({"id": "real-ct-test", "version": "test", "description": "TEST ONLY: public chain fetched from crt.sh",
           "certificates": certs}, open(f"{w}/bundle.json", "w"), indent=2)
PY

echo "== 3. test bundle and profile"
PA=(python3 "$ROOT/scripts/policy-admin.py")
(cd "$W" && "${PA[@]}" bundle --policy "$W/policy" bundle.json --allow-unchained >/dev/null)
"${PA[@]}" profile --policy "$W/policy" --template synthetic-demo-tls-server-ov --id realct-tls-server-ov --bundle real-ct-test \
  --trust-program PUBLIC_WEBPKI --title "TEST ONLY: real CT check" --hierarchy "public chain" --issuer "Real issuing CA" >/dev/null
"${PA[@]}" authorize --policy "$W/policy" --id realct-tls-server-ov --evidence "TEST ONLY: real-ct-test.sh" >/dev/null
"${PA[@]}" verify --policy "$W/policy" --id realct-tls-server-ov --review "TEST ONLY: real-ct-test.sh" >/dev/null

echo "== 4. POST_SIGN lint through the services"
TOKEN=$(openssl rand -hex 24)
TOKEN_SHA256=$(printf %s "$TOKEN" | sha256sum | cut -d' ' -f1)
export NIXI_LINT_CLIENTS_JSON="{\"nixi\":{\"lint\":{\"clients\":[{\"id\":\"real-ct\",\"tokenSha256\":\"$TOKEN_SHA256\",\"roles\":[\"LINT\"]}]}}}"
export LEAF_CHECKER_POLICY_DIR="$W/policy" NIXI_LINT_ALLOWED_ACTIVATIONS=PRODUCTION
cleanup() { if [ "${KEEP_UP:-0}" != "1" ]; then "${COMPOSE[@]}" down -v >/dev/null 2>&1 || true; fi; }
trap cleanup EXIT
"${COMPOSE[@]}" up -d --wait --wait-timeout 300 --force-recreate lint-engine lint >/dev/null
python3 -I - "http://127.0.0.1:$LINT_PORT" "$TOKEN" "$W" <<'PY'
import base64, json, sys, urllib.request
url, token, w = sys.argv[1:4]
der = open(f"{w}/leaf.der", "rb").read()

def lint(data):
    req = {"artifact": {"type": "CERTIFICATE", "form": "SIGNED", "encoding": "BASE64_DER", "data": base64.b64encode(data).decode()},
           "phase": "POST_SIGN", "profileId": "realct-tls-server-ov"}
    r = urllib.request.Request(url + "/v1/lint", json.dumps(req).encode(), {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(r, timeout=60) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as e:
        sys.exit(f"HTTP {e.code}: {e.read()[:500]}")

def ct(d):
    for c in d["checks"]:
        if c.get("ruleId", c.get("id")) == "CT-SCT-VERIFIED":
            return c
    return {}

d1 = lint(der)
results = {"certificate": ct(d1)}
ok = ct(d1).get("status") == "PASS"
# flip one byte inside the last SCT's signature: extnID OID, then the extnValue OCTET STRING whose last bytes are the
# final SCT's signature
oid = bytes.fromhex("060a2b06010401d679020402")
i = der.find(oid)
if i > 0:
    t = i + len(oid)                      # OCTET STRING tag (the extension is not critical, so no BOOLEAN)
    n = der[t + 1]
    hdr = 2 + ((n & 0x7f) if n & 0x80 else 0)
    length = int.from_bytes(der[t + 2:t + hdr], "big") if n & 0x80 else n
    tampered = bytearray(der)
    tampered[t + hdr + length - 4] ^= 0x01
    d2 = lint(bytes(tampered))
    results["tampered SCT"] = ct(d2)
    ok &= ct(d2).get("status") == "FAIL"
else:
    ok = False
for k, v in results.items():
    print(f"  {k:<14} CT-SCT-VERIFIED {v.get('status')}: {'; '.join(v.get('messages', []))[:400]}")
json.dump({"ok": ok, "checks": results, "verdict": d1["verdict"], "findings": [f for f in d1["findings"] if f.get("blocking")]},
          open(f"{w}/real-ct-result.json", "w"), indent=2)
print(("REAL CT CHECK AS EXPECTED" if ok else "REAL CT CHECK MISMATCH") + f"; details in {w}/real-ct-result.json")
sys.exit(0 if ok else 1)
PY
