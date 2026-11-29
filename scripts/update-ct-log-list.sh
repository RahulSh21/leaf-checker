#!/usr/bin/env bash
# Fetches, verifies and installs the Chrome CT log list (v3) into a policy directory.
#
#   scripts/update-ct-log-list.sh <policy-dir> <log-list-public-key.pem> [--version <policyVersion>]
#
# The log list is signed by Google (RSA, SHA-256, PKCS#1 v1.5; signature at log_list.sig). Obtain the signing public
# key (log_list_pubkey.pem) once, out of band, verify its fingerprint through a second channel, and commit it, for
# example as config/chrome-ct-log-list-pubkey.pem. This script then refuses any list whose signature does not verify
# under that pinned key.
#
# After installing, it bumps policyVersion in manifest.json. Load and reload the policy as usual (the loader
# re-validates every log_id = SHA-256(key)). Each decision records the policy SHA-256, which covers the log list.
#
# Tested end to end against a local HTTPS server with a test signing key (genuine list installed; tampered list
# refused with exit 3). www.gstatic.com itself was unreachable from the build environment of this release, so run it
# once against the real endpoint (with the real pinned key) before relying on it.
set -euo pipefail

POLICY=${1:?policy directory}
PUBKEY=${2:?pinned log list signing public key (PEM)}
VERSION=""
if [ "${3:-}" = "--version" ]; then VERSION=${4:?policyVersion}; fi
BASE=${CT_LOG_LIST_BASE:-https://www.gstatic.com/ct/log_list/v3}
NAME=${CT_LOG_LIST_NAME:-chrome-log-list.json}

[ -f "$POLICY/manifest.json" ] || { echo "no manifest.json in $POLICY" >&2; exit 2; }
[ -f "$PUBKEY" ] || { echo "public key $PUBKEY not found" >&2; exit 2; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsS --proto '=https' --tlsv1.2 -o "$tmp/log_list.json" "$BASE/log_list.json"
curl -fsS --proto '=https' --tlsv1.2 -o "$tmp/log_list.sig" "$BASE/log_list.sig"

if ! openssl dgst -sha256 -verify "$PUBKEY" -signature "$tmp/log_list.sig" "$tmp/log_list.json" >/dev/null; then
  echo "REFUSED: log list signature does not verify under $PUBKEY" >&2
  exit 3
fi

# Structural sanity checks before installing (the policy loader repeats the full validation).
python3 -I - "$tmp/log_list.json" <<'EOF'
import base64, hashlib, json, sys
d = json.load(open(sys.argv[1]))
assert "operators" in d and d["operators"], "no operators"
n = 0
for op in d["operators"]:
    for log in op.get("logs", []) + op.get("tiled_logs", []):
        key = base64.b64decode(log["key"])
        assert base64.b64decode(log["log_id"]) == hashlib.sha256(key).digest(), "log_id != SHA-256(key) for " + log.get("description", "?")
        assert "state" in log and len(log["state"]) == 1, "log without a single state: " + log.get("description", "?")
        n += 1
usable = sum(1 for op in d["operators"] for l in op.get("logs", []) + op.get("tiled_logs", []) if set(l["state"]) & {"usable", "qualified", "readonly"})
assert usable >= 2, "fewer than two usable/qualified/readonly logs"
print("log list version %s (%s): %d logs, %d currently usable/qualified/readonly" % (d.get("version"), d.get("log_list_timestamp"), n, usable))
EOF

mkdir -p "$POLICY/ct"
cp "$tmp/log_list.json" "$POLICY/ct/$NAME"
cp "$tmp/log_list.sig" "$POLICY/ct/$NAME.sig"
python3 -I - "$POLICY/manifest.json" "ct/$NAME" "$VERSION" <<'EOF'
import json, sys, time
p, rel, version = sys.argv[1], sys.argv[2], sys.argv[3]
m = json.load(open(p))
m["ctLogList"] = rel
m["policyVersion"] = version or time.strftime("%Y.%m.%d-ct%H%M", time.gmtime())
json.dump(m, open(p, "w"), indent=2)
open(p, "a").write("\n")
print("manifest updated: ctLogList=%s policyVersion=%s" % (rel, m["policyVersion"]))
EOF
echo "Installed. Next: commit the policy change, then reload (POST /v1/admin/policy/reload) or redeploy."
