#!/usr/bin/env bash
# Mirrors the RUN step of the upstream engine Dockerfile (same tag), adapted for Ubuntu 24.04 (glibc).
# Upstream module paths (go list/download and -X flags) are the engine's real package names and cannot be renamed.
set -euxo pipefail
cd /app
M=go.mod
mod() { go list -modfile=$M -m -f "$2" "$1"; }
ver() { mod "$1" '{{.Version}}' | sed 's/[-+].*//g'; }
mkdir -p /usr/local/build /usr/local/lint-engine
for m in badkeys/badkeys:build/badkeys certlint/certlint:lint-engine/certlint CVE-2008-0166/dwk_blocklists_sqlite3:lint-engine/dwk_blocklists_sqlite3 \
         rspeer/python-ftfy:build/ftfy digicert/pkilint:build/linter-b google/paranoid_crypto:build/paranoid kroeckx/x509lint:build/x509lint; do
  src=${m%%:*}; dst=/usr/local/${m##*:}
  go mod download -modfile=$M github.com/$src
  cp -R "$(mod github.com/$src '{{.Dir}}')" "$dst/"
  chmod -R u+w "$dst"
done
pipx install poetry==2.2.1
pipx inject poetry poetry-plugin-bundle==1.7.0
sed -i "s/_VERSION_/$(ver github.com/badkeys/badkeys)/g" linter/badkeys/pyproject.toml
sed -i "s/_VERSION_/$(ver github.com/rspeer/python-ftfy)/g" linter/ftfy/pyproject.toml
sed -i "s/_VERSION_/$(ver github.com/digicert/pkilint)/g" linter/pkilint/pyproject.toml
cd /usr/local/build/badkeys && cp /app/linter/badkeys/pyproject.toml . && poetry lock && \
  poetry bundle venv --python=/usr/bin/python3 --only=main /usr/local/lint-engine/badkeys
if [ "${BADKEYS_UPDATE_BL:-1}" = "1" ]; then
  /usr/local/lint-engine/badkeys/bin/python3 badkeys-cli --update-bl
else
  echo "WARNING: badkeys blocklist NOT downloaded (BADKEYS_UPDATE_BL=0); badkeys blocklist checks are incomplete" >&2
fi
cd /usr/local/lint-engine/certlint/ext && ruby extconf.rb && make
cd /usr/local/build/ftfy && cp /app/linter/ftfy/pyproject.toml . && poetry lock && \
  poetry bundle venv --python=/usr/bin/python3 --only=main /usr/local/lint-engine/ftfy
cd /usr/local/build/paranoid && protoc -I. --python_out=. paranoid_crypto/paranoid.proto paranoid_crypto/lib/data/data.proto && \
  cp /app/linter/paranoid/pyproject.toml . && poetry lock && \
  poetry bundle venv --python=/usr/bin/python3 --only=main /usr/local/lint-engine/paranoid
cd /usr/local/build/linter-b && cp /app/linter/pkilint/pyproject.toml . && poetry lock && \
  poetry bundle venv --python=/usr/bin/python3 --only=main /usr/local/lint-engine/linter-b && \
  cp pkilint/cabf/smime/finding_metadata.csv /app/finding_metadata.csv.smime && \
  cp pkilint/cabf/serverauth/finding_metadata.csv /app/finding_metadata.csv.serverauth && \
  cp pkilint/etsi/finding_metadata.csv /app/finding_metadata.csv.etsi
find /usr/local/lint-engine -type f -name '*.o' -delete
# pip (and its vendored setuptools/pkg_resources) is not needed at runtime: remove it from every linter virtualenv
for venv in /usr/local/lint-engine/badkeys /usr/local/lint-engine/ftfy /usr/local/lint-engine/paranoid /usr/local/lint-engine/linter-b; do
  rm -rf "$venv"/lib/python3*/site-packages/pip "$venv"/lib/python3*/site-packages/pip-* "$venv"/bin/pip "$venv"/bin/pip3* "$venv"/bin/pip-*
done
cd /usr/local/build/x509lint && cp asn1_time.c asn1_time.h checks.c checks.h messages.c messages.h /app/linter/x509lint
cd /app
sp() { find /usr/local/lint-engine/$1/lib/python*/site-packages -maxdepth 0; }
modver() { mod "$1" '{{.Version}}' | sed 's/+incompatible//g'; }
CGO_ENABLED=1 GOOS=linux go build -modfile=$M -o lint-engine -ldflags " \
 -X github.com/pkimetal/pkimetal/config.BuildTimestamp=$(date --utc +%Y-%m-%dT%H:%M:%SZ) \
 -X github.com/pkimetal/pkimetal/config.PkimetalVersion=$(git describe --tags --always) \
 -X github.com/pkimetal/pkimetal/linter/badkeys.Version=$(modver github.com/badkeys/badkeys) \
 -X github.com/pkimetal/pkimetal/linter/badkeys.PythonDir=$(sp badkeys) \
 -X github.com/pkimetal/pkimetal/linter/certlint.Version=$(modver github.com/certlint/certlint) \
 -X github.com/pkimetal/pkimetal/linter/certlint.RubyDir=/usr/local/lint-engine/certlint \
 -X github.com/pkimetal/pkimetal/linter/dwklint.BlocklistDBPath=/usr/local/lint-engine/dwk_blocklists_sqlite3/dwk_blocklists.sqlite3 \
 -X github.com/pkimetal/pkimetal/linter/ftfy.Version=$(modver github.com/rspeer/python-ftfy) \
 -X github.com/pkimetal/pkimetal/linter/ftfy.PythonDir=$(sp ftfy) \
 -X github.com/pkimetal/pkimetal/linter/paranoid.Version=$(modver github.com/google/paranoid_crypto) \
 -X github.com/pkimetal/pkimetal/linter/paranoid.PythonDir=$(sp paranoid) \
 -X github.com/pkimetal/pkimetal/linter/pkilint.Version=$(modver github.com/digicert/pkilint) \
 -X github.com/pkimetal/pkimetal/linter/pkilint.PythonDir=$(sp linter-b) \
 -X github.com/pkimetal/pkimetal/linter/x509lint.Version=$(modver github.com/kroeckx/x509lint)" /app/.
test -x /app/lint-engine
mkdir -p /root/.cache/badkeys
