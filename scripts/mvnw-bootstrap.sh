#!/usr/bin/env bash
# Makes sure the Maven distribution used by ./mvnw is downloaded, retrying with backoff. Maven Central rate-limits
# (HTTP 429) and occasionally drops downloads, and the wrapper itself does not retry; a CI job then fails before any
# test runs. The distribution is cached in ~/.m2/wrapper, so later ./mvnw calls do not download it again.
set -euo pipefail
cd "$(dirname "$0")/.."
attempts=${MVNW_BOOTSTRAP_ATTEMPTS:-5}
for i in $(seq 1 "$attempts"); do
  if ./mvnw -B -q -v >/dev/null; then
    ./mvnw -B -v | head -1
    exit 0
  fi
  if [ "$i" -lt "$attempts" ]; then
    wait=$((10 * 2 ** (i - 1)))
    echo "Maven distribution download failed (attempt $i/$attempts); retrying in ${wait}s" >&2
    sleep "$wait"
  fi
done
echo "Maven distribution could not be downloaded after $attempts attempts" >&2
exit 1
