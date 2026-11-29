#!/bin/sh
# Maps Leaf Checker's neutral LINT_ENGINE_* settings onto the engine's own configuration variables.
# The upstream engine derives its environment prefix from its executable name (lower-cased, '-' and '_' removed),
# so for /app/lint-engine the prefix is LINTENGINE_ (e.g. LINTENGINE_LINTER_PKILINT_NUMPROCESSES).
set -eu
BIN=/app/lint-engine
PREFIX=$(basename "$BIN" | tr -d '_-' | tr '[:lower:]' '[:upper:]')_
for v in $(env | sed -n 's/^\(LINT_ENGINE_[A-Z0-9_]*\)=.*/\1/p'); do
  eval "export ${PREFIX}${v#LINT_ENGINE_}=\"\$$v\""
done
exec "$BIN" "$@"
