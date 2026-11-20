#!/bin/sh
# Maps Leaf Checker's neutral LINT_ENGINE_* settings onto the upstream engine's own configuration variables.
for v in $(env | sed -n 's/^\(LINT_ENGINE_[A-Z0-9_]*\)=.*/\1/p'); do
  eval "export PKIMETAL_${v#LINT_ENGINE_}=\"\$$v\""
done
exec /app/lint-engine "$@"
