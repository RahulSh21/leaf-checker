#!/usr/bin/env bash
# SYNTHETIC demo credentials. Tokens are demo-only; the service stores only their SHA-256.
h() { printf %s "$1" | sha256sum | cut -d' ' -f1; }
export DEMO_CA_TOKEN=demo-ca-token DEMO_ADMIN_TOKEN=demo-admin-token DEMO_AUDITOR_TOKEN=demo-auditor-token DEMO_LINT_ONLY_TOKEN=demo-lint-only-token
export SPRING_APPLICATION_JSON="{\"nixi\":{\"lint\":{\"clients\":[\
{\"id\":\"demo-ca\",\"tokenSha256\":\"$(h $DEMO_CA_TOKEN)\",\"roles\":[\"LINT\",\"APPROVE\"]},\
{\"id\":\"demo-admin\",\"tokenSha256\":\"$(h $DEMO_ADMIN_TOKEN)\",\"roles\":[\"LINT\",\"ADMIN\"]},\
{\"id\":\"demo-auditor\",\"tokenSha256\":\"$(h $DEMO_AUDITOR_TOKEN)\",\"roles\":[\"LINT\",\"REPLAY\"]},\
{\"id\":\"demo-lint-only\",\"tokenSha256\":\"$(h $DEMO_LINT_ONLY_TOKEN)\",\"roles\":[\"LINT\"]}]}}}"
