# Deployment and rollback runbook

## Components

- **lint engine** (`LINT_ENGINE_IMAGE`) on an internal-only network, with no egress.
- **lint service** (`leaf-checker/service:<version>`), stateless apart from the append-only audit file. It is
  horizontally scalable; every instance needs the same policy directory and approval key.
- **Policy directory**: `manifest.json`, `profiles/`, `overlays/`, `bundles/`. Bake it into the image or mount it
  read-only. Every change requires a new `policyVersion`.

## Configuration (environment)

| Variable | Production value |
|---|---|
| `NIXI_LINT_ALLOWED_ACTIVATIONS` | `PRODUCTION` (never `SYNTHETIC_DEMO`) |
| `NIXI_LINT_APPROVAL_KEY_FILE` | Ed25519 PKCS#8 PEM from the secret store (tmpfs mount, mode 0400). Publish the public key to the CA (`GET /v1/approval-keys`). |
| `SPRING_APPLICATION_JSON` | `{"nixi":{"lint":{"clients":[{"id":"ca-ra-1","tokenSha256":"<sha256 hex>","roles":["LINT","APPROVE"]}, …]}}}` (hashes only) |
| `NIXI_LINT_ENGINE_URL` | internal lint engine URL |
| `NIXI_LINT_AUDIT_FILE` | path on durable storage, shipped to the SIEM |
| `NIXI_LINT_MAX_CONCURRENT`, `NIXI_LINT_ENGINE_TIMEOUT`, `NIXI_LINT_REQUEST_DEADLINE` | size against lint engine capacity; keep the engine timeout below the lint engine's `LINT_ENGINE_SERVER_REQUESTTIMEOUT` |
| `NIXI_LINT_ALLOW_EPHEMERAL_APPROVAL_KEY` | `false` |

## Deploy

1. Build and test: `./mvnw verify`, then `./mvnw verify -Dengine.url=…` against the exact lint engine image to be
   deployed.
2. Build the images and record their digests. Run `scripts/smoke-test.sh` against them in staging.
3. Roll out the lint engine first and wait for `readyz`. Then roll out the lint service, one instance at a time, waiting for
   `/actuator/health/readiness` = UP. Readiness requires lint engine to serve every configured engine profile with every
   required linter.
4. Check `GET /v1/profiles`: the `policyVersion`/`policySha256` are as expected, and `engineVerification` shows no
   profile problems.
5. Have the CA run one canary pre-sign request per active profile and confirm the approvals verify with the published
   key.

## Policy change

1. Edit or add overlays and profiles, bump `policyVersion`, and regenerate the matrices (`scripts/gen-matrices.py`).
2. CI loads the policy. The loader rejects unknown rules, overlay/trust-program mismatches, bundle digest mismatches,
   tampered bundle certificates, and production activation without evidence.
3. Activate with `POST /v1/admin/policy/reload` (ADMIN), or redeploy. Validation is all-or-nothing; on rejection
   (HTTP 422) the previous snapshot stays active. In-flight requests keep the snapshot they started with.
4. Each approval carries `policySha256`; CAs may pin acceptable policy hashes.

## Rollback

- **Service**: redeploy the previous image digest. Approvals carry their own claims, and the CA verifies them with
  the approval public key, so keep the previous key published while it is in use.
- **Policy**: restore the previous policy directory (git tag) and reload. Decisions record the policy SHA-256, so
  affected decisions can be found in the audit log.
- **lint engine**: redeploy the previous pinned digest. Engine and linter versions are recorded per decision, which lets
  you re-lint affected artifacts.

## Operational events

| Event | Behaviour | Action |
|---|---|---|
| lint engine down or slow | INDETERMINATE, no approvals; readiness DOWN within 5 s | Restore lint engine; signing is held automatically |
| Audit write fails | HTTP 503, no decision or approval leaves the service | Fix storage |
| Saturation | HTTP 503 + Retry-After | Scale out, or tune `MAX_CONCURRENT` |
| Approval key rotation | Publish the new key; run old and new verification keys in parallel at the CA for the approval TTL + grace (≤ 15 min) | Swap the key file, rolling restart |
| Engine false positive | FAIL until resolved | Add a reviewed `engineWaivers` entry (engine, original finding ID, justification, approver, expiry) in a new policy version |
| Clock skew | Workflow time outside ±5 min → HTTP 400 | Fix NTP; never use REPLAY credentials in the issuance path |
