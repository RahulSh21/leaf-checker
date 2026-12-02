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

## Kubernetes

Step-by-step deployment and acceptance testing: [KUBERNETES_DEPLOYMENT_AND_TESTING.md](KUBERNETES_DEPLOYMENT_AND_TESTING.md).
Real CT log list: [CT_LOG_LIST.md](CT_LOG_LIST.md).

`deploy/k8s/` (kustomize) deploys both components into a namespace that enforces the **restricted** Pod Security
Standard: non-root UIDs (10001 service, 10002 engine), read-only root filesystems, all capabilities dropped,
seccomp `RuntimeDefault`, no service-account token, and PodDisruptionBudgets. Network policies are default-deny:

- the CA signing namespace (label `leaf-checker/client=true`) can reach `lint:8443` (TLS 1.2/1.3, client certificate
  required);
- the monitoring namespace (label `leaf-checker/monitoring=true`) can reach the plain-HTTP management port `8081`
  (`/actuator/health/*` anonymous, `/actuator/prometheus` needs an ADMIN token);
- the service can reach only `lint-engine:8080` and DNS; the engine has **no egress**.

Create the secrets first (never commit them), then apply:

```bash
kubectl create namespace leaf-checker --dry-run=client -o yaml | kubectl apply -f -
kubectl -n leaf-checker create secret generic leaf-checker-approval-key --from-file=approval-ed25519.key.pem
kubectl -n leaf-checker create secret generic leaf-checker-clients --from-file=clients.json
kubectl -n leaf-checker create secret generic leaf-checker-tls --from-file=tls.crt --from-file=tls.key --from-file=client-ca.crt
kubectl apply -k deploy/k8s
```

Push both images to your own registry and replace the image references with `…@sha256:<digest>` (the IaC scan flags
untrusted registries until you do). The audit volume in the manifest is an `emptyDir` placeholder: make it durable
(one PVC per replica via a StatefulSet, or ship the JSONL to your log store) before production.

## TLS and mutual TLS

Activate the `tls` Spring profile (`SPRING_PROFILES_ACTIVE=tls`). The service then serves only TLS 1.3/1.2 with AEAD
cipher suites on 8443. With `NIXI_LINT_TLS_CLIENT_AUTH=need` it also requires a client certificate issued by
`NIXI_LINT_TLS_CLIENT_CA`. Bearer tokens are still required on top of mTLS. Certificates are PEM files
(`NIXI_LINT_TLS_CERT`, `NIXI_LINT_TLS_KEY`, `NIXI_LINT_TLS_CLIENT_CA`) and reload automatically when the files change.
Health and metrics move to the plain management port (`NIXI_LINT_MANAGEMENT_PORT`, default 8081), because probes
cannot present client certificates; restrict it with network policy. Without the `tls` profile, terminate TLS at an
ingress or service mesh in front of the service.

## Capacity and tuning

Measured on one 4-vCPU host running the service, the engine and the load generator together (see
`docs/vapt/load-*.json`); requests mix TLS DV/EV/RSASSA-PSS precertificates, S/MIME and EV code signing:

| Concurrent clients | Throughput | p50 | p99 | Errors |
|---|---|---|---|---|
| 1 | 15.6 req/s | 55 ms | 157 ms | 0 |
| 4 | 17.4 req/s | 220 ms | 359 ms | 0 |
| 16 | 18.3 req/s | 864 ms | 1048 ms | 0 |
| 32 | 17.8 req/s | 1787 ms | 2002 ms | 0 |

The engine's CPU is the limit (about 18 artifacts/s per 4 vCPUs, roughly 1.5 million per day). Beyond saturation,
latency grows with queueing and nothing fails. Scale by adding engine replicas, sized with the worker-pool variables:

| Variable (compose / k8s) | Default | Notes |
|---|---|---|
| `LINT_ENGINE_LINTER_PKILINT_NUMPROCESSES` | 4 | Python; about 150 MB each; the main CPU consumer |
| `LINT_ENGINE_LINTER_BADKEYS_NUMPROCESSES` | 4 | runs on every certificate |
| `LINT_ENGINE_LINTER_CERTLINT_NUMPROCESSES` | 2 | Ruby |
| `LINT_ENGINE_LINTER_FTFY_NUMPROCESSES`, `..._PARANOID_...` | 2 | |
| `LINT_ENGINE_LINTER_{ZLINT,CTLINT,ROCACHECK}_NUMGOROUTINES` | 4 | Go, cheap |
| `LINT_ENGINE_LINTER_{X509LINT,DWKLINT}_NUMGOROUTINES` | **1** | upstream supports only 0 or 1; the engine refuses to start otherwise |

Keep the service's `NIXI_LINT_ENGINE_TIMEOUT` (15 s) above the engine's `LINT_ENGINE_SERVER_REQUESTTIMEOUT` (12 s),
and `NIXI_LINT_MAX_CONCURRENT` near the engine's total worker capacity. Per-client rate limits:
`NIXI_LINT_RATE_LIMIT_PER_MINUTE` (default 1200) and `NIXI_LINT_RATE_LIMIT_BURST` (200). Unauthenticated callers get
60 per minute per address.

**Warm-up.** After the engine (re)starts, its Python and Ruby workers load their rule sets, which takes tens of
seconds. Service readiness stays DOWN until a burst of canary lints for each engine profile family completes. Do not
route traffic before readiness is UP. Requests that arrive earlier are answered INDETERMINATE, with signing held.

## CT log list updates

SCTs are verified against the log list pinned in the policy (`manifest.json` → `ctLogList`). The repository ships a
SYNTHETIC list for the demo profiles. Production must use the browser log lists, updated at least weekly (logs
change state, and SCTs from logs retired before the SCT's timestamp stop counting):

```bash
scripts/update-ct-log-list.sh deploy/policy config/chrome-ct-log-list-pubkey.pem
```

The script downloads `log_list.json` and `log_list.sig`, verifies the signature against the **pinned** Google key
(obtain it once, out of band, and verify its fingerprint), checks every `log_id = SHA-256(key)`, installs the list and
bumps `policyVersion`. Then reload the policy. If the update fails, the previous list stays in force. If the list is
stale, SCTs from newly added logs do not count yet, which can only produce false FAILs, never false PASSes.

## Security operations

- **Engine waivers expire** (`expires` in each profile's `engineWaivers`). After expiry the engine finding blocks
  again. Review each waiver before its date: either the upstream fix has shipped (upgrade, remove the waiver) or the
  waiver is renewed with fresh sign-off.
- **Re-run the security checks** on every release: `./mvnw -Psecurity verify` (SpotBugs and FindSecBugs),
  `scripts/coverage-gate.py`, the Trivy image, filesystem and IaC scans, the ZAP API scan, and
  `scripts/vapt/attack-suite.py`. See `docs/VAPT_REPORT.md` for the exact commands.
- **Rotate client tokens** by adding the new hash, deploying, moving the client over, then removing the old hash.
  Tokens are compared in constant time and never logged.
- **Single-use approvals**: the reference CA's `SigningGuard` consumes each approval's `jti`. A clustered CA must
  back `ApprovalReplayStore` with a shared store whose insert fails on a duplicate jti (for example a unique index),
  keeping rows until `exp`.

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
| lint engine restarted | Readiness DOWN until warm-up canaries pass (about 15–60 s) | None; route traffic only when ready |
| Rate limit exceeded | HTTP 429 + Retry-After for that client only | Raise the client's quota or spread the load |
| Audit write fails | HTTP 503 `INTERNAL`, no decision or approval leaves the service; alert `LeafCheckerAuditWriteFailures` | Fix storage |
| Service refuses to start: audit file "incomplete record" / "not a hash-chained audit log" | Torn write after a crash, or a file from an older version | Move the file aside, run `leaf-checker audit-verify --file` on it, keep the report, start with a new file |
| Audit integrity check | Monthly and before audits | `java -jar leaf-checker-cli.jar audit-verify --file /audit/decisions.jsonl` (exit 0 intact) |
| Saturation | HTTP 503 + Retry-After | Scale out, or tune `MAX_CONCURRENT` |
| Approval key rotation | Publish the new key; run old and new verification keys in parallel at the CA for the approval TTL + grace (≤ 15 min) | Swap the key file, rolling restart |
| Engine false positive | FAIL until resolved | Add a reviewed `engineWaivers` entry (engine, original finding ID, justification, approver, expiry) in a new policy version |
| Clock skew | Workflow time outside ±5 min → HTTP 400 | Fix NTP; never use REPLAY credentials in the issuance path |
