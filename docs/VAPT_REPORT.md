# Vulnerability assessment and penetration test (VAPT) — self-assessment

**Product:** Leaf Checker 0.1.0 (lint service, lint engine image, reference CA tooling, deployment manifests)
**Assessment window:** 2026-11-28 to 2026-11-29
**Commit assessed:** the commit that adds this report (see `git log`)
**Re-run:** `scripts/vapt/run-all.sh`, plus the commands in section 9

> **Read this first.** This is a **self-assessment** carried out during development, using open-source tools and
> scripted attacks. It is **not** an independent audit, **not** a CERT-In empanelled VAPT, and **not** a WebTrust/ETSI
> or CA/Browser Forum compliance assessment. Before you sell to, or deploy for, a licensed CA or a government entity
> in India, commission an independent VAPT from a **CERT-In empanelled** auditor. Use this report as their starting
> evidence pack. It does not replace their report.

## 1. Summary

| Area | Method | Result |
|---|---|---|
| Static analysis (SAST) | SpotBugs 4.10.5 + FindSecBugs 1.14.0, effort Max, threshold Medium, all modules | 12 findings → **8 fixed**, 4 documented false positives or standards-mandated uses (3 exclusion rules) → **0 open** |
| Dependency and image vulnerabilities (SCA) | Trivy 0.69.1 (DB 2026-11-29): both images, all jars, Python/Ruby/Go packages | **0 critical, 0 high**. Fixable items went from 109 to 1 (an "unmaintained package" advisory with no real fix). Details in section 4 |
| Infrastructure as code | Trivy misconfiguration checks: Dockerfiles, Compose, Kubernetes | **0 critical/high**. 2 medium accepted (registry must be the customer's) |
| Secrets in repository | Trivy secret scan | Only the intentionally published **SYNTHETIC demo keys** (`deploy/demo/keys`). None in images |
| Dynamic scan (DAST) | OWASP ZAP 2.17.0 API scan, authenticated, driven by the OpenAPI document (55 URLs) | **0 FAIL, 114 rules passed**. One intermittent WARN (SQL injection 40018) analysed as a **false positive** (section 5) |
| Manual / scripted penetration tests | `scripts/vapt/attack-suite.py`, 59 cases mapped to the OWASP API Security Top 10 (2023) | **59/59 as expected** after fixing 1 finding (VAPT-07) |
| Fuzzing | Jazzer (coverage-guided): DER decoder (~7.1 M executions) and the full decision pipeline (~0.6 M executions) | **5 robustness defects found and fixed**. None allowed an approval for a bad artifact; each made the service fail safe (INDETERMINATE) or return HTTP 500 |
| Container and network hardening | Inspection of the running Compose deployment | Non-root, read-only root filesystem, no capabilities, `no-new-privileges`, PID/memory limits, engine has no egress and is not reachable from the client network |
| Availability (DoS / capacity) | Load, soak, slow-request and oversized-input tests | 0 errors up to 32 concurrent clients. 8-minute soak (8,331 requests) clean. 2 defects found and fixed (VAPT-08, VAPT-09) |

**No open critical, high or medium findings.** Section 7 lists the residual risks and the accepted items.

## 2. Scope and architecture under test

In scope:
- the lint service (Spring Boot 4.1.2 on Java 25): REST API `/v1/*`, actuator, authentication and authorization,
  rate limiting, TLS/mTLS profile;
- the decision engine and its parsers (DER, PEM, base64, JSON);
- the approval tokens (Ed25519) and the reference CA `SigningGuard`;
- the external lint engine container (upstream pkimetal v1.54.0, built from source; see `NOTICE`);
- the deployment artefacts: `deploy/docker-compose.yml`, `deploy/k8s/`, and both Dockerfiles.

Out of scope, or not possible here:
- the customer's network, ingress or WAF;
- identity providers;
- HSMs;
- a multi-instance deployment;
- physical and social-engineering tests;
- the upstream linters' own code, beyond scanning;
- an exhaustive manual source-code review. Targeted review was done; see the findings.

Trust boundaries:
1. The CA signing workflow sends to-be-signed bytes and receives a decision. This is the primary attack surface:
   authenticated, but the content is attacker-influenced.
2. The service talks to the lint engine on an internal network.
3. The CA's `SigningGuard` verifies the approval before using the CA key.

The most valuable target is an **approval for a non-compliant certificate**. Every test class below includes checks
that no such approval can be obtained.

## 3. Findings register

Severity is a qualitative rating (Critical, High, Medium, Low, Info), based on exploitability and impact on the signing
decision. The CVSS-style reasoning is given in the text.

| ID | Title | Found by | Severity | Status |
|---|---|---|---|---|
| VAPT-01 | Empty extension value crashed a rule (NullPointerException) → INDETERMINATE instead of FAIL | Fuzzing | Low | **Fixed**: `CertUtil.parse` rejects empty or unparseable values |
| VAPT-02 | Malformed authorityKeyIdentifier made issuer resolution throw out of `evaluate` → **HTTP 500** instead of a decision | Fuzzing | Medium | **Fixed**: resolution status `MALFORMED` (blocking FAIL), plus a guard that turns any unexpected error into INDETERMINATE with signing held |
| VAPT-03 | Non-string subject commonName (e.g. INTEGER) crashed `TLS-SUBJECT-CN-FROM-SAN` | Fuzzing | Low | **Fixed**, with typed handling of unexpected ASN.1 types as FAIL ("malformed content") |
| VAPT-04 | Malformed GeneralName (implicit tagging) raised an unhandled library exception | Fuzzing | Low | **Fixed**: classified as a malformed-content FAIL |
| VAPT-05 | otherName with an empty or short SEQUENCE crashed the S/MIME rules (ArrayIndexOutOfBounds) | Fuzzing | Low | **Fixed**: one validating `CertUtil.otherName`; the cabfOrganizationIdentifier length is checked too |
| VAPT-06 | ReDoS-prone regular expression for mailbox local parts | SAST | Low | **Fixed**: replaced with a linear parser. No catastrophic case was reproducible (the character classes exclude `.`), but the risk is removed |
| VAPT-07 | `context.previousCrlNumber` accepted arbitrarily long integers (100,000 digits) | Attack suite (RES-4) | Low | **Fixed**: limited to 20 octets (RFC 5280 §5.2.3); regression test added |
| VAPT-08 | Engine settings silently ignored since the rebrand: the engine's environment prefix is derived from its binary name, so timeouts and worker pools never applied | Load test | Medium (availability; also meant the intended 12 s engine timeout was 30 s) | **Fixed**: entrypoint derives the prefix from the binary; verified in the engine log |
| VAPT-09 | Readiness reported UP while the engine's worker pools were still cold → the first requests after a restart timed out (fail-safe INDETERMINATE) | Load test / smoke test | Low | **Fixed**: readiness requires warm-up canary lints; the smoke test covers the recovery |
| VAPT-10 | Fixable OS and library CVEs in images (incl. 1 HIGH: setuptools CVE-2025-47273, via pip's vendored copy) | SCA | High (image hygiene; the vulnerable code path is not used at runtime) | **Fixed**: Ubuntu security updates applied, pip removed from runtime virtualenvs, Go 1.27.4 (CVE-2026-97054) |
| VAPT-11 | Engine container UID/GID 1001 (≤ 10000, may collide with host accounts) | IaC scan (KSV-0020/0021) | Low | **Fixed**: uid/gid 10002 |
| VAPT-12 | No PID limits (fork-bomb containment) | Manual review | Low | **Fixed**: `pids` limits in Compose (512 / 1024) |
| VAPT-13 | Mutable public static array (`CertUtil.KU_NAMES`) | SAST (MS_PKGPROTECT) | Info | **Fixed** |
| VAPT-14 | Error-response writer did not JSON-escape its fields | SAST (XSS_SERVLET) | Info (all values were constants; content type JSON) | **Fixed**: escaped, written as bytes |
| VAPT-15 | Broad `catch (Exception)` in path building and OCSP responder key decoding; potential null algorithm in `LINK-SIGALG-MATCHES-ISSUER-KEY` | SAST | Info | **Fixed** |
| VAPT-16 | `precertSignedData` assumed a 32-byte hash and a TBS shorter than 2^24 bytes | Manual review (prompted by mutation testing) | Info | **Fixed**: explicit checks, tests |
| VAPT-17 | Approval-key secret is mode 0644 inside the Compose container (bind-mounted file secret) | Manual review | Low | **Accepted for Compose** (single non-root user per container); Kubernetes manifests mount it 0400 |
| VAPT-18 | Images referenced by tag from a non-pinned registry | IaC scan (KSV-0125) | Medium | **Accepted**: deployment choice. Customers push to their own registry and pin by digest (RUNBOOK) |

Fixes VAPT-01 to VAPT-05 never produced a PASS for a defective artifact. Each crash ended as INDETERMINATE (signing
held) or as an HTTP error, and so did each fuzzing invariant violation. The defect was that these artifacts were not
reported as the confirmed FAIL they are, or, for VAPT-02, that the API returned 500.

## 4. Dependency and image scanning (Trivy)

| Image | Before remediation | After remediation |
|---|---|---|
| `leaf-checker/service:0.1.0` (Temurin 25 JRE, Ubuntu 24.04) | 29 medium, 5 low (10 fixable) | 19 medium, 5 low, **0 fixable**; all jars clean |
| `leaf-checker/lint-engine:1.54.0` (Ubuntu 24.04, Go, Python, Ruby) | **1 high**, 135 medium, 10 low, 1 unknown (99 fixable) | 39 medium, 9 low, 1 unknown; **1 fixable**: GO-2026-5932 (`golang.org/x/crypto/openpgp` unmaintained; "fixed" only in a pseudo-version; the engine does not use OpenPGP) |

The remaining medium and low items are Ubuntu packages without a released fix (for example gnutls, sqlite, tar,
util-linux). They are not reachable from the lint path: the engine has no network egress and parses only
certificates. Re-scan on every release. CI fails on any fixable critical or high item
(`scripts/vapt/run-all.sh`). Evidence: `docs/vapt/trivy-summary.json`.

Supply chain controls:
- base images are pinned by digest;
- the engine is built from a pinned upstream tag; Go modules are verified by `go.sum` and the checksum DB, and Python
  dependencies are locked by Poetry;
- Maven dependencies are fixed by the Spring Boot BOM, and the build enforces dependency convergence;
- GitHub Actions are pinned by commit SHA;
- a CycloneDX SBOM is produced for every build (`META-INF/sbom/application.cdx.json`).

## 5. Dynamic scan (OWASP ZAP)

`zap-api-scan.py` ran against the deployed Compose stack from the client network. It was authenticated with a
LINT+APPROVE bearer token, loaded `/v1/openapi.yaml`, and covered 55 URLs. Result: **0 FAIL-NEW, 114 rules passed**.

**SQL Injection (40018), reported as WARN in one of three runs: false positive.** ZAP appended `AND 1=1 --` and
`OR 1=1 --` to `artifact.data`. The two responses differed because the strings are invalid base64 at different
positions, so the decoding error message differs. The service has **no database**: there is no JDBC or SQL library in
the dependency tree or the SBOM. The attack suite re-tests this case as INJ-4: both payloads give
`FAIL: BAD_TRANSPORT_ENCODING`. Evidence: `docs/vapt/zap-api-scan.md`.

## 6. Scripted penetration tests (OWASP API Security Top 10, 2023)

`scripts/vapt/attack-suite.py` ran against the hardened Compose deployment. Full output: `docs/vapt/attack-suite.json`.

| OWASP | What was attacked | Observed |
|---|---|---|
| API2 Broken authentication | no token, wrong token, empty bearer, Basic auth, token hash as token, NUL/CRLF in header, token in query string | 401 (400 for invalid header bytes); never a decision |
| API2 | timing oracle between a near-miss token and a random token (30 samples each) | 2.75 ms vs 2.59 ms median, no measurable difference (SHA-256 then constant-time compare of all configured hashes) |
| API5 Function-level authorization | LINT-only client requesting an approval; non-admin policy reload and metrics; historic `evaluationTime` without the REPLAY role | no approval; 403; 403; 400 |
| API1 Object-level authorization | artifact type not covered by the profile; path traversal in profile IDs (`../`, `%2f`, `%00`) | 400; 400/404; no file content |
| API4 Resource consumption | 5 KB unauthenticated body; 13 MiB authenticated body; 20,000-level nested JSON; 100,000-digit number; DER length claiming 2 GiB; 260 requests from one client; slowloris | 413; 413; 400; **400 after fix VAPT-07**; FAIL (artifact defect, no allocation); 19 × 429 with Retry-After; connection closed after 10.7 s |
| API8 Misconfiguration / injection | XML/XXE body; malformed JSON; unknown and prototype-pollution fields; SQL-style payloads; CRLF in profile ID; PUT/DELETE/PATCH/TRACE/OPTIONS; CORS from a foreign origin; 13 sensitive endpoints (actuator env/heapdump/…, swagger, `.git`, `WEB-INF`); security headers; Server banner | 415; 400 without internals; 400; FAIL decode; 404; 405 (OPTIONS 200 without CORS grant); no CORS headers; all 401/403/404; CSP `default-src 'none'`, `nosniff`, `DENY`, `no-referrer`, `no-store`; no Server header |
| API3 / API6 Business logic | approval key endpoint; valid TBS; 400-day TBS; forged approval at POST_SIGN (signature stripped, signature from another payload, garbage `alg:none`-style token); BER encoding; garbage artifact | public key only; PASS + approval; FAIL without approval; never PASS; FAIL; FAIL |

**Approval integrity.**
- Approvals are Ed25519 signatures over canonical claims. They bind the TBS SHA-256, the artifact type, the signer
  certificate, the phase, the profile, the policy SHA and the activation, and expire after 5 minutes.
- The CA-side `SigningGuard` now also refuses to sign twice with the same approval (`jti`). This is proven by a
  32-thread race test: exactly one signing succeeds.
- A clustered CA must back the replay store with a shared unique index (RUNBOOK, "Security operations").

## 7. Residual risks and recommendations

1. **Independent audit.** Commission a CERT-In empanelled VAPT, and a source-code review, before production use by a
   licensed CA.
2. **Approval key protection.** The Ed25519 approval key is a file (mode 0400 in Kubernetes). For production, keep it
   in an HSM or KMS, or at least in a secret store with access logging, and rotate it per the RUNBOOK. Whoever holds
   this key can mint approvals.
3. **Rate limits are per instance.** The token bucket is in memory. With N replicas a client gets up to N× the quota.
   Enforce a global limit at the ingress if that matters.
4. **Audit log durability.** The Kubernetes manifest uses an `emptyDir` placeholder. Use durable storage or log
   shipping; the service refuses to answer (HTTP 503) if it cannot write the audit record.
5. **Longer soak.** The 8-minute soak showed flat engine memory, and service memory rose 290 → 318 MiB (consistent
   with JVM heap growth before collection). Run a 24-hour soak at production load before go-live.
6. **CT log list currency.** Install the real Chrome log list with the signature-verifying script and update it
   weekly. A stale list can only cause false FAILs, never false PASSes.
7. **Upstream linter defects.** There are two waived findings, each with an expiry date and a placeholder approver
   requiring customer sign-off:
   - x509lint RSASSA-PSS salt lengths (`CheckPSSSig` expects 40/48; BR 7.1.3.2.1 requires 48/64);
   - zlint KU/EKU consistency for S/MIME `dataEncipherment`.

   Report both upstream. Remove the waivers when fixed.
8. **Mutation testing limitation.** PIT kills 71% of mutants in `lint-rules` (test strength 82%). Most rule bodies are
   lambdas in static initialisers, which PIT does not mutate. Rule logic is instead covered by the valid/invalid
   matrix: 193 cases, each checked natively and against the real engine. Evidence: `docs/vapt/pit-lint-rules-mutations.xml`.
9. **Not tested here:**
   - multi-replica behaviour;
   - ingress, WAF or service-mesh configuration;
   - HSM integration;
   - Kubernetes manifests on a real cluster (they pass the IaC scan; apply them in staging and check that the network
     policies are enforced by the CNI);
   - the real Chrome log list download.

## 8. Evidence files

| File | Content |
|---|---|
| `docs/vapt/attack-suite.json` | every attack, expected vs observed |
| `docs/vapt/zap-api-scan.md` | ZAP API scan report |
| `docs/vapt/trivy-summary.json` | image before/after counts, fixable items, IaC and secret results |
| `docs/vapt/load-c{1,4,16,32}.json`, `soak-16x480.json`, `soak-memory.txt` | capacity, latency and soak measurements |
| `docs/vapt/pit-lint-rules-mutations.xml` | mutation testing results |
| `config/spotbugs-exclude.xml` | the three reviewed SAST exclusions, each with its justification |
| `lint-model/src/test/resources/.../ArtifactDecoderFuzzTestInputs/` | fuzzing seed corpus (replayed in every build) |

## 9. How to reproduce

```bash
./mvnw -B -ntp verify
```

```bash
python3 scripts/coverage-gate.py
```

```bash
./mvnw -B -ntp -Psecurity verify -DskipTests
```

```bash
JAZZER_FUZZ=1 ./mvnw -B -ntp test -pl lint-engine -Dtest=DecisionEngineFuzzTest
```

```bash
./mvnw -B -ntp -Pmutation verify -pl lint-rules
```

```bash
scripts/vapt/run-all.sh
```

```bash
LC_TOKEN=<token> python3 scripts/load-test.py 16 120 build/vapt/load.json
```

`run-all.sh` covers Trivy, ZAP and the attack suite. It needs both images built locally. The load test needs a
running deployment.
