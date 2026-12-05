# Verification report — Leaf Checker 0.1.0 (2026-11-29)

Scope of this release:
- TLS server certificates and precertificates: DV, OV, IV, EV;
- code signing (non-EV and EV) and timestamp authority certificates;
- S/MIME: mailbox, organization, sponsor and individual validated, each in the Legacy, Multipurpose and Strict
  generations;
- Certificate Transparency: SCT signature verification against a pinned log list, and the Chrome CT policy;
- RSASSA-PSS signatures;
- Precertificate Signing CAs;
- the supporting CRL, OCSP, TLS client, OCSP responder and CA profiles.

DSC and eSign are out of scope. Security testing is reported separately in [VAPT_REPORT.md](VAPT_REPORT.md).

## Bottom line

| Question | Answer |
|---|---|
| Is the software built, tested and packaged? | **Yes.** **1,018 automated tests pass** with the real lint engine: 0 failures, 0 skipped. That is 566 engineered tests plus 452 fuzz-corpus replays. Aggregate coverage is 84.0% lines and 74.6% branches (gate 80% / 65%). The end-to-end smoke test passes 28/28 against real containers. |
| Do the native rules agree with the external linters? | **Yes, on all 193 valid and invalid profile-matrix cases.** Getting there exposed one gap in the native policy, now fixed: S/MIME Legacy issuance has been prohibited since 2025-07-15. It also exposed two upstream linter defects, now waived with expiry dates (section 4). |
| Which technical profiles are verified? | **None reaches `VERIFIED`.** All 27 `synthetic-demo-*` profiles are exercised end to end and marked `IMPLEMENTED_UNVERIFIED`. `VERIFIED` requires review against an approved NIXI profile specification, which was not supplied. |
| Which profiles can be activated for NIXI production? | **None.** All 25 `nixi-*` candidate profiles are `EVIDENCE_MISSING` / `UNAVAILABLE` (see [COVERAGE_MATRIX.md](COVERAGE_MATRIX.md)). |
| Is the platform CA-compliant or bug-free? | No such claim is made. Fuzzing alone found and fixed five robustness defects in this release (VAPT_REPORT.md). Assume more exist and keep the tests, fuzzing and VAPT running on every release. |

## Environment

- Hardware and OS: Linux x86-64, 4 vCPU.
- Toolchain: OpenJDK 25.0.5.1, Maven 3.9.11 (wrapper), Docker 29.10.0, Compose v5.7.1, OpenSSL 3.0.13.
- Images: service `leaf-checker/service:0.1.0` (`sha256:cc4d27f0…`) and engine `leaf-checker/lint-engine:1.54.0`
  (`sha256:307c15cf…`). The engine is upstream v1.54.0 built from source, with Go 1.27.4.
- Network was restricted. Blocked: www.gstatic.com (CT log list), cca.gov.in, rfc-editor.org and update.badkeys.info.
  Allowed: GitHub (raw), Maven Central, PyPI, the Go proxy and Docker Hub mirrors.

## Commands run and results

| # | Command | Result |
|---|---|---|
| 1 | `python3 scripts/gen-policy.py` + `DemoPkiGenerator` | 41 overlays, 52 profiles, pinned synthetic bundle (8 certificates incl. RSA issuing CA and PSC), synthetic CT log list |
| 2 | `./mvnw -B -ntp clean install -Dengine.url=http://127.0.0.1:18080` | **BUILD SUCCESS: 1,018 tests, 0 failures, 0 errors, 0 skipped** |
| 3 | `python3 scripts/coverage-gate.py` | lines 84.0%, branches 74.6%: passed |
| 4 | `./mvnw -Psecurity verify -DskipTests` | SpotBugs + FindSecBugs: 0 findings |
| 5 | `JAZZER_FUZZ=1 … ArtifactDecoderFuzzTest`, `… DecisionEngineFuzzTest` (5 × 60 s) | ~7.1 M and ~0.6 M executions; 5 defects found and fixed, then clean |
| 6 | `./mvnw -Pmutation verify -pl lint-rules` | 343 mutants, 71% killed, test strength 82% |
| 7 | `SKIP_BUILD=1 KEEP_UP=0 scripts/smoke-test.sh` | **28 passed, 0 failed**; reference CA flow 15/15 steps as expected |
| 8 | `scripts/vapt/run-all.sh` | Trivy: no fixable critical/high, no IaC high/critical, no unexpected secrets. ZAP: 0 FAIL. Attack suite: 59/59 |
| 9 | `scripts/load-test.py 1/4/16/32` and a 16 × 480 s soak | up to 18.3 req/s on 4 vCPU, 0 errors; soak 8,331 requests clean |
| 10 | `scripts/update-ct-log-list.sh` against a local HTTPS server with a test signing key | genuine list installed; tampered list refused (exit 3) |

Artifacts (SHA-256, first 16 hex): `leaf-checker-service.jar` `cc2de85a41e9bc0d`, `lint-cli-0.1.0-all.jar`
`1ffd9de041912a7e`, `reference-ca-0.1.0-all.jar` `485719dfc1fe3543`.

## Test inventory

| Module | Tests | What they prove |
|---|---|---|
| lint-model | 9 + 83 fuzz replays | Strict DER on OpenSSL-generated certificates: BER forms, trailing data, truncation, garbage, PEM/base64 errors, per-type size limits (CRLs up to 8 MiB, others 64 KiB). The fuzz corpus is replayed on every build |
| lint-rules | 72 | Valid and invalid cases for every native rule. Includes subject tables (DV/OV/IV/EV, BR 7.1.4.2 encoding and order, businessCategory/jurisdiction, organizationIdentifier and the cabfOrganizationIdentifier extension), S/MIME naming and key usage per generation, profile retirement, and the SCT wire format (round trip, every truncation, exact RFC 6962 signed data). Every rule declares sources, and its test methods exist |
| lint-linking | 36 | Issuer resolution and rollover, name bytes, AKI, signatures (ECDSA, RSA PKCS#1, **RSASSA-PSS SHA-256/384/512**, wrong PSS parameters), CA capability, EKU chaining, name constraints, PKIX path, precert↔final match. **PSC precertificates**: approved PSC, unapproved PSC, wrong AKI, content change, missing context; a PSC may only sign precertificates. **CT**: valid SCTs, forged and re-used SCTs, wrong issuer key hash, unknown logs, duplicate logs, operator diversity, retired logs before/after retirement, temporal intervals, future timestamps, malformed lists. Also the BR prohibition on PSCs from 2026-03-15, approval binding, and OCSP |
| lint-upstream | 11 | Completion proof on recorded real-engine responses plus mutations; none of the failure modes reports completion |
| lint-engine | 412 + 369 fuzz replays | Decision model, effective dates (BR validity reduction at 2026-03-15, **PSC retirement at 2026-03-15**), rollover, reload and snapshot isolation, concurrency, and the independent oracle. The **193-case profile matrix** runs with the stub engine and again with the real engine, and the results must agree. Also `RealEngineIT` and pipeline fuzzing |
| lint-service | 15 | Auth (401/403), PASS/FAIL/INDETERMINATE, 400/404/413/415, bulkhead, logs free of secrets; **security headers, unauthenticated body cap, per-client rate limit (429), 60,000-entry CRL**, CRL number bounds; **TLS 1.2/1.3 only, mTLS required, bearer token still enforced, plain probe port locked down** |
| lint-cli | 1 | Exit codes 10/11/2/4/3/0 |
| reference-ca | 4 | Signing guard refuses on any mismatch, expiry, forgery or garbage, and **refuses to reuse an approval**: exactly one of 32 concurrent attempts signs |

### Profile matrix (193 cases, each with the stub engine and the real engine)

| Family | Valid cases (PASS) | Invalid cases (FAIL / INDETERMINATE, each with its intended blocking rule) |
|---|---|---|
| TLS DV/OV/IV/EV | precert with P-256 and RSA-2048 keys; final certificate with 2 verified SCTs; OV wildcard; RSASSA-PSS SHA-256/384/512 precerts from the RSA issuing CA | 201-day validity; codeSigning EKU; wrong-type policy OID; O in DV; OV without O, with OU, without L/ST; IV without givenName; EV with an invalid businessCategory, without serialNumber, or with a wildcard. CT: 1 SCT, forged SCTs, SAN changed after logging, no SCTs, missing precertificate (INDETERMINATE). PSS with salt 20; PSS from an ECDSA CA. PSC certificate (retired); precert from the PSC after 2026-03-15 |
| Code signing OV/EV, TSA | RSA-3072 and P-256 | RSA-2048, 461 days, serverAuth, missing AIA/CDP, non-critical KU, wrong policy OID, EV without serialNumber, OV without O; TSA EKU not critical or with serverAuth |
| S/MIME 4 types × 3 generations | Multipurpose and Strict valid; RSA dual use; clientAuth and 1,000-day validity where the generation permits | serverAuth, wrong generation OID, dNSName instead of a mailbox, Strict + clientAuth, over-long validity, Strict RSA key management, O in MV/IV, OV without organizationIdentifier, SV without a name. **Every Legacy issuance FAILs** with POLICY-PROFILE-RETIRED (SBR 7.1.6.1) |
| Others | TLS client, OCSP responder, subordinate CA, root, subscriber CRL, CA CRL, OCSP response | as in the previous release |

Per-case blocking rule IDs are written to `lint-engine/target/profile-matrix-{stub,real}.tsv` on every run.

## CI pipeline (2026-11-30)

GitHub Actions has refused to start any job since 2026-11-29, with the message *"recent account payments have failed
or your spending limit needs to be increased"*. This is an account billing block: no step ran, so there is no log.
The last two runs that did start (2026-11-20) passed. To compensate, every step of the three workflow jobs was run
on a **fresh clone** of branch `docs/k8s-ct-sell-checklist`:

| Job / step | Result |
|---|---|
| build-test: `./mvnw -B -ntp verify` | PASS |
| build-test: `scripts/coverage-gate.py` | PASS (82.9% lines / 72.5% branches without the real engine) |
| build-test: `./mvnw -Psecurity verify -DskipTests` | **FAIL on the first run**: SpotBugs REC_CATCH_EXCEPTION in the readiness warm-up, a regression added after the previous SpotBugs run. Fixed; then 0 findings in all 9 modules |
| real-engine-and-e2e: engine image build | PASS with `BADKEYS_UPDATE_BL=0`. With the default `=1` it fails only because `update.badkeys.info` does not resolve in this sandbox; GitHub runners can reach it |
| real-engine-and-e2e: real-engine tests, service image, smoke test, `scripts/vapt/run-all.sh` | PASS (smoke 28/28; Trivy clean; ZAP 0 FAIL; attack suite 59/59) |
| fuzz: both Jazzer targets, 60 s each | PASS (3.7 M decoder executions, no findings) |

## Disagreements between the native rules and the external linters

The real-engine run first disagreed on 28 cases. Each one was resolved from the source text, not by weakening a
check:

1. **S/MIME Legacy generation, 24 cases: the linters were right.** SBR 1.0.17 §7.1.6.1 (ballot SMC08) prohibits
   Legacy issuance from 2025-07-15, and the native policy lacked this rule. The fix was a `POLICY-PROFILE-RETIRED`
   binding effective 2025-07-15, applied at issuance time. The Legacy profiles remain for verification of earlier
   certificates.
2. **RSASSA-PSS SHA-384/512, 2 cases: an x509lint defect.** In `checks.c`, `CheckPSSSig` requires salt 40 and 48.
   BR 7.1.3.2.1 and its exact DER encodings require 48 and 64 (the hash length). This is waived for x509lint on the TLS
   profiles, and the native `ALG-SIGNATURE-ALLOWED` rule enforces the exact BR encodings. Report it upstream.
3. **S/MIME `dataEncipherment`, 4 cases: zlint is narrower than the SBR.** The SBR (§7.1.2.3(e)) permits it for RSA
   key management and dual use in the Multipurpose and Legacy generations. zlint applies the RFC 5280 KU/EKU
   consistency list instead. This is waived on Multipurpose/Legacy S/MIME profiles, and `SMIME-KEY-USAGE` enforces
   the SBR patterns.

Both waivers expire on 2027-05-28 and name a placeholder approver, which must be replaced by customer sign-off.

## Defects found during this release and fixed

1. S/MIME Legacy issuance was not prohibited (see above).
2. Five robustness defects found by fuzzing (VAPT-01…05), including a malformed AKI that produced HTTP 500.
3. Engine settings were ignored since the rebrand: the environment prefix derives from the binary name (VAPT-08).
4. Readiness reported UP before the engine's worker pools were warm (VAPT-09).
5. The demo fixtures could not find the CT log list when the keys were mounted outside the repository layout. The
   smoke test caught it.
6. `previousCrlNumber` was unbounded (VAPT-07).
7. Image CVEs, the engine UID, PID limits and SAST items (VAPT-06, VAPT-10 to VAPT-16).

## What remains unverified

- **NIXI evidence**: the CP/CPS, profile specifications, policy OIDs, issuer certificates and authorizations were not
  supplied. Every NIXI profile resolves to INDETERMINATE.
- **Real CT logs**: SCTs are verified against a synthetic log list with real ECDSA keys. The real Chrome list could
  not be downloaded here.
- **RFC citations** (5280, 6960, 6962, 3161, 4055) are from knowledge; rfc-editor.org was blocked. The RFC 6962
  signed-data layout is cross-checked by verifying real ECDSA SCTs. RSASSA-PSS parameter checks rely on the BR's
  exact encodings.
- **badkeys** runs without its blocklist in this build and is not a required linter.
- **Not exercised here**:
  - Kubernetes manifests on a real cluster (they pass the IaC scan only);
  - multi-replica deployments and HSM-backed approval keys;
  - a 24-hour soak;
  - the GitHub Actions workflow itself (it is updated, but was not run in this environment).

## Evidence needed to activate a NIXI profile

For each profile you need:
- an approved NIXI CP/CPS revision listing the exact profile;
- the field-by-field profile specification;
- the issuing CA certificates and bundle, with issuance windows;
- the issuer authorization: root-program inclusion and audits for public trust, or the CCA approval for the CCA SSL
  hierarchy;
- the full governing source texts;
- an independent review that moves `implementation.status` to `VERIFIED`.

The loader refuses production activation without an issuer bundle and an engine binding.
