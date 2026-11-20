# Verification report — Leaf Checker 0.1.0 (2026-11-20)

Re-run in full after renaming the product to Leaf Checker and moving the external engine and its linters to neutral identifiers (see `/NOTICE`); all results below are from that re-run.

## Bottom line

| Question | Answer |
|---|---|
| Is the software complete, built, tested and packaged? | **Yes.** All modules build on Java 25. 190 automated tests pass with the real lint engine (168 run without them; the 22 real-engine profile cases and the 7-case `RealEngineIT` are then skipped). The 27-check end-to-end smoke test passes against real containers. |
| Which technical profiles are verified? | **None reaches `VERIFIED`.** The 11 `synthetic-demo-*` profiles are *exercised* end to end with valid and invalid cases against real linter-a/linter-b/certlint/x509lint/ctlint/dwklint/rocacheck, and are marked `IMPLEMENTED_UNVERIFIED`. `VERIFIED` requires review against an approved NIXI profile specification, which was not supplied. |
| Which profiles are eligible for NIXI production activation? | **None.** Every `nixi-*` profile is `EVIDENCE_MISSING` / `UNAVAILABLE` (see [COVERAGE_MATRIX.md](COVERAGE_MATRIX.md)). |
| Is the platform CA-compliant or bug-free? | No such claim is made. |

## Environment

Linux x86-64, 4 vCPU. OpenJDK 25.0.5.1 (Ubuntu noble-updates), Maven 3.9.11 via wrapper, Docker 29.10.0, Compose
v5.7.1, OpenSSL 3.0.13. The network was restricted: GHCR blobs, the Alpine CDN, cca.gov.in, rfc-editor.org,
cabforum.org and update.badkeys.info were blocked; raw.githubusercontent.com, github.com, Maven Central, PyPI,
proxy.golang.org, rubygems and the Ubuntu archive were allowed.

## Commands run and results

| # | Command | Result |
|---|---|---|
| 1 | `docker build --network host --secret id=build_ca,… --build-arg BADKEYS_UPDATE_BL=0 -t leaf-checker/lint-engine:1.54.0 deploy/lint-engine` | OK. Image `sha256:fa395804…`, commit `d3a1b8a8` verified; all 10 enabled linters running. |
| 2 | `docker run -d -p 127.0.0.1:18080:8080 -p 127.0.0.1:18081:8081 leaf-checker/lint-engine:1.54.0` | readyz OK |
| 3 | `./mvnw -B -ntp clean verify -Dengine.url=http://127.0.0.1:18080` | **BUILD SUCCESS: 190 tests, 0 failures, 0 errors, 0 skipped** (log: `build/final-verify.log`) |
| 4 | `./mvnw -B -ntp verify` (no engine) | BUILD SUCCESS; 22 real-engine profile cases skipped, `RealEngineIT` skipped |
| 5 | `docker build -f deploy/service/Dockerfile --secret id=build_ca,… -t leaf-checker/service:0.1.0 .` | OK, image `sha256:bcafdbcc…` |
| 6 | `SKIP_BUILD=1 KEEP_UP=0 scripts/smoke-test.sh` | **27 passed, 0 failed** (`build/smoke/smoke-report.json`, `build/final-smoke.log`) |
| 7 | `java -jar reference-ca/target/reference-ca-0.1.0-all.jar demo …` (inside the smoke test) | 14/14 steps as expected |
| 8 | `scripts/gen-independent-fixtures.sh` | 11 OpenSSL certificates plus `openssl verify` oracle |
| 9 | `scripts/gen-matrices.py build/rules.json build/profiles.json` | `docs/COVERAGE_MATRIX.md`, `docs/REQUIREMENTS_MATRIX.md` |

`--secret`/`--network host` were only needed to reach the build environment's TLS-intercepting proxy. CI
(`.github/workflows/ci.yml`) builds without them.

Artifacts (SHA-256): `lint-service/target/leaf-checker-service.jar` `f55d80cf…`,
`lint-cli/target/lint-cli-0.1.0-all.jar` `5a07ea46…`, `reference-ca/target/reference-ca-0.1.0-all.jar`
`f575460c…`.

## Test inventory

| Module | Tests | What they prove |
|---|---|---|
| lint-model | 9 | Strict DER on OpenSSL-generated certificates: BER long-form/indefinite length, trailing data, truncation, garbage, wrong type/form, PEM/base64 errors, size limit, preservation of original bytes |
| lint-rules | 60 | Valid and invalid cases for each of the 53 native artifact rules; every rule declares sources and its test methods exist (reflection) |
| lint-linking | 27 | Unknown/ambiguous issuer, rollover windows, wrong declared signer, cross-certificate, name bytes, AKI, signatures, algorithm/key consistency, CA capability, EKU chaining, name constraints, PKIX path including an expired issuer, precert↔final match/mismatch/missing, approval binding, OCSP responder (CA, delegated, rogue, wrong issuer), CertID |
| lint-upstream | 11 | Completion proof on **recorded real lint engine responses** plus mutations (missing marker, backend timeout, not used, wrong profile, request fatal, empty/malformed, linter bug, HTTP 503, slow, garbage, connection refused) — none reports completion |
| lint-engine | 68 + 7 IT | Decision model (precedence, holds, approvals bound to exact TBS, roles, replay, malformed vs invalid request, audit failure), effective-date boundaries at 2026-03-15 by notBefore ±1 s, backdating, rollover, signer context, reload/rejection/in-flight snapshot isolation, 200 concurrent requests, independent oracle, a **22-case valid/invalid matrix over all 11 activatable profiles with stub and real engines**, and real-engine agreement |
| lint-service | 5 | HTTP auth (401/403), PASS/FAIL/INDETERMINATE, 400/404/413/415, artifact defect = 200 FAIL, bulkhead 503 + Retry-After, reload, catalog, and **logs free of artifact bytes, tokens and approvals** |
| lint-cli | 1 | Exit codes 10/11/2/4/3/0 |
| reference-ca | 2 | Signing guard refuses on TBS/type/signer/profile/phase/activation mismatch, untrusted key, expiry, not-yet-valid, forged or garbage token |

**"Missing or invalid required-engine results never permit signing"** is covered at three levels:
`ExternalEngineClientTest` (completion proof), `DecisionModelTest.missingOrInvalidRequiredEngineResultsNeverPermitSigning`
(six failure modes, each INDETERMINATE with no approval), and the smoke test (real lint engine stopped → INDETERMINATE, no
approval, readiness DOWN).

**Independently generated expected results.** For 10 OpenSSL-built certificates, expectations were written by hand
from the BR text (`fixtures/independent/expected.json`; 19 comparisons), and the signature check was compared with
`openssl verify`, including tampered signatures. On top of that, the real engines act as a third, independent oracle.

## Real-engine agreement (RealEngineIT, lint engine v1.54.0)

| Case | Verdict | Native blocking | Engine blocking (original IDs) | Result |
|---|---|---|---|---|
| valid precertificate | PASS | – | – | AGREE |
| 400-day validity | FAIL | VALIDITY-MAX | certlint "…200 days…", linter-b `cabf.serverauth.certificate_validity_period_exceeds_200_days`, linter-a `e_server_cert_valid_time_longer_than_200_days`, `e_tls_server_cert_valid_time_longer_than_398_days` | AGREE |
| missing SAN | FAIL | X509-SAN-PRESENCE, TLS-SUBJECT-CN-FROM-SAN | linter-a `e_ext_san_missing`, linter-b, certlint, x509lint | AGREE |
| CRL revocation after thisUpdate | FAIL | CRL-ENTRY-REVOCATION-DATE | linter-a `e_crl_revocation_time_after_this_update` | AGREE |
| OCSP TBS without target certificate | INDETERMINATE | (CertID check lacks context) | – | AGREE |
| unknown TLD `.notarealtld` | FAIL | – | linter-a `e_dnsname_not_valid_tld`, linter-b `cabf.internal_domain_name`, certlint "Unknown TLD in SAN" | **ENGINE_ONLY**: native has no IANA TLD list; the engine FAIL holds |
| wrong AKI / unknown issuer | FAIL | LINK-ISSUER-AUTHORIZED | – | **NATIVE_ONLY**: engines have no issuer context |

Known engine-vs-BR disagreement: for the OCSP responder profile (`tbr_leaf_ocspsigning`), x509lint reports missing
AIA, policies and CRL/OCSP pointers. BR 7.1.2.8 makes these NOT RECOMMENDED / SHOULD NOT. They are handled by three
reviewed, expiring `engineWaivers` in the responder profiles, marked as needing NIXI policy-authority sign-off.

## Defects found during verification and fixed

1. BC `ASN1UTCTime.getTime()` reformats the value, so the time-format rule misfired → time text now comes from the raw
   content octets.
2. OCSP pre-sign with a delegated responder: a TBS ResponseData cannot carry the responder certificate → approved
   responders are taken from the immutable bundle.
3. Synthetic CRL fixture had a revocation time after thisUpdate. **linter-a caught it**, so a native rule was added.
4. Synthetic P-384 CAs signed with ECDSA-SHA256 (BR 7.1.3.2.2 violation). **Caught by native linking and linter-a.** The
   test kit was fixed and the demo PKI regenerated.
5. Synthetic DNs were CN-first; linter-b flagged the BR 7.1.4.2 order → names reordered.
6. The audit volume was not writable by the non-root user. The service **correctly refused to return any decision**
   (503); the image now creates `/audit` owned by the runtime user.
7. Readiness cached engine health for 30 s, which delayed outage detection → 5 s.
8. Spring Security returned 401 for framework errors (ERROR dispatch); problem handlers are now global.
9. Packaging issues: Spring Boot parent shade transformers merged into the CLI/reference-CA shade config; the
   container build needed the full CA bundle for the proxy.
10. The upstream engine image could not be pulled (GHCR blob host blocked) or built on Alpine (CDN blocked) → reproducible
    Ubuntu source build at the same tag. The badkeys blocklist could not be downloaded (see below).
11. A signing-guard test altered the approval signature by replacing 'A' with 'B', so it silently did nothing
    whenever the random signature contained no 'A' (flaky). It now always changes the signature.

## What remains unverified

- **CCA India PKI requirements** (Certificate Policy, IOG, CCA-SSL, RCAI/RCAI-SSL CPS, eSign guidelines). cca.gov.in
  was unreachable, so DSC, eSign, CCA-SSL and CCA CA-profile rules beyond RFC 5280 are not encoded. One item is a
  candidate only: the 30-minute eSign lifetime, from a search snippet and labelled unverified.
- **NIXI CP/CPS, profile specifications, policy OIDs, issuer certificates and authorizations**: not supplied. No NIXI
  issuer bundle exists, so every NIXI profile resolves to INDETERMINATE.
- **RFC 5280/6960/6962/3161 citations** are from knowledge; rfc-editor.org was blocked.
- **CT**: SCT signatures and log identity/state against the trusted log list are not verified. Demo SCTs are
  synthetic and pass ctlint's structural checks.
- **badkeys** runs without its blocklist in this build and is not a required linter. Production must build with
  `BADKEYS_UPDATE_BL=1` or use the upstream image pinned by digest.
- Root PRE_SIGN approvals are not supported (offline ceremony). Precertificate signing certificates are not
  supported. RSASSA-PSS is not enabled. IDNA2008 code-point validity is delegated to the engines.
- Not exercised: TLS termination in front of the service (expected at the ingress), a multi-instance deployment,
  HSM-backed approval keys, sustained load beyond 200 concurrent in-process requests, and the GitHub Actions workflow
  itself (written but not run here).

## Evidence needed to activate a NIXI profile

For each profile: an approved NIXI CP/CPS revision listing the exact profile; the field-by-field profile
specification; the issuing CA certificate(s) and bundle with issuance windows; the issuer authorization, which is a
CCA licence/CPS approval for CCA hierarchies, or root-program inclusion and audits for public trust; the full
governing source texts; and an independent review that moves `implementation.status` to `VERIFIED`. The loader
refuses production activation without an issuer bundle and an engine binding.
