# Architecture

## Request flow

```
CA workflow ──POST /v1/lint──► lint-service (auth, size limit, bulkhead)
                                  │
                                  ▼
                         DecisionEngine.evaluate(request, caller)
                           1. capture ONE immutable PolicySnapshot (profiles, overlays, bundles, rule registry)
                           2. validate request (profile, revision, type, phase↔form)   → 4xx on failure
                           3. resolve trusted time (server clock | workflow time within skew | REPLAY role)
                           4. strict decode (DER, type, form, size)                     → FAIL (ART-DECODE) on failure
                           5. decode context (precert, target cert, approval token)
                           6. resolve signer from the approved immutable bundle (local only)
                           7. run upstream engines (pkimetal) in parallel with native rules
                           8. decide FAIL / INDETERMINATE / PASS
                           9. holds → approval (Ed25519) only if PASS and activation allowed
                          10. audit (hashes only); failure to audit ⇒ no decision (HTTP 503)
```

## Decision model

- **FAIL**: at least one confirmed blocking violation, meaning a native binding with severity ERROR/FATAL failed, a
  completed upstream linter reported `error`/`fatal` (and no valid waiver covers it), the artifact is malformed, or
  issuer resolution established that the signer is unknown, not authorized, outside its window, or not the declared
  signer.
- **INDETERMINATE**: no blocking violation is known, but a required check did not complete. Causes: a required
  linter has no completion marker or failed, the engine is unreachable or timed out, the wrong profile was selected, a
  native rule lacked required context (for example the target certificate for OCSP or the previous CRL number), the
  issuer was ambiguous, or there is no approved issuer bundle.
- **PASS**: all required checks for the phase completed and passed.
- `signingPermitted` is true only when the verdict is PASS, the profile's activation is enabled in the deployment
  (production: `PRODUCTION` only), the time is not a replay, a signer was resolved, and the caller holds the APPROVE
  role. Signing is held on both FAIL and INDETERMINATE.

## Profiles and overlays

A profile (`deploy/policy/profiles/*.json`) declares its trust program, hierarchy, issuer bundle (pinned by digest),
policy OIDs, sources, independent **authorization** and **implementation** status, overlays, required engines, and
external-evidence obligations. An overlay is one source revision's set of rule bindings. It carries a severity,
parameters, an effective window and a time basis (`NOT_BEFORE`, `ISSUANCE_TIME`, `THIS_UPDATE`, `PRODUCED_AT`), and
lists the trust programs it applies to. Loading fails if an overlay is attached to a profile of another trust program,
so CA/B Forum overlays cannot apply to CCA hierarchy profiles.

Activation is `PRODUCTION` only if authorization is `AUTHORIZED` **and** implementation is `VERIFIED`. The loader also
refuses production activation without an issuer bundle or an engine binding.

## Upstream engine completion proof

From the pkimetal v1.54.0 source (`request/post.go`, `linter/linter.go`):

- Each linter that ran emits one `meta` finding "Queued: …; Runtime: …; Version: …".
- Backend errors and timeouts emit a `fatal` finding with Linter `pkimetal`, prefixed with the linter name.
- Linters that were not run emit "Not used".
- On request deadline, pkimetal returns partial results **silently**.

The adapter therefore treats a required linter as complete only when its completion marker is present and no failure
names it. It also requires the first `meta` finding to name the requested profile. The aggregate API can prove
completion this way, so direct per-linter adapters were not needed. Tests use responses recorded from the real
container plus mutations for every failure mode.

## Linking

- Certificates and CRLs: issuer name byte-equality, AKI = issuer SKI, signature (post-sign), signature algorithm
  consistent with the issuer key (BR 7.1.3.2), issuer CA capability (BC/KU/pathLen/EKU chaining), name constraints
  along the path, PKIX path to an approved anchor at the trusted time (JCA, revocation and AIA fetching off), and
  validity nesting (warning).
- Rollover and cross-certificates: candidates are matched by name, then AKI, then the declared signer. They are
  grouped by key, so cross-certificates are not treated as ambiguous. The bundle's issuance windows decide rollover.
  Several eligible keys with nothing to disambiguate gives INDETERMINATE.
- Precertificate to final certificate: RFC 6962 §3.1 comparison of the TBS without poison against the TBS without the
  SCT list. Precertificate signing certificates are not supported.
- OCSP: the responder must be the CA (byKey/byName) or a delegated responder. A delegated responder can be included in
  the response or approved in the bundle, and must be issued by the CA, carry the OCSPSigning EKU and nocheck, be
  valid at producedAt, and have a verifying signature. CertID must match the issuer name/key hashes and the target
  serial.
- Post-sign: the signed artifact's TBS must equal the TBS in the pre-sign approval, with the same type, profile and
  signer.

## Approvals

An approval is `base64url(canonical JSON claims) "." base64url(Ed25519 signature)`. The claims bind
`tbsSha256`, `artifactType`, `phase=PRE_SIGN`, `signerCertSha256`, `issuerBundle`, `profileId`, `profileRevision`,
`activation`, `policyVersion`, `policySha256`, `resolvedTime`, `nbf`/`exp` (5 minutes), `decisionId`/`jti`, `iss`
and `kid`.

The approval key is not a CA key. CA keys never enter the service. The reference CA's `SigningGuard` verifies the
approval at signing time and refuses on any mismatch.

## Security and operations

- Service authentication uses bearer tokens. The service stores only their SHA-256, compares them in constant time,
  and maps them to roles (`LINT`, `APPROVE`, `REPLAY`, `ADMIN`).
- Limits: request body ≤ 256 KiB (413), artifact DER ≤ 64 KiB (FAIL), a bulkhead (concurrency 16, bounded wait,
  bounded queue, 503 with Retry-After), per-engine timeout and an overall request deadline.
- The only outbound call is the configured pkimetal URL (no proxy, no redirects). Issuer resolution uses local bundle
  data only. In compose, pkimetal sits on an internal network with no egress.
- Logs and audit hold decision IDs, hashes, profile/policy versions and finding IDs. They never hold artifact bytes,
  subject data, tokens or approvals; `LintApiTest` and the smoke test check this.
- Replay: every decision records the resolved time and its source, the policy version and SHA-256, the artifact
  hashes, and the engine and linter versions. Historic evaluation needs the REPLAY role and never yields approvals.
