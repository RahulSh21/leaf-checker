# Leaf Checker — Software Documentation

This document explains how Leaf Checker works: what it does, how it is built, how a request flows through it, how its
policy and rules are modelled, and how to run, operate, test and extend it. It is the entry point for engineers,
reviewers and operators. Generated reference material (the profile and requirement matrices) and the verification
evidence are linked in [§24](#24-related-documents).

## Contents

1. [Purpose and scope](#1-purpose-and-scope)
2. [Key concepts and glossary](#2-key-concepts-and-glossary)
3. [System context](#3-system-context)
4. [Deployment view](#4-deployment-view)
5. [Component (module) view](#5-component-module-view)
6. [Request lifecycle](#6-request-lifecycle)
7. [Decision model](#7-decision-model)
8. [Policy model: profiles, overlays, bundles](#8-policy-model-profiles-overlays-bundles)
9. [Rule model and catalog](#9-rule-model-and-catalog)
10. [Artifact parsing](#10-artifact-parsing)
11. [Issuer linking](#11-issuer-linking)
12. [External lint engine integration](#12-external-lint-engine-integration)
13. [Approvals and the CA integration](#13-approvals-and-the-ca-integration)
14. [Trusted time and replay](#14-trusted-time-and-replay)
15. [REST API reference](#15-rest-api-reference)
16. [CLI reference](#16-cli-reference)
17. [Configuration reference](#17-configuration-reference)
18. [Security model](#18-security-model)
19. [Observability and audit](#19-observability-and-audit)
20. [Testing strategy](#20-testing-strategy)
21. [Build and packaging](#21-build-and-packaging)
22. [Extending Leaf Checker](#22-extending-leaf-checker)
23. [Known limitations](#23-known-limitations)
24. [Related documents](#24-related-documents)

---

## 1. Purpose and scope

A Certificate Authority (CA) must not sign or publish a defective certificate, CRL or OCSP response. Leaf Checker is
the gate in front of the CA's signing key:

- **Pre-sign**: the CA submits the *to-be-signed* (TBS) structure. If and only if every required check passes, Leaf
  Checker returns a short-lived **approval** cryptographically bound to those exact bytes. The CA verifies the approval
  before it signs.
- **Post-sign**: the CA submits the signed artifact before release or publication. Leaf Checker re-checks it and
  confirms that it is exactly what the approval authorised.

Artifact types: certificates, CT precertificates, CRLs and OCSP responses.

Out of scope: holding or using CA keys, identity or domain validation, CT log submission, revocation databases and
audits. These are listed as *external evidence* per profile; Leaf Checker never claims they are satisfied.

## 2. Key concepts and glossary

| Term | Meaning |
|---|---|
| **Artifact** | The bytes being checked: `CERTIFICATE`, `PRECERTIFICATE`, `CRL` or `OCSP_RESPONSE`. |
| **Form** | `TBS` (TBSCertificate / TBSCertList / OCSP ResponseData) or `SIGNED` (full structure). |
| **Phase** | `PRE_SIGN` (requires TBS form) or `POST_SIGN` (requires SIGNED form). |
| **Profile** | A versioned definition of one kind of artifact for one hierarchy, e.g. "TLS server DV certificate". It lists the overlays, required engines, issuer bundle, policy OIDs and status. |
| **Overlay** | A versioned set of *rule bindings* derived from **one** source revision (e.g. CA/B Forum TLS BR 2.3.1), applicable only to named trust programs. |
| **Rule binding** | A rule ID plus parameters, severity, effective window and time basis. |
| **Rule** | Stable, stateless Java check with a declared ID, sources, phases, artifact types, required context and tests. |
| **Trust program** | The hierarchy family whose requirements apply: `PUBLIC_WEBPKI`, `PUBLIC_SMIME`, `PUBLIC_CODESIGNING`, `CCA_INDIA_PKI`, `CCA_INDIA_SSL`, `SYNTHETIC_DEMO`. |
| **Issuer bundle** | Approved, immutable set of CA certificates (pinned by SHA-256), each with role, authorised profiles and issuance window. |
| **External lint engine** | A self-hosted container that runs several open-source linters behind one HTTP API. Leaf Checker refers to it as `external-engine` and to its linters by neutral IDs (`linter-a`, `linter-b`, `certlint`, …). See `/NOTICE`. |
| **Verdict** | `PASS`, `FAIL` or `INDETERMINATE` (§7). |
| **Approval** | Ed25519-signed token binding a PASS decision to the exact TBS bytes and context (§13). |
| **Activation** | Whether a profile may yield approvals: `PRODUCTION`, `SYNTHETIC_DEMO` or `UNAVAILABLE`. |
| **Authorization status** | Evidence that the issuer may issue this exact profile (`AUTHORIZED`, `EVIDENCE_MISSING`, `NOT_AUTHORIZED`, `SYNTHETIC_DEMO_ONLY`). |
| **Implementation status** | Evidence that the checks are complete and verified (`VERIFIED`, `IMPLEMENTED_UNVERIFIED`, `PARTIAL`, `NOT_IMPLEMENTED`). |

## 3. System context

```mermaid
flowchart LR
    RA[CA / RA issuance workflow] -- "POST /v1/lint (TBS)" --> LC[Leaf Checker service]
    LC -- "decision + approval" --> RA
    RA -- "approval + TBS" --> HSM[(CA signing key / HSM)]
    HSM -- signed artifact --> RA
    RA -- "POST /v1/lint (signed, POST_SIGN)" --> LC
    RA -- release / publish --> PUB[Subscribers, CT logs, CRL / OCSP endpoints]
    LC -- "HTTP, internal only" --> ENG[External lint engine]
    POL[(Policy repo: profiles, overlays, bundles)] --> LC
    LC -- "audit JSONL" --> SIEM[(Audit store / SIEM)]
```

The CA signing key never touches Leaf Checker. Leaf Checker makes exactly one kind of outbound call, to the
configured lint engine URL.

## 4. Deployment view

```mermaid
flowchart TB
    subgraph frontend [network: frontend]
        LINT["lint (leaf-checker/service)\n:8443 published on 127.0.0.1"]
        TOOLS["tools (CLI, reference CA)\nprofile: tools"]
    end
    subgraph backend [network: backend — internal, no egress]
        ENG["lint-engine (leaf-checker/lint-engine)\n:8080 API, :8081 health"]
    end
    LINT --> ENG
    TOOLS --> LINT
    LINT --- AUDIT[(volume: audit)]
    LINT --- KEY[[secret: approval_key]]
```

- `deploy/docker-compose.yml` defines the three services. All containers run read-only, with all capabilities
  dropped and `no-new-privileges`.
- `lint` is stateless apart from the append-only audit file, so it scales horizontally. Every instance needs the
  same policy directory and approval key.
- Health: `lint` readiness (`/actuator/health/readiness`) is UP only when the policy is loaded **and** the engine
  serves every configured engine profile with every required linter.

## 5. Component (module) view

```mermaid
flowchart BT
    model[lint-model]
    testkit[lint-testkit] --> model
    rules[lint-rules] --> model
    linking[lint-linking] --> rules
    upstream[lint-upstream] --> model
    engine[lint-engine] --> linking
    engine --> upstream
    service[lint-service] --> engine
    cli[lint-cli] --> engine
    refca[reference-ca] --> engine
    refca --> testkit
```

| Module | Package | Responsibility | Key classes |
|---|---|---|---|
| `lint-model` | `nixi.leafchecker.model` | Artifact types, strict DER decoding, parsed views that keep the original bytes | `ArtifactDecoder`, `ParsedCertificate`, `ParsedCrl`, `ParsedOcspResponse`, `Der`, `Finding` |
| `lint-rules` | `nixi.leafchecker.rules` | Stable rule API and the native certificate / CRL / OCSP rules | `Rule`, `RuleDescriptor`, `RuleContext`, `SimpleRule`, `x509.CertificateRules`, `revocation.RevocationRules` |
| `lint-linking` | `nixi.leafchecker.linking` | Issuer bundles, signer resolution, path and linking rules | `IssuerBundle`, `IssuerResolver`, `LinkingRules`, `Signatures`, `TbsCompare` |
| `lint-upstream` | `nixi.leafchecker.upstream` | External engine adapter and completion proof | `LintEngine`, `ExternalEngineClient`, `EngineProtocol`, `EngineResult` |
| `lint-engine` | `nixi.leafchecker.engine` | Policy loading and snapshots, decision engine, trusted time, approvals, audit, JSON wire format | `DecisionEngine`, `policy.*`, `approval.*`, `audit.*`, `api.LintJson` |
| `lint-service` | `nixi.leafchecker.service` | Spring Boot REST API, security, limits, health, metrics | `LintController`, `SecurityConfig`, `Bulkhead`, `RequestLimitFilter`, `EngineHealthIndicator` |
| `lint-cli` | `nixi.leafchecker.cli` | `leaf-checker` command-line client (remote or in-process) | `LeafCheckerCli` |
| `reference-ca` | `nixi.leafchecker.refca` | Reference CA integration and fixture generator | `SigningGuard`, `ReferenceCa`, `LintClient` |
| `lint-testkit` | `nixi.leafchecker.testkit` | Synthetic PKI and artifact builders, including deliberately defective ones | `SyntheticPki`, `TbsCertBuilder`, `CrlBuilder`, `OcspBuilder`, `DemoFixtures` |

## 6. Request lifecycle

```mermaid
sequenceDiagram
    autonumber
    participant CA as CA workflow
    participant API as lint-service
    participant DE as DecisionEngine
    participant ENG as External lint engine
    participant HSM as CA key (HSM)
    CA->>API: POST /v1/lint {TBS, PRE_SIGN, profileId, signerCertSha256, requestApproval}
    API->>API: authenticate, size limit, bulkhead
    API->>DE: evaluate(request, caller)
    DE->>DE: capture policy snapshot, validate request, resolve trusted time
    DE->>DE: strict decode, resolve signer from issuer bundle
    par
        DE->>ENG: lint TBS (engine profile)
    and
        DE->>DE: run native rule bindings
    end
    ENG-->>DE: findings + per-linter completion markers
    DE->>DE: verdict, holds, approval (if PASS), audit
    DE-->>API: LintDecision
    API-->>CA: 200 {verdict, signingPermitted, approval}
    CA->>CA: SigningGuard.check(approval, exact TBS, type, signer, profile)
    CA->>HSM: sign TBS
    CA->>API: POST /v1/lint {signed, POST_SIGN, context.approvalToken}
    API-->>CA: PASS ⇒ release / publish
```

`DecisionEngine.evaluate` steps:

1. Capture **one** immutable `PolicySnapshot` for the whole request.
2. Validate the request: caller role, profile exists, revision matches, the type is in the profile, the phase is
   supported, and form matches phase. Problems are a `RequestException`, which becomes HTTP 4xx.
3. Resolve trusted time (§14).
4. Strictly decode the artifact. A malformed artifact gives **FAIL** with rule `ART-DECODE` (HTTP 200).
5. Decode context: precertificate, target certificate, previous CRL number, and the approval token (verified).
6. Resolve the signer from the profile's issuer bundle (§11).
7. Submit the artifact to each required engine **in parallel** with the native rules.
8. Collect results within the request deadline and apply any engine waivers.
9. Compute the verdict and the hold reasons. Issue an approval only if permitted.
10. Write the audit record. If the audit write fails, no decision is returned.

## 7. Decision model

| Verdict | Condition |
|---|---|
| **FAIL** | Any confirmed blocking violation: a native binding with severity ERROR/FATAL failed; a completed engine linter reported `error`/`fatal` with no valid waiver; the artifact is malformed or of the wrong type; or the signer is unknown, not authorised, outside its issuance window, or not the declared signer. |
| **INDETERMINATE** | No blocking violation known, but a required check did not complete. Examples: engine unreachable or timed out, a required linter missing its completion marker or failed, the wrong engine profile selected, required context missing (e.g. OCSP target certificate, previous CRL number), an ambiguous issuer, or no approved issuer bundle. |
| **PASS** | Every required check for the phase completed and passed. |

FAIL takes precedence over INDETERMINATE. WARNING-level bindings are reported but never block or make a result
INDETERMINATE.

`signingPermitted` is true only when **all** of these hold. Otherwise `holdReasons` explains why.

- The verdict is PASS.
- The profile's activation is in `allowed-activations` for this deployment (production: `PRODUCTION` only).
- The time source is not `REPLAY`.
- A signer was resolved.
- The caller asked for an approval and holds the `APPROVE` role.

## 8. Policy model: profiles, overlays, bundles

```
deploy/policy/
├── manifest.json                 policyVersion + lists of bundles, overlays, profiles
├── profiles/*.json               one file per profile
├── overlays/*.json               one file per source revision
└── bundles/<id>/bundle.json      issuer bundle manifest (+ DER certificates pinned by SHA-256)
```

**Profile** fields (`engine/policy/Profile.java`):

- Identity: `id`, `revision`, `family`, `title`.
- Scope: `artifactTypes`, `phases`, `trustProgram`, `trustHierarchy`, `authorizedIssuer`.
- Issuer: `issuerBundle {id, digest}`, `issuerResolution` (`BUNDLE`, `SELF_SIGNED` or `UNCONFIGURED`).
- Policy OIDs: `policyOids`, `policyOidStatus`.
- Sources: `governingSources[]` (document, revision, section, effective date, verification).
- Status: `authorization {status, evidence[], missingEvidence[]}` and `implementation {status, notes, gaps[]}`.
- Checks: `overlays[]`, `engines[] {engine, profile, precertProfile, requiredLinters[]}`.
- Other: `externalEvidence[]`, `engineWaivers[] {engine, findingId, justification, approvedBy, expires}`.

Activation is derived, never set by hand: `PRODUCTION` requires authorization `AUTHORIZED` **and** implementation
`VERIFIED`; `SYNTHETIC_DEMO_ONLY` gives `SYNTHETIC_DEMO`; everything else is `UNAVAILABLE`.

**Overlay** fields: `id`, `revision`, `title`, `source`, `appliesToTrustPrograms[]` and `bindings[]`. Each binding
has `rule`, `section`, `severity`, `params`, `effectiveFrom`, `effectiveUntil`, `basis` and `note`.

Binding semantics:

- **Conjunctive.** Every active binding is evaluated. A rule may be bound several times, for example once per BR
  validity period or once at ERROR and once at WARNING.
- **Effective window.** `[effectiveFrom, effectiveUntil)` is compared against the basis time: `NOT_BEFORE`
  (certificate notBefore, bounded against backdating by `VALIDITY-NOTBEFORE-SIGNING-TIME`), `ISSUANCE_TIME` (trusted
  time), `THIS_UPDATE` (CRL) or `PRODUCED_AT` (OCSP).
- **Trust-program guard.** An overlay can only be attached to a profile whose trust program it lists. So CA/B Forum
  rules can never apply to a CCA hierarchy profile.

**Loader validation** (`PolicyLoader`) is all-or-nothing. A snapshot is rejected if any of these hold:

- unknown or duplicate IDs;
- a binding references an unknown rule;
- a rule's scope or artifact types don't match the profile;
- an overlay is attached to a profile of a trust program it doesn't list;
- a bundle certificate fails its pinned SHA-256, or a profile's bundle digest differs;
- a path escapes the policy directory;
- an engine is unknown, or has no required linters;
- a profile would be production-active without an issuer bundle or an engine binding.

**Snapshots and reload.** `PolicyStore` holds an `AtomicReference<PolicySnapshot>`. `POST /v1/admin/policy/reload`
validates the directory and swaps it atomically. Requests already in flight keep the snapshot they started with. Each
decision and approval records `policyVersion` and the snapshot's SHA-256, which is computed over every policy file.

## 9. Rule model and catalog

```java
public interface Rule {
    RuleDescriptor descriptor();          // id, title, sources, basis, artifactTypes, phases,
                                          // requiredContext, optionalContext, defaultSeverity, profileScope, tests
    RuleResult evaluate(RuleContext ctx); // PASS | FAIL | NOT_APPLICABLE | INDETERMINATE + messages
}
```

- Rules are stateless and thread-safe. Parameters come only from the binding (`RuleParams`).
- If a declared `requiredContext` is missing, the engine reports the rule INDETERMINATE without calling it.
- An `IllegalArgumentException` (malformed content inside a structurally valid artifact) becomes FAIL. Any other
  exception becomes INDETERMINATE.
- Every rule lists the test methods that exercise it. A test asserts that those methods exist.

Catalog: **66 rules**, all bound in the current policy (132 bindings).

| Family | Count | Examples |
|---|---|---|
| Certificate structure, encoding, algorithms, extensions (`x509.CertificateRules`) | 35 | `X509-EXT-NO-DUPLICATES`, `X509-EXT-VALUE-DER`, `VALIDITY-MAX`, `ALG-SIGNATURE-ALLOWED`, `X509-KEY-USAGE`, `TLS-SAN-IDENTITIES`, `X509-CERTIFICATE-POLICIES`, `CT-EMBEDDED-SCTS`, `SMIME-MAILBOX-IDENTITIES` |
| CRL (`revocation.RevocationRules`) | 13 | `CRL-NEXTUPDATE-INTERVAL`, `CRL-FRESHNESS`, `CRL-NUMBER`, `CRL-ENTRY-REASON`, `CRL-SCOPE-IDP` |
| OCSP (`revocation.RevocationRules`) | 5 | `OCSP-RESPONSE-STATUS`, `OCSP-VALIDITY-INTERVAL`, `OCSP-FRESHNESS` |
| Linking (`linking.LinkingRules`) | 13 | `LINK-ISSUER-AUTHORIZED`, `LINK-SIGNATURE-VALID`, `LINK-PKIX-PATH`, `LINK-PRECERT-FINAL-MATCH`, `LINK-APPROVAL-BINDING`, `LINK-OCSP-RESPONDER-AUTHORIZED`, `LINK-OCSP-CERTID-MATCH` |
| Engine-level (synthetic) | – | `ART-DECODE`, `ART-CONTEXT-DECODE`, `ENGINE:external-engine/<linter>` |

The full requirement-to-rule mapping is generated into [REQUIREMENTS_MATRIX.md](REQUIREMENTS_MATRIX.md).

## 10. Artifact parsing

`ArtifactDecoder` (`lint-model`):

1. **Transport decode.** `BASE64_DER`, `PEM` (exactly one block) or raw `DER` (CLI/library only).
2. **Size limit** on the DER (default 64 KiB).
3. **Strict DER.** Exactly one object; no trailing data; the DER re-encoding must be byte-identical. This rejects
   BER long-form or indefinite lengths, unsorted SETs and non-minimal integers.
4. **Structural parse** by type and form. Certificates and CRLs are parsed field by field, with extensions kept raw
   (order and duplicates preserved), so rules can see defects that library parsers would reject or hide.
5. **Type and form checks.** A precertificate (CT poison present) declared as `CERTIFICATE` is a `TYPE_MISMATCH`,
   and so is the reverse. A signed structure submitted as TBS is also rejected.

The exact submitted bytes are preserved. Decisions report `sha256` (DER), `tbsSha256` and `originalSha256` (the bytes
as submitted).

## 11. Issuer linking

`IssuerResolver` uses **only** the profile's immutable bundle. It never fetches anything over the network and never
follows AIA URLs.

1. Candidates: CA entries whose subject DER equals the artifact's issuer DER. For OCSP: the target certificate's
   issuer, or the responderID.
2. Filter by AKI = SKI.
3. If the workflow declared `signerCertSha256`, the candidate must have the same key. Otherwise the result is
   `SIGNER_MISMATCH`.
4. Group by public key, so cross-certificates sharing a key are not ambiguous. If several keys remain, use the
   issuance window and authorisation to break the tie; if that fails, the result is `AMBIGUOUS`.
5. The CA must be authorised for the profile (`NOT_AUTHORIZED` otherwise) and inside its issuance window at the
   trusted time (`OUTSIDE_WINDOW` otherwise). This is how key rollover is enforced.
6. Build the PKIX path from issuer to an approved root at the trusted time (JCA, revocation off).

| Resolution | Verdict effect |
|---|---|
| `RESOLVED`, `SELF_SIGNED` | linking rules run |
| `NOT_FOUND`, `SIGNER_MISMATCH`, `NOT_AUTHORIZED`, `OUTSIDE_WINDOW` | FAIL |
| `AMBIGUOUS`, `MISSING_INPUT` (incl. no bundle configured) | INDETERMINATE |

Linking rules check:

- Issuer name bytes and AKI.
- Signature (post-sign) and signature-algorithm-vs-key consistency (BR 7.1.3.2).
- That the issuer is capable of signing (basicConstraints, KU, pathLen, EKU chaining).
- Name constraints along the path, the PKIX path itself, and validity nesting (warning).
- RFC 6962 precertificate ↔ final certificate equality.
- Approval binding (post-sign).
- OCSP responder authorisation (the CA itself, or a delegated responder carrying OCSPSigning and nocheck, included
  in the response or approved in the bundle).
- OCSP CertID against the target certificate.

## 12. External lint engine integration

- **Adapter.** `ExternalEngineClient` posts the DER to the engine endpoint for the artifact type and form
  (`/lint[tbs]{cert,crl,ocsp}`), using the profile's engine profile (e.g. `tbr_leaf_tlsserver_dv`). It uses a fixed
  URL, no proxy and no redirects, with a bounded response size and timeouts.
- **Neutral identifiers.** `EngineProtocol` is the only class that knows the upstream wire names. Findings appear as
  `ENGINE:external-engine/<linter>` with the linter's **original finding code and version preserved**. The mapping
  to the upstream projects is in `/NOTICE`.
- **Completion proof.** Verified against the engine's source. For each **required** linter:
  - its completion marker (`Queued…; Runtime…; Version…`) must be present;
  - no engine failure may name it, and it must not be reported as "not used";
  - the first marker of the response must name the requested engine profile.

  Anything else is INDETERMINATE. This matters because, on deadline, the engine silently returns partial results.
- **Severity mapping.** `fatal`/`error` block. `bug` marks that linter incomplete. `warning`/`notice`/`info` are
  reported only.
- **Waivers.** `engineWaivers` can make one specific upstream finding non-blocking until a set expiry, with a recorded
  justification and approver. The current policy uses them for three engine findings on OCSP responder certificates
  that contradict BR 7.1.2.8.
- **Health.** `EngineHealthIndicator` checks the engine's `/linters` and `/profiles` (cached for 5 s). Readiness goes
  DOWN when any configured profile or required linter is unavailable.

## 13. Approvals and the CA integration

Token: `base64url(canonical JSON claims) "." base64url(Ed25519 signature)`.

| Claim | Meaning |
|---|---|
| `tbsSha256`, `artifactSha256` | exact bytes approved |
| `artifactType`, `phase` (`PRE_SIGN`) | what may be signed |
| `signerCertSha256`, `issuerBundle` | which CA certificate may sign |
| `profileId`, `profileRevision`, `activation` | under which profile |
| `policyVersion`, `policySha256`, `resolvedTime` | replayable context |
| `iat`, `nbf`, `exp` (TTL 5 min), `jti`/`decisionId`, `iss`, `kid`, `v` | validity and identity |

- The approval key is a dedicated Ed25519 key, loaded from a PKCS#8 file. It is **not** a CA key. Its public key is
  published at `GET /v1/approval-keys`.
- `reference-ca/SigningGuard` is the CA-side check. It verifies the signature, key ID, version and time window, then
  requires an exact match of the TBS hash, type, signer, `PRE_SIGN` phase, profile and an accepted activation. Any
  mismatch refuses to sign.
- Post-sign, `LINK-APPROVAL-BINDING` checks that the signed artifact's TBS equals the approved TBS, with the same type,
  profile and signer. An approval up to 10 minutes past expiry is still accepted for this check.
- `ReferenceCa demo` runs the full flow: precertificate → final certificate (linked to the precertificate) →
  delegated-responder OCSP → CRL. Each step does pre-sign lint, guarded signing and post-sign lint before release.
  It also shows that tampered or mismatched approvals are refused.

## 14. Trusted time and replay

| `evaluationTime` in request | Result | Approvals |
|---|---|---|
| absent | server clock (`TRUSTED_CLOCK`) | yes |
| within ±5 min of the server clock | `WORKFLOW_ASSERTED` | yes |
| further away, caller has `REPLAY` role | `REPLAY` | **never** |
| further away, no `REPLAY` role | HTTP 400 `EVALUATION_TIME_UNTRUSTED` | – |

Every decision records the resolved time and its source, the server time, the policy version and SHA-256, the
artifact hashes, and the engine and linter versions. Together these let a decision be replayed.

## 15. REST API reference

The full contract is `lint-service/src/main/resources/openapi.yaml`, also served at `GET /v1/openapi.yaml`.

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /v1/lint` | `LINT` (approvals need `APPROVE`) | evaluate one artifact |
| `GET /v1/profiles`, `GET /v1/profiles/{id}` | `LINT` | profile inventory, status, bindings, engine verification |
| `GET /v1/rules` | `LINT` | rule catalog with sources, tests and bindings |
| `GET /v1/approval-keys` | public | approval verification keys |
| `POST /v1/admin/policy/reload` | `ADMIN` | validate and activate the policy directory |
| `GET /actuator/health/liveness`, `/readiness` | public (details for `ADMIN`) | health |
| `GET /actuator/prometheus` | `ADMIN` | metrics |

Request (abridged):

```json
{
  "artifact": {"type": "PRECERTIFICATE", "form": "TBS", "encoding": "BASE64_DER", "data": "MII…"},
  "phase": "PRE_SIGN",
  "profileId": "synthetic-demo-tls-server-dv",
  "signerCertSha256": "<hex>",
  "context": {"precertificate": {…}, "targetCertificate": {…}, "previousCrlNumber": "6", "approvalToken": "…"},
  "evaluationTime": "2026-11-20T10:00:00Z",
  "requestApproval": true
}
```

The response carries:

- `decisionId`, `verdict`, `signingPermitted`, `holdReasons`;
- `profile`, `policy`, `time`, `artifact` (hashes), `signer`;
- `checks[]` (every binding with status, severity, section, basis time) and `findings[]` (native and engine, with
  original IDs and versions);
- `engines[]` (completion and linter versions), `indeterminateReasons[]`;
- `approval` and `elapsedMillis`.

Status codes:

- **200**: every completed evaluation, **including FAIL for malformed artifacts**.
- **400**: malformed request, unknown field or bad value.
- **401 / 403**: authentication or role failure.
- **404**: unknown profile. **409**: profile revision mismatch.
- **413**: body too large. **415**: wrong media type.
- **503**: overloaded (with `Retry-After`), or evaluation/audit unavailable. Signing must be held.

## 16. CLI reference

Run it as `java -jar lint-cli/target/lint-cli-0.1.0-all.jar <command>` (command name `leaf-checker`).

| Command | Purpose |
|---|---|
| `lint` | lint one artifact, remotely (`--server`, `--token-file` or `NIXI_LINT_TOKEN`) or in-process (`--local --policy --engine`) |
| `profiles`, `rules` | print the catalog JSON |
| `verify-approval` | CA-side check of an approval against exact TBS bytes |

Exit codes: `0` PASS, `10` FAIL, `11` INDETERMINATE, `12` approval invalid, `2` usage error, `3` request rejected,
`4` service unavailable. Examples are in [CLI.md](CLI.md).

## 17. Configuration reference

Spring properties under `nixi.lint.*`; environment variables in parentheses.

| Property (env) | Default | Notes |
|---|---|---|
| `service-id` (`NIXI_LINT_SERVICE_ID`) | `leaf-checker-local` | `iss` claim in approvals |
| `policy-dir` (`NIXI_LINT_POLICY_DIR`) | `deploy/policy` | image default `/app/policy` |
| `engine-url` (`NIXI_LINT_ENGINE_URL`) | `http://127.0.0.1:8080` | the only outbound destination |
| `engine-connect-timeout` | `2s` | |
| `engine-timeout` (`NIXI_LINT_ENGINE_TIMEOUT`) | `15s` | keep below the engine's own request timeout |
| `request-deadline` (`NIXI_LINT_REQUEST_DEADLINE`) | `20s` | overall per request |
| `max-concurrent` (`NIXI_LINT_MAX_CONCURRENT`) | `16` | bulkhead permits; waiting queue = 4× |
| `queue-wait` (`NIXI_LINT_QUEUE_WAIT`) | `2s` | then HTTP 503 |
| `max-request-bytes` | `262144` | HTTP 413 above |
| `max-artifact-bytes` | `65536` | FAIL above |
| `max-clock-skew` | `5m` | workflow-time acceptance |
| `approval-ttl` / `post-sign-grace` | `5m` / `10m` | |
| `allowed-activations` (`NIXI_LINT_ALLOWED_ACTIVATIONS`) | `PRODUCTION` | demo adds `SYNTHETIC_DEMO` |
| `approval-key-file` (`NIXI_LINT_APPROVAL_KEY_FILE`) | – | Ed25519 PKCS#8 PEM; required unless ephemeral is allowed |
| `allow-ephemeral-approval-key` | `false` | development only |
| `audit-file` (`NIXI_LINT_AUDIT_FILE`) | – | JSON Lines; plus the `AUDIT` logger |
| `clients[] {id, tokenSha256, roles[]}` (via `SPRING_APPLICATION_JSON`) | none | supply the whole list from one source |

Engine container settings use neutral `LINT_ENGINE_*` variables (e.g. `LINT_ENGINE_SERVER_REQUESTTIMEOUT`). Its
entrypoint maps them onto the engine's own variables.

## 18. Security model

| Concern | Control |
|---|---|
| Authentication | Bearer tokens per client. Only their SHA-256 is configured; comparison is constant-time. |
| Authorization | Roles `LINT`, `APPROVE`, `REPLAY`, `ADMIN`. Approvals need `APPROVE`. Reload and metrics need `ADMIN`. |
| CA key custody | No CA keys in the service. Approvals use a separate Ed25519 key. |
| Approval forgery / replay | Signed claims bound to the exact TBS, signer, type, phase, profile and policy, with a 5-minute TTL. Verified by the CA at signing time. |
| Network | The single configured engine URL. No AIA or OCSP fetching. Engine on an internal network with no egress. |
| Input abuse | 256 KiB body limit, 64 KiB artifact limit, strict DER, bounded engine responses, unknown JSON fields rejected. |
| Resource exhaustion | Bulkhead with a bounded wait and queue, per-engine timeout and request deadline. |
| Data minimisation | Logs and audit hold hashes, IDs and versions only: no artifact bytes, subject data, tokens or approvals. This is checked by tests. |
| Fail-safe | Engine failure gives INDETERMINATE. Audit failure gives 503 with no decision. A request validation error never produces an approval. |
| Policy integrity | Bundle certificates are pinned by SHA-256, the bundle digest is pinned in profiles, and the snapshot hash goes into every approval. |
| Container hardening | Non-root, read-only filesystem, all capabilities dropped, no-new-privileges. |

## 19. Observability and audit

- **Metrics** (Micrometer/Prometheus):
  - `nixi_lint_decisions_total{profile,verdict,signing_permitted}` and `nixi_lint_duration{profile,verdict}`;
  - `nixi_lint_request_errors_total{code}` and `nixi_lint_rejected_total`;
  - `nixi_lint_inflight` and `nixi_lint_waiting`.
- **Audit record**, one JSON line per decision. Fields: `decisionId`, `caller`, `verdict`, `signingPermitted`,
  `holdReasons`, `profile@revision`, `activation`, `policyVersion`, `policySha256`, `resolvedTime`, `timeSource`,
  `artifactType`, `phase`, `artifactSha256`, `tbsSha256`, `signerCertSha256`, `engines` (versions, completion,
  linters), `failedChecks`, `indeterminate`, `findingIds`, `approvalIssued`, `elapsedMillis`.
- **Logs**: one INFO line per decision (ID, profile, verdict, hashes). Errors never include request content.

## 20. Testing strategy

| Layer | Where | Highlights |
|---|---|---|
| Unit: parsing | `lint-model` (9) | Strict DER on OpenSSL-generated certificates; BER, trailing data, truncation, type/form, transport errors |
| Unit: rules | `lint-rules` (60) | Valid and invalid cases for each native rule; every rule's declared tests exist |
| Unit: linking | `lint-linking` (27) | Unknown/ambiguous issuer, rollover, wrong signer, cross-certificates, path, name constraints, precert, approval, OCSP |
| Engine adapter | `lint-upstream` (11) | Completion proof on recorded real engine responses plus every failure mode |
| Decision engine | `lint-engine` (68) | Verdict precedence, holds, approvals, replay, effective-date boundaries (±1 s), rollover, reload isolation, 200 concurrent requests, independent oracle, 11-profile matrix |
| Real engine | `ProfileMatrixTest` real cases (22) and `RealEngineIT` (7) | Run with `-Dengine.url=…`; native/engine agreement and disagreement report in `lint-engine/target/real-engine-agreement.json` |
| Service | `lint-service` (5) | HTTP auth, status codes, size limit, bulkhead, reload, log hygiene |
| CLI / CA | `lint-cli` (1), `reference-ca` (2) | Exit codes; signing-guard refusals |
| End to end | `scripts/smoke-test.sh` (27 checks) | Real containers; PASS/FAIL/INDETERMINATE via the API, CLI, reference CA, engine outage and recovery, reload, audit |

Independent expected results: `fixtures/independent/` holds OpenSSL-built certificates with hand-written expectations
derived from the BR text (`expected.json`), plus an `openssl verify` oracle.

## 21. Build and packaging

```bash
./mvnw verify                                                     # build + tests (Java 25, Maven wrapper 3.9.11)
```

```bash
docker build -t leaf-checker/lint-engine:1.54.0 deploy/lint-engine   # external lint engine (pinned upstream tag)
```

```bash
docker build -f deploy/service/Dockerfile -t leaf-checker/service:0.1.0 .
```

| Artifact | Location |
|---|---|
| Service (Spring Boot fat jar) | `lint-service/target/leaf-checker-service.jar` |
| CLI (shaded) | `lint-cli/target/lint-cli-0.1.0-all.jar` |
| Reference CA (shaded) | `reference-ca/target/reference-ca-0.1.0-all.jar` |
| Service image (includes the CLI and reference CA under `/app/tools`) | `leaf-checker/service:0.1.0` |
| Engine image | `leaf-checker/lint-engine:1.54.0` |

CI (`.github/workflows/ci.yml`, actions pinned by SHA) runs the unit tests, the real-engine tests, both image builds
and the smoke test. Versions are pinned in [PINNED_VERSIONS.md](PINNED_VERSIONS.md).

## 22. Extending Leaf Checker

**Add a rule**

1. Implement it with `SimpleRule.rule(id, title)…check(ctx -> …)` in the appropriate class, declaring its sources,
   types, phases, required context and tests.
2. Register it in that class's `all()` list.
3. Write tests named in `.tests(...)`. The catalog test fails if they are missing.
4. Bind it in an overlay. Regenerate the matrices:

   ```bash
   python3 scripts/gen-matrices.py build/rules.json build/profiles.json
   ```

**Add an overlay**: create `overlays/<id>.json` with its source revision and section, applicable trust programs, and
bindings with effective windows. Add it to `manifest.json`.

**Add a profile**

1. Create `profiles/<id>.json` with honest authorization and implementation status, the overlays, the engine binding
   (engine profile and required linters), and the issuer bundle reference.
2. Add it to `manifest.json` and bump `policyVersion`.
3. Add valid and invalid cases to `ProfileMatrixTest`.

**Add or replace an issuer bundle**: put the DER certificates and `bundle.json` (SHA-256, role, authorised profiles,
issuance windows) under `bundles/<id>/`, then pin the bundle digest in each profile. `DemoPkiGenerator.pinDigest`
shows how.

**Add an engine**: implement `LintEngine`. It must never report completion without proof. Register it in
`EngineConfig` and in `PolicyLoader.KNOWN_ENGINES`.

## 23. Known limitations

- No NIXI profile is production-eligible. The NIXI CP/CPS, profile specifications and issuer authorizations, and the
  CCA source texts, were not available. See [COVERAGE_MATRIX.md](COVERAGE_MATRIX.md).
- CT: SCT signatures and log identity/state are not checked against a log list.
- Not supported: precertificate signing certificates, RSASSA-PSS, and PRE_SIGN approvals for self-signed roots.
- IDNA2008 code-point validity is delegated to the engine's linters; Java's IDN class implements IDNA2003.
- The source-built engine image in restricted networks lacks the badkeys blocklist. Production should use the
  upstream release image pinned by digest.

## 24. Related documents

| Document | Content |
|---|---|
| [../README.md](../README.md) | Quick start |
| [COVERAGE_MATRIX.md](COVERAGE_MATRIX.md) | Profile inventory: hierarchy, issuer, OIDs, sources, phases, authorization and implementation status, missing evidence (generated) |
| [REQUIREMENTS_MATRIX.md](REQUIREMENTS_MATRIX.md) | Requirement-to-rule mapping and obligations needing external evidence (generated) |
| [SOURCES.md](SOURCES.md) | Source documents, revisions, access status |
| [PINNED_VERSIONS.md](PINNED_VERSIONS.md) | Exact versions and digests |
| [CLI.md](CLI.md) | CLI examples |
| [RUNBOOK.md](RUNBOOK.md) | Deployment, policy change, rollback, incidents |
| [VERIFICATION_REPORT.md](VERIFICATION_REPORT.md) | Commands run, results, defects found, what remains unverified |
| [../NOTICE](../NOTICE) | Third-party components and the identifier mapping |
