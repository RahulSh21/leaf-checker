# Integration guide: connecting your CA, RA and CRM to Leaf Checker

This guide is for the engineers who connect a CA system to Leaf Checker. It covers:

- the contract your CA must follow;
- the client SDKs for Java and Python, plus rules for other languages;
- integration patterns for common CA products;
- how a CRM or order portal fits in.

Installing and running the service is covered in [INSTALLATION_AND_USAGE.md](INSTALLATION_AND_USAGE.md).

## 1. The contract

```mermaid
sequenceDiagram
    participant CRM as CRM / order portal
    participant RA as RA / CA workflow
    participant LC as Leaf Checker
    participant G as SigningGuard (in the CA)
    participant HSM as CA key (HSM)
    CRM->>RA: order approved (validation done)
    RA->>RA: build TBSCertificate / TBSCertList / ResponseData
    RA->>LC: POST /v1/lint  PRE_SIGN, TBS, requestApproval=true
    LC-->>RA: PASS + approval token   (or FAIL / INDETERMINATE: hold)
    RA->>G: approval + exact TBS bytes + signer + profile
    G->>G: verify signature, bindings, expiry, single use
    G->>HSM: sign (only if every check passed)
    RA->>LC: POST /v1/lint  POST_SIGN, signed artifact, approvalToken
    LC-->>RA: PASS -> release (CT, subscriber, OCSP/CRL publication)
    RA-->>CRM: status: ISSUED / HELD (decisionId, reasons)
```

The CA must follow these rules. The SDKs implement 2–5 for you.

1. **Lint the exact bytes that will be signed** (`PRE_SIGN`, `form: TBS`), and ask for an approval
   (`requestApproval: true`, which needs the `APPROVE` role).
2. **Sign only with a valid approval for those bytes.** Immediately before the key signs, verify that:
   - the approval's signature is valid under a trusted approval public key;
   - it is not expired;
   - `tbsSha256` equals SHA-256 of the bytes about to be signed;
   - `artifactType`, `signerCertSha256` and `profileId` match;
   - `phase` is `PRE_SIGN`;
   - `activation` is one you accept (`PRODUCTION`);
   - the `jti` has not been used before.
3. **Use every approval once.** A clustered CA records `jti`s in a shared store
   ([APPROVAL_REPLAY_STORE.md](APPROVAL_REPLAY_STORE.md)).
4. **Lint the signed artifact before release** (`POST_SIGN`, `form: SIGNED`, `context.approvalToken`). Release only on
   verdict `PASS`. A signed artifact that does not pass is quarantined: it is never sent to a CT log, the subscriber,
   an OCSP responder or a CRL distribution point.
5. **Fail closed.** FAIL, INDETERMINATE, any HTTP error, timeout, unreachable service, unreadable response or replay
   store outage means: do not sign, do not release.

## 2. REST API in one page

The full contract is `GET /v1/openapi.yaml` (OpenAPI 3.1); generate a client from it for any language.

| Call | Role | Use |
|---|---|---|
| `POST /v1/lint` | `LINT`; `APPROVE` for approvals | every PRE_SIGN and POST_SIGN check |
| `GET /v1/approval-keys` | public | approval public keys (`kid`, `alg`, `publicKeyPem`): load at start-up and refresh hourly |
| `GET /v1/profiles`, `/v1/profiles/{id}` | `LINT` | which profiles exist and are active |
| `GET /actuator/health/readiness` | public | load balancer / CA pre-flight |

**Authentication.** Send `Authorization: Bearer <client token>`. The service stores only the token's SHA-256. In
production, also use mTLS (`SPRING_PROFILES_ACTIVE=tls`, client certificate required). Give each CA signing system its
own client id and token, with roles `LINT,APPROVE`. Give a reporting system or portal `LINT` only.

**Artifact types and phases.**

| What you issue | `artifact.type` | PRE_SIGN `context` | POST_SIGN `context` |
|---|---|---|---|
| TLS precertificate | `PRECERTIFICATE` | – | `approvalToken` |
| TLS final certificate (with SCTs) | `CERTIFICATE` | `precertificate` | `precertificate`, `approvalToken` |
| Code signing, S/MIME, TSA, other leaf certificates | `CERTIFICATE` | – | `approvalToken` |
| CRL | `CRL` | `previousCrlNumber` | `previousCrlNumber`, `approvalToken` |
| OCSP response | `OCSP_RESPONSE` | `targetCertificate` | `targetCertificate`, `approvalToken` |

**Responses and what to do.**

| Response | Meaning | CA action |
|---|---|---|
| 200, `verdict: PASS`, `signingPermitted: true`, `approval` | approved | check with SigningGuard, sign |
| 200, `verdict: FAIL` | the artifact breaks a blocking rule | hold; show `findings[]` with `blocking: true` to the operator |
| 200, `verdict: INDETERMINATE` | a check could not run (engine down, missing context, policy not authorized) | hold; retry later or supply the missing context (`indeterminateReasons`) |
| 200 after POST_SIGN, `verdict: PASS` | release permitted (`signingPermitted` is false after POST_SIGN, because no approval is issued) | release |
| 400 `REJECTED` / 413 / 415 | malformed request or artifact | fix the integration; hold |
| 401 / 403 | wrong token or missing role | fix the configuration; hold |
| 404 `NOT_FOUND` | unknown profile | fix the profile id; hold |
| 409 | `profileRevision` you pinned is not active | reload your profile mapping; hold |
| 429 / 503 `OVERLOADED` | busy or not ready | retry with backoff (the SDKs do this), then hold |

Keep `decisionId` with the issuance record. It links the certificate to the audit log entry that justified it.

## 3. Java SDK (`leaf-checker-client`)

The SDK is a single jar whose only runtime dependencies are `lint-model`, Jackson 3 and Bouncy Castle. It holds:

| Class | Purpose |
|---|---|
| `nixi.leafchecker.client.LintClient` | HTTP client: `preSign`, `postSign`, `lintRaw`, `approvalPublicKeys`, `ready`; TLS/mTLS via `SSLContext`; retries 429/503/network errors |
| `nixi.leafchecker.client.SigningGuard` | the CA-side gate (contract rules 2–3 and 5) |
| `nixi.leafchecker.client.ApprovalReplayStore` | single-use store interface; `inMemory()` for one signing process |
| `nixi.leafchecker.client.JdbcApprovalReplayStore` | shared store for clustered CAs (PostgreSQL, MySQL/MariaDB, Oracle, SQL Server) |
| `nixi.leafchecker.engine.approval.ApprovalVerifier` | low-level token verification (Ed25519 / ES256 / RS256, algorithm fixed by the key) |

Install the jars from the release bundle into your repository manager, or locally:

```bash
mvn install:install-file -Dfile=leaf-checker-client-0.1.0.jar -DpomFile=leaf-checker-client-0.1.0.pom
```

Install `lint-model-0.1.0.jar` with its pom the same way, then add the dependency:

```xml
<dependency>
  <groupId>nixi.leafchecker</groupId>
  <artifactId>leaf-checker-client</artifactId>
  <version>0.1.0</version>
</dependency>
```

```java
SSLContext tls = ...;                                        // trust store with the Leaf Checker CA; key manager for mTLS
LintClient lint = LintClient.builder(URI.create("https://leaf-checker.internal:8443"))
        .bearerToken(Files.readString(Path.of("/run/secrets/leaf_checker_token")).strip())
        .sslContext(tls)
        .build();
ApprovalVerifier verifier = ApprovalVerifier.of(lint.approvalPublicKeys());   // or pin the PEM from your config
SigningGuard guard = new SigningGuard(verifier, Clock.systemUTC(), List.of("PRODUCTION"),
        new JdbcApprovalReplayStore(dataSource, "ca-node-1"));

String signer = Hashes.sha256Hex(issuingCaCertDer);
LintClient.Response pre = lint.preSign("CERTIFICATE", tbsDer, "tls-server-ov", signer);
if (!pre.permitted()) {
    return hold(pre.decisionId(), pre.holdReasons());
}
byte[] cert;
try {
    cert = guard.sign(pre.approval(), tbsDer, "CERTIFICATE", signer, "tls-server-ov", null,
            (unused, tbs) -> assemble(tbs, hsm.sign(tbs)));   // your HSM call; runs only after every check
} catch (SigningGuard.Refused e) {
    return hold(pre.decisionId(), List.of(e.getMessage()));
}
LintClient.Response post = lint.postSign("CERTIFICATE", cert, "tls-server-ov", signer, pre.approval(), null);
if (!post.passed()) {
    return quarantine(cert, post.holdReasons());
}
release(cert);
```

**Pinning the approval key.** In production, configure the approval public key(s) in the CA, from the HSM key
ceremony record. Fetching them from `/v1/approval-keys` over mTLS at start-up is acceptable if you trust that channel,
but pinning means a compromised network path cannot substitute a key. Trust the old and new keys together during a
rotation ([HSM.md](HSM.md#key-rotation)).

The reference CA (`reference-ca`, `ReferenceCa.java`) is a complete working example: precertificate, final
certificate with SCTs, OCSP and CRL, refusals and a shared replay store.

## 4. Python SDK (`sdk/python/leaf_checker_client.py`)

The SDK is a single file. `LintClient` uses only the standard library; `SigningGuard` needs `cryptography` (≥ 42).
It has the same classes and rules as the Java SDK, plus `SqlReplayStore` for any DB-API driver (psycopg, PyMySQL,
sqlite3), using the same table.

```python
from leaf_checker_client import LintClient, SigningGuard, SqlReplayStore, ApprovalRefused
import psycopg

lint = LintClient("https://leaf-checker.internal:8443", token, ca_file="leaf-checker-ca.pem",
                  client_cert=("ca-signer.pem", "ca-signer.key"))
guard = SigningGuard(lint.approval_public_keys(), {"PRODUCTION"},
                     SqlReplayStore(lambda: psycopg.connect(DSN), psycopg.IntegrityError, node="ca-node-1"))

pre = lint.pre_sign("CERTIFICATE", tbs, "smime-mv-strict", signer_sha256)
if not pre.permitted:
    hold(pre.decision_id, pre.hold_reasons())
guard.check_and_consume(pre.approval, tbs, "CERTIFICATE", signer_sha256, "smime-mv-strict")  # raises ApprovalRefused
cert = assemble(tbs, hsm.sign(tbs))
post = lint.post_sign("CERTIFICATE", cert, "smime-mv-strict", signer_sha256, pre.approval)
release(cert) if post.passed else quarantine(cert, post.hold_reasons())
```

`examples/generic-ca-python/example_ca.py` is a complete, CA-product-neutral issuing CA built on this SDK: it builds
the certificate structure, signs, lints and releases. Its `--self-test` mode is part of the acceptance tests (§7).

## 5. Other languages

Generate the HTTP client from `/v1/openapi.yaml`, then implement the approval check exactly as follows:

1. Split the token on `.` into exactly two base64url parts: `payload` and `signature`.
2. Parse `payload` as a JSON object. Find the trusted key whose **key id** equals `kid`. The key id is the first 16
   hex characters of SHA-256 over the key's SubjectPublicKeyInfo DER. No match: refuse.
3. Take the algorithm from **the key**, never from the token. Ed25519 → Ed25519. EC P-256 → ECDSA with SHA-256 and a
   DER-encoded signature (ES256). RSA ≥ 2048 → RSASSA-PKCS1-v1_5 with SHA-256 (RS256). If the token's `alg` claim is
   present and different, refuse. If it is absent, accept only an Ed25519 key.
4. Verify `signature` over the **raw payload bytes**.
5. Require `v == "nixi-lint-approval/1"` and `nbf ≤ now ≤ exp`.
6. Check the bindings and single use (contract rules 2–3).

The test vectors in `sdk/python/test_leaf_checker_client.py` cover forgery, algorithm confusion, legacy tokens,
binding mismatches and replay; port them along with the code.

## 6. CA product patterns

How deep the integration goes depends on where your CA software lets you hook in. Choose the highest level your
product allows.

| Level | What is gated | Needs | Typical products |
|---|---|---|---|
| **A. Full gate** (recommended) | Signing **and** release; approval bound to the exact bytes | Code at the signing step | In-house CAs, CAs built on a PKI library (Bouncy Castle, OpenSSL, Go `crypto/x509`, cfssl), any CA you can extend with a plugin that sees the TBS |
| **B. Pre-issuance lint + release gate** | A certificate signed with a throwaway key is linted before the real signature, and the final one before release | A pre-issuance validation hook that receives the certificate | Products with "pre-certificate validation" or linting hooks |
| **C. Release gate** | Release only (POST_SIGN): defects are caught before the certificate leaves the CA, but after the CA key signed it | A hook after signing and before publication | Products with only post-issuance or publisher hooks |

Levels B and C use `POST_SIGN` linting without approvals. A minimal hook script with the CLI:

```bash
#!/usr/bin/env bash
# usage: leaf-checker-hook.sh <certificate.der> <profile-id>; exit 0 = release, anything else = block
exec java -jar /opt/leaf-checker/leaf-checker-cli.jar lint --server https://leaf-checker.internal:8443 \
  --token-file /etc/leaf-checker/hook.token --type CERTIFICATE --phase POST_SIGN --profile "$2" --in "$1" >/dev/null
```

The CLI exit codes are 0 PASS, 10 FAIL and 11 INDETERMINATE (see [CLI.md](CLI.md)).

Product notes below were written from each product's documented extension points, **not tested** against those
products. Confirm the hook names and phases in the documentation for your version, and run the acceptance checks in §7
with your CA before go-live.

| Product | Where to hook | Level |
|---|---|---|
| **EJBCA** | Validators: an *External Command Certificate Validator* calling the hook script, assigned to the certificate profile. Where your version offers validation in the pre-certificate phase, use it for the pre-issuance check, and the certificate phase as the release gate | B or C |
| **Microsoft AD CS** | A custom **policy module** sees the request before issuance. An **exit module** sees the issued certificate: put requests in *pending*, run the release gate, then issue, or revoke and quarantine | C (B with a policy module that builds and lints the TBS) |
| **Smallstep step-ca** | *Authorizing webhooks* run before signing, but receive request data rather than DER. Use the certificate **templates** to keep issuance deterministic, and lint after issuance in your RA before handing the certificate out | C |
| **HashiCorp Vault PKI** | No pre-signing hook. Put an RA service in front of Vault: it lints the returned certificate (`POST_SIGN`) before returning it, and revokes on FAIL | C |
| **OpenSSL / cfssl / custom scripts** | You build the TBS yourself: use the SDK directly, as in `examples/generic-ca-python` | A |

**Moving a product to level A.** Put the gate between the CA software and the HSM: a signing proxy (PKCS#11 or KMIP
front-end) runs SigningGuard for every signing request before it forwards the request to the HSM. That needs the
proxy to see the TBS bytes. Leaf Checker does not ship such a proxy; it is a customer-specific project.

## 7. Acceptance test of your integration

Run these against **staging** with your real CA software, issuing CA and profiles, and keep the results as
go-live evidence.

| # | Test | Expected |
|---|---|---|
| 1 | Issue one certificate per profile you use | Issued; `decisionId` recorded with the certificate |
| 2 | Submit a known-bad request, e.g. validity over the profile maximum or a missing extension | Held, nothing signed, reasons shown to the operator |
| 3 | Stop Leaf Checker, then issue | Held (fail closed) |
| 4 | Reuse an approval; change one byte of the TBS after approval; use an approval with another profile | All refused by the signing guard |
| 5 | Stop the replay-store database (clustered CA) | Signing refused |
| 6 | Rotate the approval key ([HSM.md](HSM.md#key-rotation)) | No failed issuance during the rotation |
| 7 | Load: your peak issuance rate for 30 minutes | No `OVERLOADED`; p99 latency acceptable to your workflow |

The included example CA runs tests 1–4 automatically:

```bash
java -jar reference-ca.jar gen-fixtures --out fixtures
python3 examples/generic-ca-python/example_ca.py --self-test --url https://leaf-checker:8443 \
  --token-file ca.token --ca-file leaf-checker-ca.pem --fixtures fixtures --keys deploy/demo/keys
```

Tested result, against the service in Docker Compose, with both an Ed25519 and an ES256 approval key:
`ALL AS EXPECTED: 16/16 steps`. The run issued 7 certificate types (TLS DV and EV precertificates, code signing OV and
EV, S/MIME mailbox and individual, TSA). Every signature verified against the issuing CA. Reuse, tampering, a profile
mismatch and an artifact-type mismatch were refused. Three defective requests were held, and an unreachable service
held issuance.

## 8. CRM, order portal and RA integration

A CRM (Salesforce, Zoho, HubSpot, Dynamics) or a customer portal **is not in the signing path** and must never hold a
token with the `APPROVE` role. It sees Leaf Checker outcomes through your RA/CA workflow:

```text
CRM order ──► RA (validation: domain / organization / identity) ──► CA workflow ──► Leaf Checker gate ──► issue
      ▲                                                                   │
      └──────────────── status webhook: ISSUED / HELD + reasons ◄─────────┘
```

Recommended fields to push back to the CRM on each order:

| Field | Source | Example |
|---|---|---|
| `issuanceStatus` | CA workflow | `ISSUED`, `HELD_LINT_FAIL`, `HELD_LINT_UNAVAILABLE`, `QUARANTINED` |
| `lintDecisionId` | `decisionId` (PRE_SIGN and POST_SIGN) | `0b6c…` (support staff quote this to the PKI team) |
| `lintVerdict` | `verdict` | `FAIL` |
| `holdReasons` | `holdReasons()` in the SDK | `["tls.validity.max-days: validity 400 days exceeds 398"]` |
| `profileId` / `profileRevision` | `profile.id`, `profile.revision` | `tls-server-ov` / `2026.12.0` |

Practical rules:

- Map each CRM product or SKU to exactly one Leaf Checker `profileId` in the CA workflow configuration, not in the CRM.
- A `HELD_LINT_FAIL` is usually a CA or profile configuration error, not a customer error. Route it to the PKI
  operations queue, and show the customer "issuance delayed".
- A `HELD_LINT_UNAVAILABLE` is retried automatically by the workflow (with the SDK's backoff and a queue), and
  escalated after your SLA.
- To show lint results in the CRM, store the fields above. Do not call Leaf Checker from the CRM. If a portal needs
  a "dry run" of a draft, give it a separate client with the `LINT` role only.
