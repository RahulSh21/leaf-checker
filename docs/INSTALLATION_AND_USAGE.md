# Leaf Checker — installation and usage guide

This guide takes you from an empty server to Leaf Checker gating real signing operations. Every command was run end
to end against a real two-tier test hierarchy (*Example Root CA R1* → *Example Issuing CA G1*); see the
[appendix](#appendix-tested-walkthrough). The names "Example Root CA R1", "Example Issuing CA G1" and
"Example Trust Services" are placeholders. Replace them with your own.

| You are… | Read |
|---|---|
| Everyone | [Part A: Install](#part-a-install), then [Part B: Concepts](#part-b-concepts-you-need) |
| A **subordinate (issuing) CA**, i.e. your CA certificate is signed by a root CA (yours or another organisation's) | [Part C](#part-c-subordinate-issuing-ca-onboarding) |
| The **root CA itself**, i.e. you operate the root key and sign subordinate CA certificates | [Part D](#part-d-root-ca-onboarding) |
| A root that also runs its own issuing CAs | Part D, then Part C |
| Day-to-day users and integrators | [Part E: Daily use](#part-e-daily-use) and [Part F: Troubleshooting](#part-f-troubleshooting) |

Leaf Checker never holds or uses a CA private key. It checks what you are about to sign and returns a decision. Your
CA software signs only if the decision is PASS and the approval verifies.

---

## Part A: Install

### A1. What you receive

| Item | Purpose |
|---|---|
| `leaf-checker-0.1.0.tar.gz` (signed) | The release package with everything below; verify and load it as in [RELEASE_AND_DELIVERY.md](RELEASE_AND_DELIVERY.md) |
| `leaf-checker/service:0.1.0` image | The lint service (REST API). It also contains the CLI (`/app/tools/leaf-checker-cli.jar`) and the reference CA tool |
| `leaf-checker/lint-engine:1.54.0` image | The external lint engine (open-source linters; see `NOTICE` and `docs/LICENSING.md`) |
| This repository (or the source archive) | Policy (`deploy/policy`), Compose and Kubernetes files, scripts, documentation |
| `LICENSE` | The commercial licence. Third-party components keep their own licences |

### A2. Requirements

| | Minimum | Recommended (production) |
|---|---|---|
| Lint engine | 2 vCPU, 3 GiB RAM | 4 vCPU, 3 GiB per replica; about 18 artifacts/s per 4 vCPU |
| Lint service | 1 vCPU, 1 GiB RAM | 2 replicas behind your load balancer or ingress |
| Disk | 5 GiB (images), plus the audit log | Durable volume or log shipping for the audit trail |
| Platform | Linux x86-64, Docker 24+ with Compose v2 | Kubernetes 1.27+ (manifests in `deploy/k8s`), or Compose on a hardened host |
| Tools on the admin workstation | `openssl`, `python3`, `curl`, `sha256sum` | JDK 25, only if you build from source or run the CLI outside the container |
| Time | NTP-synchronised clock | The service uses its own clock as the trusted time |

### A3. Get the images

**Option 1: build from source** (needs Internet access to Maven Central, GitHub, the Go proxy and PyPI):

```bash
docker build -t leaf-checker/lint-engine:1.54.0 deploy/lint-engine
```

```bash
docker build -f deploy/service/Dockerfile -t leaf-checker/service:0.1.0 .
```

**Option 2: offline / air-gapped host** (typical for a root CA). On a connected machine:

```bash
docker save leaf-checker/service:0.1.0 leaf-checker/lint-engine:1.54.0 | gzip > leaf-checker-images.tar.gz
```

```bash
sha256sum leaf-checker-images.tar.gz > leaf-checker-images.tar.gz.sha256
```

Move both files and a copy of this repository on approved media (about 380 MB). On the offline host:

```bash
sha256sum -c leaf-checker-images.tar.gz.sha256
```

```bash
gunzip -c leaf-checker-images.tar.gz | docker load
```

Record the image IDs (`docker images --digests`) in your change or ceremony record.

### A4. Create the secrets

Keep the `secrets/` directory you create here out of version control.

**1. Approval signing key (Ed25519).** Whoever holds this key can mint approvals, so treat it like a CA operational
key. Keep it in an HSM, KMS or secret store where possible.

```bash
mkdir -p secrets && openssl genpkey -algorithm ed25519 -out secrets/approval.key.pem
```

```bash
openssl pkey -in secrets/approval.key.pem -pubout -out secrets/approval.pub.pem
```

Your CA signing system needs `approval.pub.pem` (Part E2).

**2. Client tokens.** Create one token per calling system. Only the SHA-256 of a token is configured:

```bash
openssl rand -hex 32 > secrets/ca-signing.token
```

```bash
printf %s "$(cat secrets/ca-signing.token)" | sha256sum | cut -d' ' -f1
```

Roles: `LINT` (submit artifacts), `APPROVE` (receive signing approvals; give it only to the signing system), `ADMIN`
(reload policy, read metrics) and `REPLAY` (historic evaluation times; never give it to the issuance path).

```bash
export NIXI_LINT_CLIENTS_JSON='{"nixi":{"lint":{"clients":[
  {"id":"ca-signing","tokenSha256":"<sha256 of ca-signing.token>","roles":["LINT","APPROVE"]},
  {"id":"pki-admin","tokenSha256":"<sha256 of admin token>","roles":["LINT","ADMIN"]}]}}}'
```

**3. TLS certificates for the API** (optional; or terminate TLS at your ingress). You need a server certificate
(`tls.crt`, `tls.key`) and, for mutual TLS, the CA certificate of the client certificates (`client-ca.crt`). See
RUNBOOK, section "TLS and mutual TLS".

### A5. Start with Docker Compose

**First, prove the installation with the built-in synthetic demo.** It takes a few minutes and uses throw-away demo
keys:

```bash
scripts/smoke-test.sh
```

The script must end with `smoke test: 28 passed, 0 failed`. Then stop it:

```bash
KEEP_UP=0 SKIP_BUILD=1 scripts/smoke-test.sh
```

**Production start**, with your own policy (Parts C/D), approval key and tokens:

```bash
export LEAF_CHECKER_POLICY_DIR=/srv/leaf-checker/policy
```

```bash
export APPROVAL_KEY_FILE=/srv/leaf-checker/secrets/approval.key.pem
```

```bash
export NIXI_LINT_ALLOWED_ACTIVATIONS=PRODUCTION
```

```bash
docker compose -f deploy/docker-compose.yml up -d --wait
```

`NIXI_LINT_ALLOWED_ACTIVATIONS=PRODUCTION` means that only profiles you have authorised *and* verified can produce
approvals; synthetic demo profiles are refused. The service listens on `127.0.0.1:8443`. Put your reverse proxy or
ingress in front of it, or enable the `tls` profile.

### A6. Kubernetes

The complete step-by-step procedure (build and push, overlays, secrets, staging deployment, the acceptance test with
its expected output, the soak test, production with mTLS, canaries, operations) is in
**[KUBERNETES_DEPLOYMENT_AND_TESTING.md](KUBERNETES_DEPLOYMENT_AND_TESTING.md)**. In short:

1. Build a policy image, so the policy is immutable and pinned by digest. The image *replaces* the built-in demo
   policy; a plain `COPY` would merge into it:

   ```dockerfile
   FROM leaf-checker/service:0.1.0
   USER 0
   RUN rm -rf /app/policy
   COPY --chmod=0444 policy/ /app/policy/
   RUN find /app/policy -type d -exec chmod 0555 {} +
   USER 10001:10001
   ```

2. Push both images to your registry. Set the image references in `deploy/k8s/*.yaml` to `…@sha256:<digest>`.
3. Create the three secrets listed at the top of `deploy/k8s/lint-service.yaml`, then apply the manifests:

   ```bash
   kubectl apply -k deploy/k8s
   ```

4. Label the namespace of your CA signing system `leaf-checker/client=true`. Only that namespace can reach the API.

### A6b. Running the CLI without a local JDK

The service image contains Java and the CLI. On a Compose host, define this once per shell. It runs the CLI on the
service's network, with the current directory mounted:

```bash
leaf_checker_cli() { docker run --rm --network leaf-checker_frontend -u "$(id -u):$(id -g)" -v "$PWD:/work" -w /work \
  --entrypoint java leaf-checker/service:0.1.0 -jar /app/tools/leaf-checker-cli.jar "$@"; }
```

Then use `leaf_checker_cli lint --server http://lint:8443 --token-file <file in the current directory> …`. Files must
be in the current directory. Elsewhere in this guide, `java -jar lint-cli-0.1.0-all.jar` and `leaf_checker_cli` are
interchangeable. With the alias, use `--server http://lint:8443`; from the host itself, use
`--server http://127.0.0.1:8443`.

### A7. Check the installation

```bash
curl -s http://127.0.0.1:8443/actuator/health/readiness
```

Expect `{"status":"UP"}`. Readiness stays DOWN until the engine has warmed up, which takes up to a minute after a start.

```bash
curl -s http://127.0.0.1:8443/v1/approval-keys
```

The key printed must match `secrets/approval.pub.pem`.

```bash
curl -s -H "Authorization: Bearer $(cat secrets/ca-signing.token)" http://127.0.0.1:8443/v1/profiles
```

This lists the profiles, the `policyVersion` and each profile's `activation`.

---

## Part B: Concepts you need

| Term | Meaning |
|---|---|
| **Policy directory** | `manifest.json` + `profiles/` + `overlays/` + `bundles/` + `ct/`. Every change bumps `policyVersion`, and every decision records the policy SHA-256 |
| **Issuer bundle** (`bundles/<id>/`) | The *complete and only* list of CA certificates the service accepts as signers for your artifacts, each pinned by SHA-256. Nothing is fetched from the network |
| **Bundle roles** | `ROOT` (self-signed trust anchor of your hierarchy), `INTERMEDIATE` (a CA that signs your artifacts or other CAs), `CROSS` (a cross-certificate for an intermediate's key), `OCSP_RESPONDER` (delegated responder), `PRECERT_SIGNING` (CT precertificate signing CA; retired for public TLS since 2026-03-15) |
| **authorizedProfiles / issuance window** | Per CA certificate: which profiles it may sign for, and from or until when (`issuanceNotBefore` / `issuanceNotAfter`, for key rollover) |
| **Profile** | One certificate (or CRL / OCSP) type you issue, for example "TLS server OV from Issuing CA G1". It binds rule overlays (CA/B Forum BRs, EV Guidelines, S/MIME BRs, Code Signing BRs, RFC 5280, CT), the engine profile, the issuer bundle and a trust program |
| **Trust program** | Which rule families apply: `PUBLIC_WEBPKI` (TLS), `PUBLIC_SMIME`, `PUBLIC_CODESIGNING` (code signing and TSA), or `CCA_INDIA_SSL` (RFC 5280 rules only). Choose by where your root is trusted. A private hierarchy that wants the CA/B rules anyway can use the `PUBLIC_*` program |
| **Activation** | `PRODUCTION` only if authorization is `AUTHORIZED` **and** implementation is `VERIFIED`; otherwise `UNAVAILABLE`. `SYNTHETIC_DEMO` is for the demo hierarchy only |
| **Decision** | `PASS` (everything required completed and passed), `FAIL` (a confirmed violation), `INDETERMINATE` (something could not be checked). Only PASS, on a PRODUCTION profile, for a caller with `APPROVE`, yields an **approval** |
| **Approval** | A short-lived (5 minutes) Ed25519-signed token bound to the exact TBS bytes, the artifact type, the signer certificate, the phase, the profile and the policy. It can be used for one signing only |

### Profile templates

New profiles are created from the shipped `synthetic-demo-*` profiles, which already carry the correct rule
overlays and engine bindings:

| You issue | Template | Trust program |
|---|---|---|
| TLS server DV / OV / IV / EV (and precertificates) | `synthetic-demo-tls-server-{dv,ov,iv,ev}` | `PUBLIC_WEBPKI` |
| Code signing (non-EV / EV) | `synthetic-demo-code-signing-{ov,ev}` | `PUBLIC_CODESIGNING` |
| Timestamp authority certificate | `synthetic-demo-tsa` | `PUBLIC_CODESIGNING` |
| S/MIME (mailbox/organization/sponsor/individual × strict/multipurpose/legacy) | `synthetic-demo-smime-{mv,ov,sv,iv}-{strict,multipurpose,legacy}` | `PUBLIC_SMIME` |
| TLS client authentication | `synthetic-demo-tls-client` | `PUBLIC_WEBPKI` |
| Delegated OCSP responder certificate | `synthetic-demo-ocsp-responder-cert` | `PUBLIC_WEBPKI` |
| OCSP responses | `synthetic-demo-ocsp-response` | `PUBLIC_WEBPKI` |
| CRL covering subscriber certificates | `synthetic-demo-subscriber-crl` | `PUBLIC_WEBPKI` |
| Subordinate / issuing CA certificate (signed by your root) | `synthetic-demo-subordinate-ca` | any |
| CRL covering CA certificates (ARL) | `synthetic-demo-ca-crl` | `PUBLIC_WEBPKI` |
| Self-signed root certificate (post-sign check only) | `synthetic-demo-root-ca` | any |

S/MIME Legacy profiles always FAIL for new issuance: the S/MIME BRs §7.1.6.1 prohibit Legacy issuance from 2025-07-15.
They exist to re-check certificates issued earlier.

### The policy administration tool

`scripts/policy-admin.py` (Python standard library and `openssl` only) does the editing:

```text
policy-admin.py bundle    <spec.json>            build or rebuild an issuer bundle, check chains, print fingerprints, pin digests
policy-admin.py profile   --template … --id …    create a profile bound to a bundle (starts UNAVAILABLE)
policy-admin.py authorize --id … --evidence …    record issuer authorization evidence  -> AUTHORIZED
policy-admin.py verify    --id … --review …      record the independent profile review  -> VERIFIED
policy-admin.py status                           list your profiles and their activation
```

Always work on a **copy** of the shipped policy, kept under version control. Review changes through your normal
change process:

```bash
cp -r deploy/policy /srv/leaf-checker/policy
```

```bash
cd /srv/leaf-checker/policy && git init && git add -A && git commit -m "Leaf Checker policy baseline"
```

---

## Part C: Subordinate (issuing) CA onboarding

Situation: your issuing CA certificate was signed by a root CA. The root may be your own or another
organisation's, for example a national or commercial root. Leaf Checker must accept **only** your issuing CA as the
signer of your end-entity certificates, CRLs and OCSP responses. It must verify the path up to **your root**, which is
why the root certificate goes into your bundle. The root itself does not sign your end-entity certificates.

### Automated onboarding test (independent CA, no NIXI/CCA dependency)

`scripts/onboarding-test.sh` runs Part C end to end with a fresh, independent test hierarchy, so you can prove the
procedure before touching your real CA:

1. It creates "Example Trust" with openssl: Root R1 (P-384) → TLS Issuing CA G1 (P-256), S-MIME Issuing CA G1 (P-256)
   and Code Signing CA G1 (RSA 3072).
2. On a copy of the policy, it runs `policy-admin.py` `bundle`, `profile` (three templates), `authorize` and `verify`.
3. It starts the real services with `NIXI_LINT_ALLOWED_ACTIVATIONS=PRODUCTION` and a fresh ES256 approval key.
4. It issues through the example CA (Python SDK): the TBS is built from the onboarded CA, then PRE_SIGN, SigningGuard,
   signing with the CA key and POST_SIGN.

Tested result (2026-12-01), 9 of 9 as expected:

| Check | Result |
|---|---|
| TLS OV precertificate, S/MIME mailbox (strict), code signing OV | ISSUED, signatures and chain verified |
| `www.example-trust.test` (reserved, non-public domain) | HELD, FAIL (both external linters and the native SAN rule) |
| Rogue CA with the same name as the TLS issuing CA, not in the bundle | HELD, FAIL: AKI matches no CA key in the bundle |
| S/MIME CA used for the TLS profile | HELD, FAIL: CA not authorised for the profile |
| Profile created but no evidence recorded | HELD: activation UNAVAILABLE |
| Synthetic demo profile in production mode | no approval |

To rehearse with your own CA, replace step 1 with your certificates (keys stay in your HSM; for a rehearsal use a
staging issuing CA), and the evidence texts with your real audit, CPS and root-program references.

### C1. Collect and confirm the certificates

| Certificate | Where it comes from | Bundle role |
|---|---|---|
| The root CA certificate your hierarchy chains to | The root operator. It is often also published, for example in the root's repository or the root store | `ROOT` |
| Your issuing CA certificate(s), for example `Example Issuing CA G1` | Your CA key ceremony | `INTERMEDIATE` |
| Any intermediate between the root and your issuing CA | The root operator | `INTERMEDIATE` (no `authorizedProfiles` unless it signs your artifacts) |
| Cross-certificates for your issuing CA's key (if any) | The cross-signing root | `CROSS` |
| Delegated OCSP responder certificates (if any) | Your CA | `OCSP_RESPONDER` |

**Confirm every SHA-256 fingerprint out of band** with the certificate's owner, for example on a call, in signed
ceremony minutes, or from the root's CPS repository over a second channel. Do this before you activate anything. A
wrong root in the bundle means Leaf Checker would approve certificates that chain to the wrong trust anchor.

```bash
openssl x509 -in root.pem -outform der | sha256sum
```

### C2. Write the bundle spec

Save this as `example-ca-bundle.json`, next to the certificate files. PEM or DER are both accepted.

```json
{
  "id": "example-ca",
  "version": "2026.12.0",
  "description": "Example Trust Services hierarchy: Example Root CA R1 > Example Issuing CA G1",
  "certificates": [
    {"name": "Example Root CA R1", "file": "root.pem", "role": "ROOT", "authorizedProfiles": []},
    {"name": "Example Issuing CA G1", "file": "g1.pem", "role": "INTERMEDIATE",
     "authorizedProfiles": ["exampleca-tls-server-ov"],
     "issuanceNotBefore": "2026-11-01T00:00:00Z", "issuanceNotAfter": null}
  ]
}
```

- The root normally has an **empty** `authorizedProfiles`. It is a trust anchor for path validation and does not sign
  your end-entity artifacts.
- List in the issuing CA's `authorizedProfiles` every profile ID you will create in C4. A profile that no
  certificate is authorised for FAILs every request with `NOT_AUTHORIZED`.
- Leave `issuanceNotAfter` as `null` until you retire the CA (C10).

### C3. Build the bundle

```bash
python3 scripts/policy-admin.py bundle --policy /srv/leaf-checker/policy example-ca-bundle.json
```

Sample output (from the tested walkthrough):

```text
role           SHA-256 (DER)                                                    subject
ROOT           da019cea7ea8cf50245b8591fd3fda4400c890cb8ac8309db8e887135129f4f3 CN=Example Root CA R1,O=Example Trust Services Pvt Ltd,C=IN
INTERMEDIATE   25f447cd813db7957e9a4726abbf0858e006e8e5618f88848a1b4b16dc6dacf8 CN=Example Issuing CA G1,O=Example Trust Services Pvt Ltd,C=IN
bundle example-ca written (2 certificates), digest c4007301…; 0 profile(s) re-pinned
```

The tool refuses:
- a CA-role certificate without `cA=TRUE`;
- a `ROOT` that is not self-issued;
- a certificate that does not chain to a `ROOT` in the bundle.

Compare the printed fingerprints with those you confirmed in C1.

### C4. Create a profile for each certificate type you issue

```bash
python3 scripts/policy-admin.py profile --policy /srv/leaf-checker/policy \
  --template synthetic-demo-tls-server-ov --id exampleca-tls-server-ov --bundle example-ca \
  --trust-program PUBLIC_WEBPKI --title "Example Trust: TLS server OV" \
  --hierarchy "Example Root CA R1 > Example Issuing CA G1" --issuer "Example Issuing CA G1" \
  --policy-oid 1.3.6.1.4.1.99999.1.2
```

Repeat this for each product (see the template table in Part B), for example
`exampleca-tls-server-ev`, `exampleca-subscriber-crl` and `exampleca-ocsp-response`. Add each new ID to the issuing CA's
`authorizedProfiles` in the spec, then rebuild with `bundle --replace`. The rebuild re-pins the bundle digest in all
profiles automatically.

A new profile starts as `EVIDENCE_MISSING / IMPLEMENTED_UNVERIFIED`, so its activation is **UNAVAILABLE**. It lints,
but never yields an approval.

### C5. Dry run with real artifacts

Validate the policy, then lint a representative TBS from your CA software. The CLI's local mode never produces
usable approvals. Run it against the lint engine container (`docker run -d -p 127.0.0.1:18080:8080
leaf-checker/lint-engine:1.54.0`):

```bash
java -jar lint-cli-0.1.0-all.jar profiles --local --policy /srv/leaf-checker/policy
```

```bash
G1=$(openssl x509 -in g1.pem -outform der | sha256sum | cut -d' ' -f1)
```

```bash
java -jar lint-cli-0.1.0-all.jar lint --local --policy /srv/leaf-checker/policy --engine http://127.0.0.1:18080 \
  --in precert.tbs.der --type PRECERTIFICATE --phase PRE_SIGN --profile exampleca-tls-server-ov \
  --signer-sha256 "$G1" --request-approval --summary
```

Expected for a conforming certificate: `PASS signingPermitted=false`, with the hold reason `profile activation
UNAVAILABLE is not enabled in this deployment`. Fix every FAIL in your CA's certificate templates before going further.
The decision JSON names each blocking rule, its source section and the engine findings. Also test negative cases, such
as an expired validity, a wrong policy OID or a certificate from another CA. They must FAIL.

### C6. Record the authorization evidence

```bash
python3 scripts/policy-admin.py authorize --policy /srv/leaf-checker/policy --id exampleca-tls-server-ov \
  --evidence "Root program inclusion: <programme>, <date>" \
  --evidence "Audit report (e.g. WebTrust for CAs + BR) <reference>, period <dates>" \
  --evidence "CPS v1.0 §7.1 lists exampleca-tls-server-ov" \
  --approver "Example Trust Policy Authority (decision PA-2026-12)"
```

`--approver` also signs off the profile's engine waivers (VERIFICATION_REPORT.md, section 4). Review them first.

### C7. Record the independent profile review

Have someone other than the person who configured the profile compare its rules with your approved certificate
profile specification and CPS. Use the generated `docs/REQUIREMENTS_MATRIX.md` (regenerate it for your policy) and
the C5 results. Then record the review:

```bash
python3 scripts/policy-admin.py verify --policy /srv/leaf-checker/policy --id exampleca-tls-server-ov \
  --review "Profile review PR-2026-12-01 against Example Trust certificate profile spec v1.0"
```

```bash
python3 scripts/policy-admin.py status --policy /srv/leaf-checker/policy
```

```text
profile                    bundle       authorization  implementation  activation
exampleca-tls-server-ov    example-ca   AUTHORIZED     VERIFIED        PRODUCTION
```

### C8. Deploy the policy

Commit the policy change. Then either restart with `LEAF_CHECKER_POLICY_DIR` pointing at it (Compose), or build and
roll out a new policy image (Kubernetes). A running service can also reload without a restart:

```bash
curl -s -X POST -H "Authorization: Bearer $(cat secrets/admin.token)" http://127.0.0.1:8443/v1/admin/policy/reload
```

A rejected policy (HTTP 422) leaves the previous one active. Confirm the new `policyVersion` and `activation:
PRODUCTION` with `GET /v1/profiles`.

### C9. Integrate your signing workflow

```text
CA software                       Leaf Checker                         CA key (HSM)
───────────                       ────────────                         ────────────
1 build TBS ──── POST /v1/lint PRE_SIGN ──▶ checks ── PASS + approval ─▶
2 verify approval (public key, exact TBS, signer, profile) ──────────── refuse unless valid
3 sign TBS ───────────────────────────────────────────────────────────▶ signature
4 POST /v1/lint POST_SIGN (signed artifact + approval) ─▶ PASS ─▶ 5 release / publish
```

1. **PRE_SIGN**: submit the TBS with `signerCertSha256` and `requestApproval: true`.
2. **Verify the approval at the CA**, immediately before signing: use `SigningGuard` (Java, in `reference-ca`), or
   `leaf-checker-cli verify-approval`. Exit `0` = valid; `12` = refuse to sign.
3. **Sign** with your CA key. Each approval may be used once.
4. **POST_SIGN**: submit the signed artifact with the approval token. Release it only on PASS. This proves the
   signature, the issuer path and that the signed bytes are exactly what was approved.

**TLS certificates with Certificate Transparency:**
1. Lint and sign the **precertificate** (steps 1–4).
2. Submit it to the CT logs.
3. Build the final TBS with the SCTs.
4. Lint the final certificate PRE_SIGN with `context.precertificate`. This verifies every SCT signature against the
   pinned log list and checks that the final TBS matches the precertificate.
5. Sign, then POST_SIGN.

Install the browser log list first (RUNBOOK, "CT log list updates"):

```bash
scripts/update-ct-log-list.sh /srv/leaf-checker/policy config/chrome-ct-log-list-pubkey.pem
```

**CRLs**: pass `context.previousCrlNumber` so a decreasing CRL number is caught. **OCSP**: pass
`context.targetCertificate` (the certificate the response is about).

### C10. Ongoing changes

| Change | What to do |
|---|---|
| New issuing CA (key rollover) | Add it to the spec as `INTERMEDIATE`, with `issuanceNotBefore` set to the switch-over date, and set `issuanceNotAfter` on the old CA. During the overlap both are accepted; afterwards only the new one. Rebuild the bundle |
| Root renewal or new cross-certificate | Add the new `ROOT` or `CROSS` certificate (confirm fingerprints as in C1), rebuild |
| New certificate product | New profile (C4), then C5–C8 |
| CPS or profile change | Update the profile (re-create it with `profile --replace`, or edit it), redo C7, deploy |
| New CA/B Forum revision | Update to the Leaf Checker release that encodes it, re-run C5 on your samples, redo C7 |
| CT log list | Weekly: `scripts/update-ct-log-list.sh` |

---

## Part D: Root CA onboarding

Situation: the software is given to the **root CA operator**. A root normally signs very little, and usually offline:

| The root signs… | Profile template | How often |
|---|---|---|
| Subordinate (issuing) CA certificates, including for other organisations | `synthetic-demo-subordinate-ca` | at key ceremonies |
| Cross-certificates (the root signing another CA's key) | `synthetic-demo-subordinate-ca` | at key ceremonies |
| The CRL covering CA certificates (ARL) | `synthetic-demo-ca-crl` | at least every 12 months, and on any revocation |
| Its own self-signed certificate | `synthetic-demo-root-ca` (post-sign check only) | once per root generation |
| OCSP responses for subordinate CA certificates (if it runs OCSP) | `synthetic-demo-ocsp-response` | per response, or pre-signed batches |

### D1. Install on the offline ceremony machine

Follow A3 option 2 (offline images) and A4 (secrets), then start the stack on the air-gapped machine as in A5. Use a
**dedicated approval key for the root environment**; never reuse the issuing CA's.

Before each ceremony, check the machine's clock against a trusted reference and record the offset. Decisions are made
at the service's clock time, so a wrong clock is a wrong decision time.

### D2. Build the root bundle

The root's bundle contains the root itself, authorised for what the root signs:

```json
{
  "id": "example-root",
  "version": "2026.12.0",
  "description": "Example Root CA R1 (offline root): signs subordinate CA certificates and the CA CRL",
  "certificates": [
    {"name": "Example Root CA R1", "file": "root.pem", "role": "ROOT",
     "authorizedProfiles": ["exampleroot-subordinate-ca", "exampleroot-ca-crl"]}
  ]
}
```

```bash
python3 scripts/policy-admin.py bundle --policy /srv/leaf-checker/policy example-root-bundle.json
```

If the root has a delegated OCSP responder, add it with role `OCSP_RESPONDER`.

### D3. Create the root's profiles

```bash
python3 scripts/policy-admin.py profile --policy /srv/leaf-checker/policy --template synthetic-demo-subordinate-ca \
  --id exampleroot-subordinate-ca --bundle example-root --trust-program PUBLIC_WEBPKI \
  --title "Example Root R1: subordinate CA certificates" --hierarchy "Example Root CA R1" --issuer "Example Root CA R1"
```

```bash
python3 scripts/policy-admin.py profile --policy /srv/leaf-checker/policy --template synthetic-demo-ca-crl \
  --id exampleroot-ca-crl --bundle example-root --trust-program PUBLIC_WEBPKI \
  --title "Example Root R1: CA CRL" --hierarchy "Example Root CA R1" --issuer "Example Root CA R1"
```

```bash
python3 scripts/policy-admin.py profile --policy /srv/leaf-checker/policy --template synthetic-demo-root-ca \
  --id exampleroot-root-ca --self-signed --trust-program PUBLIC_WEBPKI \
  --title "Example Root R1: self-signed root certificate" --hierarchy "Example Root CA R1" --issuer self
```

Then do C5–C8 for each: dry run, `authorize` (evidence: root key ceremony records, audits, root-program or regulator
approval) and `verify` (independent review against the root's CP/CPS profiles).

**Before the first production ceremony, check that the subordinate CA profile matches your CPS.** The generic
`subordinate-ca` template checks the RFC 5280 CA rules and the linters' subordinate profile. Your CPS may also
require specific name constraints, EKUs, path length or policy OIDs for each subordinate. Record those in the profile
review (C7), and test them in the dry run.

### D4. Ceremony procedure: signing a subordinate CA certificate

Add these steps to the ceremony script. Record each decision ID and verdict in the ceremony minutes. The commands use
the `leaf_checker_cli` alias (A6b), so the ceremony machine needs no JDK. Run them in the ceremony working directory,
which holds the TBS files and the token file.

1. Receive the subordinate's CSR, and confirm the CSR's key fingerprint with the subordinate over a second channel.
2. Build the subordinate certificate's **TBS** in the root's CA software.
3. Lint it, PRE_SIGN, with the root as signer:

   ```bash
   ROOT=$(openssl x509 -in root.pem -outform der | sha256sum | cut -d' ' -f1)
   ```

   ```bash
   leaf_checker_cli lint --server http://lint:8443 --token-file ca-signing.token \
     --in subca.tbs.der --type CERTIFICATE --phase PRE_SIGN --profile exampleroot-subordinate-ca \
     --signer-sha256 "$ROOT" --request-approval --summary > subca-decision.json
   ```

   Continue only on `PASS signingPermitted=true`.
4. Verify the approval against the exact TBS (`verify-approval`, exit 0). Then sign with the root key in the HSM.
5. Lint the **signed** certificate POST_SIGN, with `--approval-file`. Release it to the subordinate only on PASS.
6. Hand over the subordinate CA certificate **and** the root certificate, with their SHA-256 fingerprints. The
   subordinate then follows Part C.

**CA CRL (ARL):** the same sequence with `--type CRL --profile exampleroot-ca-crl`. Pass `--previous-crl-number` with
the last published CRL number.

**The self-signed root certificate** cannot be approved before signing, because the key is generated at the ceremony.
Lint the signed root certificate POST_SIGN before you distribute it to root programmes, regulators or subordinates:

```bash
leaf_checker_cli lint --server http://lint:8443 --token-file ca-signing.token \
  --in root.der --type CERTIFICATE --phase POST_SIGN --profile exampleroot-root-ca --summary
```

### D5. A root that also runs its own issuing CAs

Use one bundle for the whole hierarchy: the root as `ROOT` (authorised for the root's profiles) and each issuing CA as
`INTERMEDIATE` (authorised for its end-entity profiles). Run the root's profiles on the **offline** installation, and
the issuing CAs' profiles on the **online** installation. Each installation has its own approval key, and its own
tokens and allowed callers.

---

## Part E: Daily use

### E1. REST API

`POST /v1/lint` (OpenAPI: `GET /v1/openapi.yaml`):

```json
{
  "artifact": {"type": "PRECERTIFICATE", "form": "TBS", "encoding": "BASE64_DER", "data": "<base64 of the TBS>"},
  "phase": "PRE_SIGN",
  "profileId": "exampleca-tls-server-ov",
  "signerCertSha256": "<sha256 of the issuing CA certificate DER>",
  "requestApproval": true,
  "context": {"precertificate": {…}, "targetCertificate": {…}, "previousCrlNumber": "41", "approvalToken": "…"}
}
```

| Field | Values |
|---|---|
| `artifact.type` | `CERTIFICATE`, `PRECERTIFICATE`, `CRL`, `OCSP_RESPONSE` |
| `artifact.form` / `phase` | `TBS` with `PRE_SIGN`; `SIGNED` with `POST_SIGN` |
| `artifact.encoding` | `BASE64_DER` or `PEM` |
| `context` | Only the items that apply: the signed precertificate for a final certificate, the target certificate for OCSP, the previous CRL number for a CRL, and the approval token at POST_SIGN |

The response is the decision: `verdict`, `signingPermitted`, `holdReasons`, `approval` (`token`), `findings` (rule ID,
source, message, engine finding code), `checks`, `engines`, `signer`, `profile` and `policyVersion`. An artifact defect
is still HTTP 200, with verdict FAIL. HTTP 4xx means the *request* is wrong.

### E2. CLI

| Task | Command (abbreviated) | Exit codes |
|---|---|---|
| Lint | `leaf-checker-cli lint --server URL --token-file F --in X --type T --phase P --profile ID [--signer-sha256 H] [--request-approval]` | 0 PASS, 10 FAIL, 11 INDETERMINATE |
| Verify an approval at the CA | `leaf-checker-cli verify-approval --approval-file A --public-key approval.pub.pem --tbs X --type T --signer-sha256 H --profile ID` | 0 valid, 12 refuse |
| List profiles / rules | `leaf-checker-cli profiles …` / `rules …` | 0 |

More examples are in [CLI.md](CLI.md).

### E3. Reading a decision

| You see | Meaning | Action |
|---|---|---|
| `PASS`, `signingPermitted: true` | All required checks passed, and an approval was issued | Verify the approval, sign, then POST_SIGN |
| `PASS`, `signingPermitted: false` | Technically fine, but a hold applies (see `holdReasons`) | For example: profile not PRODUCTION, caller lacks APPROVE, approval not requested |
| `FAIL` | A confirmed violation; `findings` lists each one, with its source section | Fix the TBS or your CA template. Never override in production |
| `INDETERMINATE` | Something could not be checked (engine down, missing context, ambiguous issuer) | Signing is held. Fix the cause (`indeterminateReasons`) and retry |

---

## Part F: Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `LINK-ISSUER-AUTHORIZED: NOT_FOUND` | The artifact's issuer name or AKI matches no CA in the bundle (or the artifact was signed by another CA with the same name) | Check the issuer; add the right CA certificate to the bundle (C1–C3) |
| `NOT_AUTHORIZED: CA … is not authorised for profile …` | The profile ID is missing from that CA's `authorizedProfiles` | Add it to the spec and run `bundle --replace` |
| `OUTSIDE_WINDOW` | The CA's issuance window does not include now (rollover) | Use the current issuing CA, or adjust the windows |
| `SIGNER_MISMATCH` | `signerCertSha256` differs from the CA that the artifact names | Send the SHA-256 of the issuing CA certificate DER that will sign |
| `AMBIGUOUS` (INDETERMINATE) | Two CA keys match and the artifact has no AKI | Include the AKI in your TBS |
| `profile activation UNAVAILABLE is not enabled` | The profile is not AUTHORIZED + VERIFIED | C6–C7 |
| `caller lacks APPROVE role` | The token lacks `APPROVE`, or you are using the CLI's `--local` mode | Use the signing system's token against the service |
| `pins bundle digest … but bundle has digest …` at load time | A bundle was edited by hand | Rebuild with `policy-admin.py bundle --replace` (re-pins automatically) |
| `overlay … does not apply to trust program …` | Wrong `--trust-program` for the template | See the template table in Part B |
| Readiness DOWN after a start | The engine is still warming up, or is unreachable | Wait up to a minute; check `docker logs` of the engine |
| `CT-SCT-VERIFIED` fails on real certificates | The demo log list is still installed, or the list is stale | `scripts/update-ct-log-list.sh` (C9) |
| HTTP 401 / 403 / 413 / 429 | Bad token / missing role / body too large / rate limit | Fix the token or roles; CRLs up to 8 MiB are accepted; see `Retry-After` |

---

## Appendix: tested walkthrough

Run on 2026-11-30 against the real lint engine and the production-mode service. The service used a fresh Ed25519
approval key, `NIXI_LINT_ALLOWED_ACTIVATIONS=PRODUCTION` and the customer policy mounted with
`LEAF_CHECKER_POLICY_DIR`. The hierarchy was Example Root CA R1 (P-384, openssl) → Example Issuing CA G1 (P-256).

| Step | Result |
|---|---|
| C3 bundle `example-ca` (root + issuing CA) | Built; chain verified; fingerprints printed |
| C5 dry run, OV precertificate TBS from G1 (profile UNAVAILABLE) | `PASS`, held: `profile activation UNAVAILABLE is not enabled` (native rules and all linters passed) |
| C6–C7 authorize + verify | Activation `PRODUCTION` |
| C9 step 1, PRE_SIGN via the service | `PASS signingPermitted=true`; approval issued |
| C9 step 2, `verify-approval` on the exact TBS / on a 1-byte-tampered TBS | exit 0 / exit 12 (refused) |
| C9 steps 3–4, signed with G1's key, then POST_SIGN with the approval | `PASS`: signature, issuer, PKIX path and approval binding all PASS |
| Negative: same subject name, signed by a rogue CA not in the bundle | `FAIL` `LINK-ISSUER-AUTHORIZED: NOT_FOUND` |
| Negative: profile not listed in the CA's `authorizedProfiles` | `FAIL` `NOT_AUTHORIZED` |
| D2–D3 root bundle `example-root` + 3 root profiles, authorize + verify | Activation `PRODUCTION` |
| D4 subordinate CA certificate TBS signed by the root (also through the `leaf_checker_cli` container alias) | `PASS signingPermitted=true` |
| A6 policy image (`rm -rf` + `COPY`) | Runs as 10001, policy read-only, 57 profiles load |
| D4 root CA CRL (openssl `ca -gencrl`, 180 days) | `PASS signingPermitted=true` |
| D4 self-signed root certificate, POST_SIGN | `PASS` (no approval by design) |
| A3 offline image bundle | About 380 MB (`docker save | gzip`) |
