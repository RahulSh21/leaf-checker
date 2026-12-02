# Leaf Checker — PKI lint platform for NIXI CA / Bharat Trust

## Brief intro

Leaf Checker checks certificates, precertificates, CRLs and OCSP responses **before** a CA signs them (pre-sign) and
**before** it releases or publishes them (post-sign). It returns one of three decisions:

- **PASS**: every required check completed and passed. The service issues a short-lived signed approval bound to the
  exact to-be-signed bytes, signer, profile and phase.
- **FAIL**: a confirmed blocking violation. Signing is held.
- **INDETERMINATE**: no violation is known, but a required check could not complete (engine down, missing context,
  ambiguous issuer). Signing is held.

It combines Java-native rules with a pinned, self-hosted external lint engine that runs several open-source linters
(credited in [NOTICE](NOTICE)). Both must agree before signing is permitted. It also links each artifact to its
issuer through an approved, immutable issuer bundle.

**What it checks**

| Area | Coverage |
|---|---|
| TLS server certificates and precertificates | DV, OV, IV and **EV**: CA/B TLS BRs 2.3.1, including the 200/100/47-day validity schedule, the subject tables and encodings, and EV Guidelines 2.0.4 |
| Certificate Transparency | SCT **signatures verified** against a pinned log list; Chrome CT policy (2/3 SCTs, operator diversity, log states, retirement); precertificate ↔ final certificate match |
| Code signing | non-EV and **EV code signing**, timestamp authorities (CSBR 3.11.0: RSA ≥ 3072, 460 days, reserved OIDs) |
| S/MIME | mailbox, organization, sponsor and individual validated × Legacy, Multipurpose and Strict (SBR 1.0.17), including the Legacy prohibition from 2025-07-15 |
| Signatures | ECDSA, RSA PKCS#1 v1.5 and **RSASSA-PSS** (exact BR encodings, verified signatures) |
| Precertificate Signing CAs | RFC 6962 §3.1 linking; BR 7.1.2.4 retirement from 2026-03-15 enforced |
| Supporting artefacts | CRLs (subscriber and CA), OCSP responses and responder certificates, TLS client, subordinate and root CAs |

DSC and eSign certificates are out of scope.

The service is a Spring Boot REST API with a CLI. A reference CA integration verifies the approval at signing time.

> **Status:** the software is built and tested end to end with the real engines, but **no NIXI profile is enabled for
> production**. The NIXI CP/CPS, profile specifications and issuer authorizations were not available, so only
> clearly marked SYNTHETIC demo profiles can produce approvals, and only in demo mode. This is not a claim of CA
> compliance. See [docs/VERIFICATION_REPORT.md](docs/VERIFICATION_REPORT.md).

> **Installing for real?** Follow **[docs/INSTALLATION_AND_USAGE.md](docs/INSTALLATION_AND_USAGE.md)**: install
> (online, offline or Kubernetes), onboard your CA hierarchy as a **subordinate (issuing) CA** or as the **root CA**
> itself, integrate the signing workflow, and troubleshoot. The quick start below runs the synthetic demo only.

## Before you sell Leaf Checker, these are the open items:

The software, SDKs, guides and signed release package are complete and tested (see
[docs/DOCUMENTATION.md](docs/DOCUMENTATION.md) and [docs/RELEASE_AND_DELIVERY.md](docs/RELEASE_AND_DELIVERY.md)).
What is left needs people, money or third-party systems that the build environment does not have:

| # | Item | Why it matters | How to close it |
|---|---|---|---|
| 1 | **Complete the licence** | `LICENSE` is a commercial licence template with placeholders | Fill in `[LICENSOR LEGAL NAME]`, `[ADDRESS]`, `[CITY]`, `[CONTACT E-MAIL]` and the optional territory (section 11.1), have a lawyer review it, and prepare an Order Form template (scope, term, fees, support). See [docs/LICENSING.md](docs/LICENSING.md) |
| 2 | **Independent security audit** | The VAPT in [docs/VAPT_REPORT.md](docs/VAPT_REPORT.md) is a self-assessment | Commission an independent (e.g. CERT-In empanelled) auditor before a CA uses Leaf Checker in production; give them the VAPT report and `scripts/vapt/run-all.sh` |
| 3 | **GitHub CI** | Since 2026-11-29 every run has been refused before starting: *"recent account payments have failed or your spending limit needs to be increased"* | Fix the payment method or spending limit under GitHub **Settings → Billing and plans**, then run the workflow on this branch. Every job was reproduced locally and passes |
| 4 | **Release signing key** | Packages must be signed with the vendor's own key, not the test key used here | Create the Ed25519 key offline, publish its fingerprint, sign each release ([docs/RELEASE_AND_DELIVERY.md](docs/RELEASE_AND_DELIVERY.md) §3) |
| 5 | **Pilot with a real CA product and a real HSM** | Integration was proven with the reference CA (Java), an example CA (Python) and SoftHSM; the EJBCA / AD CS / step-ca / Vault patterns and vendor HSMs are documented but not tested | Run a pilot with the first customer's CA software and HSM in staging: [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md) §7, [docs/HSM.md](docs/HSM.md) |
| 6 | **Staging trial on a real Kubernetes cluster** | The manifests pass the IaC scan, but have not run on a real cluster | [docs/KUBERNETES_DEPLOYMENT_AND_TESTING.md](docs/KUBERNETES_DEPLOYMENT_AND_TESTING.md): staging overlay, `scripts/k8s-acceptance-test.sh --staging`, 24-hour soak |
| 7 | **Protect `main`** | Work was pushed straight to `main` | Enable branch protection (pull request + passing CI) once CI runs again; needs GitHub Pro for a private repository |

Per customer, at installation (not product gaps):

- Onboard their CA hierarchy and record their evidence (`scripts/policy-admin.py`; rehearse with
  `scripts/onboarding-test.sh`).
- Install the real CT log list after confirming the pinned key's fingerprint, and schedule the weekly update
  ([docs/CT_LOG_LIST.md](docs/CT_LOG_LIST.md)).
- Put the approval key in their HSM ([docs/HSM.md](docs/HSM.md)).
- Ship the audit log to write-once storage or a SIEM.

## What you need

| Requirement | Version | Used for |
|---|---|---|
| Docker + Docker Compose v2 | Docker 24+ | running the lint engine and the service (required) |
| JDK | **Java 25** | building and running from source (Maven comes with `./mvnw`) |
| `curl`, `python3`, `openssl`, `sha256sum` | any recent | the smoke test script |
| Internet access during the first build | – | Maven Central, Go/PyPI/RubyGems (lint engine build), Docker Hub |

At least 4 GB RAM and 2 CPUs are recommended; the lint engine runs several linters.

## How to run

### 1. Everything at once (recommended)

```bash
git clone https://github.com/RahulSh21/leaf-checker.git
```

```bash
cd leaf-checker
```

```bash
scripts/smoke-test.sh
```

This builds both images and starts the lint engine and the lint service. It then demonstrates PASS, FAIL and INDETERMINATE
through the API and runs the reference-CA issuance flow. It also simulates a lint-engine outage. The results are in
`build/smoke/smoke-report.json`. The services keep running on `http://127.0.0.1:8443`; to tear them down afterwards,
run `KEEP_UP=0 scripts/smoke-test.sh`.

The first run takes a while because the lint engine is built from source.

### 2. Build and test from source

```bash
./mvnw verify
```

To also run the real-engine tests, start the lint engine first:

```bash
docker build -t leaf-checker/lint-engine:1.54.0 deploy/lint-engine
```

```bash
docker run -d --name lint-engine -p 127.0.0.1:18080:8080 -p 127.0.0.1:18081:8081 leaf-checker/lint-engine:1.54.0
```

```bash
./mvnw verify -Dengine.url=http://127.0.0.1:18080
```

### 3. Run the service with Docker Compose

The service needs client tokens. It stores only their SHA-256 hashes:

```bash
TOKEN=$(openssl rand -hex 24); echo "your token: $TOKEN"
```

```bash
export NIXI_LINT_CLIENTS_JSON="{\"nixi\":{\"lint\":{\"clients\":[{\"id\":\"ca\",\"tokenSha256\":\"$(printf %s "$TOKEN" | sha256sum | cut -d' ' -f1)\",\"roles\":[\"LINT\",\"APPROVE\"]}]}}}"
```

```bash
docker compose -f deploy/docker-compose.yml up -d --wait
```

```bash
curl -s http://127.0.0.1:8443/actuator/health/readiness
```

### 4. Lint an artifact

Generate synthetic sample artifacts:

```bash
java -jar reference-ca/target/reference-ca-0.1.0-all.jar gen-fixtures --keys deploy/demo/keys --out build/fixtures
```

This writes valid and invalid TLS samples, plus `build/fixtures/by-profile/`: one valid sample for every certificate
profile (TLS DV/OV/IV/EV, RSASSA-PSS, code signing OV/EV, TSA, and all 12 S/MIME types). Lint one with the CLI.
Exit codes: 0 = PASS, 10 = FAIL, 11 = INDETERMINATE.

```bash
NIXI_LINT_TOKEN=$TOKEN java -jar lint-cli/target/lint-cli-0.1.0-all.jar lint --server http://127.0.0.1:8443 \
  --in build/fixtures/tls-precert-valid.tbs.der --type PRECERTIFICATE --phase PRE_SIGN \
  --profile synthetic-demo-tls-server-dv --request-approval --summary
```

Or call the API directly: `POST /v1/lint` (see `lint-service/src/main/resources/openapi.yaml`). Other endpoints:
`GET /v1/profiles`, `GET /v1/rules`, `GET /v1/approval-keys` and `/actuator/health/readiness`.

### 5. Kubernetes

Create the three secrets listed in `deploy/k8s/lint-service.yaml`, then run:

```bash
kubectl apply -k deploy/k8s
```

The manifests use the restricted Pod Security Standard, default-deny network policies (the engine has no egress)
and mTLS. See [docs/RUNBOOK.md](docs/RUNBOOK.md).

### Production notes

- Set `NIXI_LINT_ALLOWED_ACTIVATIONS=PRODUCTION`.
- Keep the approval key in an HSM (PKCS#11, ES256 or RS256): see [docs/HSM.md](docs/HSM.md). A file key
  (`NIXI_LINT_APPROVAL_KEY_FILE`) is for evaluation only.
- If your CA signs on more than one node, use the shared approval replay store: see
  [docs/APPROVAL_REPLAY_STORE.md](docs/APPROVAL_REPLAY_STORE.md).
- Connect your CA with the Java or Python SDK: see [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md).
- Enable TLS and mTLS (`SPRING_PROFILES_ACTIVE=tls`), or terminate TLS at your ingress.
- Install the real Chrome CT log list with `scripts/update-ct-log-list.sh`, and update it weekly.
- Push both images to your own registry and pin them by digest.
- Never use the synthetic keys in `deploy/demo/keys`.

See [docs/RUNBOOK.md](docs/RUNBOOK.md) for capacity (about 18 artifacts/s per 4 vCPU of engine), tuning,
key rotation and rollback.

## Quality and security evidence

| Check | Command | Latest result |
|---|---|---|
| Tests, with the real engine | `./mvnw verify -Dengine.url=…` | 1,018 passed, 0 failed, 0 skipped |
| Coverage gate | `python3 scripts/coverage-gate.py` | 84.0% lines / 74.6% branches |
| Static security analysis | `./mvnw -Psecurity verify -DskipTests` | 0 findings |
| Fuzzing | `JAZZER_FUZZ=1 ./mvnw test -pl lint-engine -Dtest=DecisionEngineFuzzTest` | 5 defects found and fixed, then clean |
| Image, IaC and secret scan; DAST; attack suite | `scripts/vapt/run-all.sh` | 0 fixable critical/high; ZAP 0 FAIL; 59/59 attacks as expected |
| End-to-end | `scripts/smoke-test.sh` | 28/28 |

See [docs/VAPT_REPORT.md](docs/VAPT_REPORT.md). It is a self-assessment, **not** a CERT-In empanelled audit;
commission one before production use by a licensed CA.

## Project layout

| Path | Contents |
|---|---|
| `lint-model`, `lint-rules`, `lint-linking`, `lint-upstream`, `lint-engine` | parsing, rules, issuer linking, lint engine adapter, decision engine |
| `lint-service`, `lint-cli`, `reference-ca` | REST API, CLI, reference CA integration |
| `lint-testkit`, `fixtures/independent` | synthetic PKI builders, OpenSSL-generated oracle fixtures |
| `deploy/` | Dockerfiles, Compose file, policy (profiles, overlays, issuer bundle), synthetic demo keys |
| `docs/` | software documentation, coverage and requirement matrices, sources, pinned versions, CLI, runbook, verification report, VAPT report and evidence, licensing |
| `scripts/` | `policy-admin.py` (issuer bundles and profiles for your CA), smoke test, policy generator, matrices, coverage gate, CT log list updater, load test, `vapt/` attack suite and runner |
| `deploy/k8s/` | Kubernetes manifests (kustomize) |
| `LICENSE` | commercial licence for Leaf Checker (third-party components keep their own licences) |
| `NOTICE` | third-party components used by the lint engine image, with their licences |

## Documentation

Start with **[docs/SOFTWARE_DOCUMENTATION.md](docs/SOFTWARE_DOCUMENTATION.md)**: concepts, architecture diagrams,
request lifecycle, decision and policy models, rules, issuer linking, approvals, API/CLI/configuration reference,
security, observability, testing and how to extend the system.

Leaf Checker is commercial software: see **[LICENSE](LICENSE)**. Before selling or redistributing, read
**[docs/LICENSING.md](docs/LICENSING.md)**. The lint engine image contains
GPL-3.0 components, and that document explains the obligations and the distribution options.
