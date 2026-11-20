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
(credited in [NOTICE](NOTICE)). The native rules cover RFC 5280,
CA/B Forum TLS, S/MIME and Code Signing BRs, and CT. They also link each artifact to its issuer through an approved,
immutable issuer bundle.

The service is a Spring Boot REST API with a CLI. A reference CA integration verifies the approval at signing time.

> **Status:** the software is built and tested end to end with the real engines, but **no NIXI profile is enabled for
> production**. The CCA source documents and the NIXI CP/CPS and issuer authorizations were not available, so only
> clearly marked SYNTHETIC demo profiles can produce approvals, and only in demo mode. This is not a claim of CA
> compliance. See [docs/VERIFICATION_REPORT.md](docs/VERIFICATION_REPORT.md).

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

Lint one with the CLI. Exit codes: 0 = PASS, 10 = FAIL, 11 = INDETERMINATE.

```bash
NIXI_LINT_TOKEN=$TOKEN java -jar lint-cli/target/lint-cli-0.1.0-all.jar lint --server http://127.0.0.1:8443 \
  --in build/fixtures/tls-precert-valid.tbs.der --type PRECERTIFICATE --phase PRE_SIGN \
  --profile synthetic-demo-tls-server-dv --request-approval --summary
```

Or call the API directly: `POST /v1/lint` (see `lint-service/src/main/resources/openapi.yaml`). Other endpoints:
`GET /v1/profiles`, `GET /v1/rules`, `GET /v1/approval-keys` and `/actuator/health/readiness`.

### Production notes

- Set `NIXI_LINT_ALLOWED_ACTIVATIONS=PRODUCTION`.
- Mount a real Ed25519 approval key (`NIXI_LINT_APPROVAL_KEY_FILE`).
- Pin `LINT_ENGINE_IMAGE` to the upstream digest.
- Never use the synthetic keys in `deploy/demo/keys`.

See [docs/RUNBOOK.md](docs/RUNBOOK.md).

## Project layout

| Path | Contents |
|---|---|
| `lint-model`, `lint-rules`, `lint-linking`, `lint-upstream`, `lint-engine` | parsing, rules, issuer linking, lint engine adapter, decision engine |
| `lint-service`, `lint-cli`, `reference-ca` | REST API, CLI, reference CA integration |
| `lint-testkit`, `fixtures/independent` | synthetic PKI builders, OpenSSL-generated oracle fixtures |
| `deploy/` | Dockerfiles, Compose file, policy (profiles, overlays, issuer bundle), synthetic demo keys |
| `docs/` | software documentation, coverage and requirement matrices, sources, pinned versions, CLI, runbook, verification report |
| `NOTICE` | third-party components used by the lint engine image, with their licences |

## Documentation

Start with **[docs/SOFTWARE_DOCUMENTATION.md](docs/SOFTWARE_DOCUMENTATION.md)**: concepts, architecture diagrams,
request lifecycle, decision and policy models, rules, issuer linking, approvals, API/CLI/configuration reference,
security, observability, testing and how to extend the system.
