# Release and delivery

How the vendor builds the customer package, what is in it, and how the customer verifies and installs it.

## 1. What the customer receives

| File | Content |
|---|---|
| `leaf-checker-<version>.tar.gz` | The package (about 430 MB) |
| `leaf-checker-<version>.tar.gz.sha256` | Its SHA-256 |
| `leaf-checker-<version>.tar.gz.sig` | Ed25519 signature over the `.sha256` file |
| `leaf-checker-<version>.release-signing.pub.pem` | The vendor's release public key. Send it **once, through a different channel** than the package (e.g. in the signed contract, or by phone-confirmed fingerprint), and reuse it for every release |

Inside the package:

| Path | Content |
|---|---|
| `images/` | `leaf-checker-service-<version>.tar.gz` and `leaf-checker-lint-engine-<engine>.tar.gz` (`docker load`), plus `IMAGES.txt` with the image IDs |
| `sbom/` | CycloneDX 1.6 SBOMs of both images (service: 199 components, lint engine: 236, in 0.1.0) |
| `jars/` | `leaf-checker-cli.jar`, `reference-ca.jar` (both standalone; Java 25) |
| `sdk/java/` | `leaf-checker-client` and `lint-model` jars with poms, the parent pom, and `install-to-maven.sh` |
| `sdk/python/` | `leaf_checker_client.py` and its tests |
| `examples/generic-ca-python/` | Example issuing CA built on the Python SDK, the onboarding check, and the TBS builder |
| `deploy/` | Docker Compose, Kubernetes (`k8s`, `k8s-staging`), policy, monitoring (Prometheus rules, Grafana dashboard), demo keys (SYNTHETIC, demo only) |
| `config/chrome-ct-log-list-pubkey.pem` | Pinned key for the Chrome CT log list |
| `scripts/` | `policy-admin.py`, `update-ct-log-list.sh`, and the acceptance tests: `smoke-test.sh`, `example-ca-test.sh`, `onboarding-test.sh`, `real-ct-test.sh`, `k8s-acceptance-test.sh`, `load-test.py` |
| `docs/` | All guides (see [DOCUMENTATION.md](DOCUMENTATION.md)) |
| `LICENSE`, `NOTICE`, `README.md`, `VERSION`, `COMMIT` | Licence, third-party notices, quick start, version and source commit |
| `SHA256SUMS`, `SHA256SUMS.sig` | Checksums of every file in the package, and their signature |

## 2. Customer: verify and install

```bash
openssl pkeyutl -verify -pubin -inkey leaf-checker-release-signing.pub.pem -rawin \
  -in leaf-checker-0.1.0.tar.gz.sha256 -sigfile leaf-checker-0.1.0.tar.gz.sig
```

```bash
sha256sum -c leaf-checker-0.1.0.tar.gz.sha256
```

```bash
tar xzf leaf-checker-0.1.0.tar.gz && cd leaf-checker-0.1.0
```

```bash
openssl pkeyutl -verify -pubin -inkey ../leaf-checker-release-signing.pub.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
```

```bash
sha256sum --quiet -c SHA256SUMS
```

```bash
for f in images/*.tar.gz; do docker load -i "$f"; done
```

Each `openssl` step prints `Signature Verified Successfully`, and `sha256sum` reports no failures. Any other result:
stop, and contact the vendor. Compare `docker images` with `images/IMAGES.txt`, and record the IDs in your change
record.

Then continue with [INSTALLATION_AND_USAGE.md](INSTALLATION_AND_USAGE.md) from A4 (secrets). First run the
acceptance tests from the package directory:

```bash
SKIP_BUILD=1 KEEP_UP=0 scripts/smoke-test.sh
```

```bash
scripts/example-ca-test.sh
```

```bash
scripts/onboarding-test.sh
```

**Java SDK.** `sdk/java/install-to-maven.sh` installs it into the local Maven repository; use
`mvn deploy:deploy-file` for a repository manager. The SDK's parent pom inherits from `spring-boot-starter-parent`
(for dependency versions), which Maven fetches from your Maven Central mirror. Runtime dependencies: Jackson 3,
Bouncy Castle 1.86, and `lint-model`.

## 3. Vendor: build a release

1. Merge to `main` with CI green: unit, HSM and SDK tests, coverage gate, SpotBugs, smoke, example CA, onboarding
   and VAPT jobs.
2. Tag the commit (`git tag -s v0.1.0`), and build the images and jars from that tag:

   ```bash
   ./mvnw -B -DskipTests package
   ```

   ```bash
   docker build -t leaf-checker/lint-engine:1.54.0 deploy/lint-engine
   ```

   ```bash
   docker build -f deploy/service/Dockerfile -t leaf-checker/service:0.1.0 .
   ```

3. Build the package with the offline release key:

   ```bash
   RELEASE_SIGNING_KEY=/secure/leaf-checker-release.ed25519.pem scripts/build-release.sh
   ```

   Behind a TLS-intercepting proxy, add `SBOM_CA_BUNDLE=<proxy CA PEM>`. Air-gapped, use
   `TRIVY_ARGS="--skip-java-db-update --offline-scan"` with a pre-filled `TRIVY_CACHE`. The script warns if the
   working tree is not clean.
4. Verify the package as a customer would (section 2) on a clean machine.
5. Ship the three files from `dist/`, plus the release notes.

**Release signing key.** Create it once:

```bash
openssl genpkey -algorithm ed25519 -out leaf-checker-release.ed25519.pem
```

Keep it offline (HSM or encrypted media, two-person access). Publish its fingerprint:

```bash
openssl pkey -in leaf-checker-release.ed25519.pem -pubout -outform der | sha256sum
```

Rotating it means re-distributing the public key out of band.

## 4. Tested

On 2026-12-02 the package was built from this branch, and signed with a test
key. It was verified as above in a separate directory: both signatures valid, 197 files OK. From the extracted
package only:

| Test | Result |
|---|---|
| Images loaded | IDs as in `IMAGES.txt` |
| `scripts/smoke-test.sh` | 28 passed, 0 failed |
| `scripts/example-ca-test.sh` | 16/16 with Ed25519 approvals, 16/16 with ES256 approvals |
| Java SDK `install-to-maven.sh`, then a separate consumer project | Built; classpath: `leaf-checker-client`, `lint-model`, Jackson 3.1.7, Bouncy Castle 1.86 |
