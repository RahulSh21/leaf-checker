#!/usr/bin/env bash
# Builds the customer delivery package: dist/leaf-checker-<version>.tar.gz plus its SHA-256 and detached signature.
#
#   RELEASE_SIGNING_KEY=/secure/release-ed25519.key.pem scripts/build-release.sh
#
# Contents (see docs/RELEASE_AND_DELIVERY.md): container images (docker save), jars (CLI, reference CA, Java SDK with
# poms), Python SDK, examples, deployment files (Compose, Kubernetes, policy, monitoring), scripts, all guides,
# LICENSE/NOTICE, CycloneDX SBOMs for both images, SHA256SUMS and an Ed25519 signature over SHA256SUMS.
#
# Prerequisites: the images leaf-checker/service:<version> and leaf-checker/lint-engine:<engine> are built and
# tested (CI, or scripts/smoke-test.sh), and `./mvnw -DskipTests package` has produced the jars. The release signing
# key is the vendor's; keep it offline. Without RELEASE_SIGNING_KEY the package is built unsigned (with a warning).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VERSION=$(python3 -I -c 'import re,sys; s=open(sys.argv[1]).read(); s=re.sub(r"<parent>.*?</parent>", "", s, flags=re.S); print(re.search(r"<version>([^<]+)</version>", s).group(1))' pom.xml)
ENGINE_TAG=${LINT_ENGINE_TAG:-1.54.0}
SERVICE_IMAGE=${LINT_IMAGE:-leaf-checker/service:$VERSION}
ENGINE_IMAGE=${LINT_ENGINE_IMAGE:-leaf-checker/lint-engine:$ENGINE_TAG}
TRIVY_IMAGE=${TRIVY_IMAGE:-aquasec/trivy:0.69.1}
NAME="leaf-checker-$VERSION"
OUT="$ROOT/dist"
D="$OUT/$NAME"

for img in "$SERVICE_IMAGE" "$ENGINE_IMAGE"; do
  docker image inspect "$img" >/dev/null 2>&1 || { echo "image $img not found: build and test it first" >&2; exit 2; }
done
for j in lint-cli/target/lint-cli-$VERSION-all.jar reference-ca/target/reference-ca-$VERSION-all.jar \
         leaf-checker-client/target/leaf-checker-client-$VERSION.jar lint-model/target/lint-model-$VERSION.jar; do
  [ -f "$j" ] || { echo "$j missing: run ./mvnw -DskipTests package" >&2; exit 2; }
done
if [ -n "$(git status --porcelain 2>/dev/null)" ]; then
  echo "WARNING: the working tree has uncommitted changes; the package will not match a commit" >&2
fi

rm -rf "$D" "$OUT/$NAME.tar.gz" "$OUT/$NAME.tar.gz.sha256" "$OUT/$NAME.tar.gz.sig"
mkdir -p "$D"/{images,jars,sdk/java,sdk/python,sbom}

echo "== images"
docker save "$SERVICE_IMAGE" | gzip -6 > "$D/images/leaf-checker-service-$VERSION.tar.gz"
docker save "$ENGINE_IMAGE" | gzip -6 > "$D/images/leaf-checker-lint-engine-$ENGINE_TAG.tar.gz"
{
  echo "service      $SERVICE_IMAGE  $(docker image inspect -f '{{.Id}}' "$SERVICE_IMAGE")"
  echo "lint-engine  $ENGINE_IMAGE  $(docker image inspect -f '{{.Id}}' "$ENGINE_IMAGE")"
} > "$D/images/IMAGES.txt"

echo "== SBOMs (CycloneDX)"
# Trivy downloads its Java DB to identify jars. Behind a TLS-intercepting proxy set SBOM_CA_BUNDLE (PEM); offline,
# set TRIVY_ARGS="--skip-java-db-update --offline-scan" with a pre-filled TRIVY_CACHE.
TRIVY_CACHE=${TRIVY_CACHE:-$ROOT/build/trivy-cache}
mkdir -p "$TRIVY_CACHE"
TRIVY_DOCKER=(--rm -v /var/run/docker.sock:/var/run/docker.sock:ro -v "$D/sbom:/out" -v "$TRIVY_CACHE:/root/.cache/trivy")
if [ -n "${SBOM_CA_BUNDLE:-}" ]; then TRIVY_DOCKER+=(-v "$SBOM_CA_BUNDLE:/etc/ssl/certs/extra-ca.pem:ro" -e SSL_CERT_FILE=/etc/ssl/certs/extra-ca.pem); fi
if [ -n "${HTTPS_PROXY:-}" ]; then TRIVY_DOCKER+=(--network host -e "HTTPS_PROXY=$HTTPS_PROXY"); fi
for pair in "service:$SERVICE_IMAGE" "lint-engine:$ENGINE_IMAGE"; do
  n=${pair%%:*}; img=${pair#*:}
  # shellcheck disable=SC2086
  docker run "${TRIVY_DOCKER[@]}" "$TRIVY_IMAGE" image --quiet --format cyclonedx --output "/out/$n.cdx.json" ${TRIVY_ARGS:-} "$img"
done

echo "== jars and SDKs"
cp lint-cli/target/lint-cli-$VERSION-all.jar "$D/jars/leaf-checker-cli.jar"
cp reference-ca/target/reference-ca-$VERSION-all.jar "$D/jars/reference-ca.jar"
cp leaf-checker-client/target/leaf-checker-client-$VERSION.jar leaf-checker-client/pom.xml "$D/sdk/java/"
mv "$D/sdk/java/pom.xml" "$D/sdk/java/leaf-checker-client-$VERSION.pom"
cp lint-model/target/lint-model-$VERSION.jar "$D/sdk/java/"
cp lint-model/pom.xml "$D/sdk/java/lint-model-$VERSION.pom"
cp pom.xml "$D/sdk/java/leaf-checker-parent-$VERSION.pom"
cat > "$D/sdk/java/install-to-maven.sh" <<EOF
#!/usr/bin/env bash
# Installs the Java SDK into the local Maven repository (or adapt for your repository manager: mvn deploy:deploy-file).
set -euo pipefail
cd "\$(dirname "\$0")"
mvn -q install:install-file -Dfile=leaf-checker-parent-$VERSION.pom -DpomFile=leaf-checker-parent-$VERSION.pom -Dpackaging=pom
mvn -q install:install-file -Dfile=lint-model-$VERSION.jar -DpomFile=lint-model-$VERSION.pom
mvn -q install:install-file -Dfile=leaf-checker-client-$VERSION.jar -DpomFile=leaf-checker-client-$VERSION.pom
echo "installed nixi.leafchecker:leaf-checker-client:$VERSION"
EOF
chmod +x "$D/sdk/java/install-to-maven.sh"
cp sdk/python/leaf_checker_client.py sdk/python/test_leaf_checker_client.py "$D/sdk/python/"
mkdir -p "$D/examples" && cp -r examples/generic-ca-python "$D/examples/"
find "$D/examples" -name __pycache__ -prune -exec rm -r {} +

echo "== deployment files, scripts, docs"
cp -r deploy "$D/deploy"
mkdir -p "$D/config" && cp config/chrome-ct-log-list-pubkey.pem "$D/config/"
mkdir -p "$D/scripts"
for s in policy-admin.py update-ct-log-list.sh smoke-test.sh example-ca-test.sh onboarding-test.sh real-ct-test.sh \
         k8s-acceptance-test.sh load-test.py demo-env.sh; do
  [ -f "scripts/$s" ] && cp "scripts/$s" "$D/scripts/"
done
cp -r docs "$D/docs"
cp README.md LICENSE NOTICE "$D/"
git rev-parse HEAD > "$D/COMMIT" 2>/dev/null || echo unknown > "$D/COMMIT"
echo "$VERSION" > "$D/VERSION"

echo "== checksums and signature"
(cd "$D" && find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.sig -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
if [ -n "${RELEASE_SIGNING_KEY:-}" ]; then
  openssl pkeyutl -sign -inkey "$RELEASE_SIGNING_KEY" -rawin -in "$D/SHA256SUMS" -out "$D/SHA256SUMS.sig"
  openssl pkey -in "$RELEASE_SIGNING_KEY" -pubout -out "$OUT/$NAME.release-signing.pub.pem"
  echo "signed with $(openssl pkey -in "$RELEASE_SIGNING_KEY" -pubout -outform der | sha256sum | cut -c1-16)…"
else
  echo "WARNING: RELEASE_SIGNING_KEY not set; the package is NOT signed" >&2
fi
tar -C "$OUT" -czf "$OUT/$NAME.tar.gz" "$NAME"
(cd "$OUT" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
if [ -n "${RELEASE_SIGNING_KEY:-}" ]; then
  openssl pkeyutl -sign -inkey "$RELEASE_SIGNING_KEY" -rawin -in "$OUT/$NAME.tar.gz.sha256" -out "$OUT/$NAME.tar.gz.sig"
fi
ls -la "$OUT/$NAME".tar.gz* "$OUT/$NAME".release-signing.pub.pem 2>/dev/null || true
echo "package: $OUT/$NAME.tar.gz ($(du -h "$OUT/$NAME.tar.gz" | cut -f1)); verify with docs/RELEASE_AND_DELIVERY.md"
