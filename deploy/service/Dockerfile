# NIXI PKI Lint service image. Build context: repository root.
#   docker build -f deploy/service/Dockerfile -t leaf-checker/service:0.1.0 .
ARG JDK_IMAGE=eclipse-temurin:25-jdk-noble@sha256:3c35c595580ae3342eb34e5832e8e516ded8e767efa4a5fe61b8644d44847b8e
ARG JRE_IMAGE=eclipse-temurin:25-jre-noble@sha256:23481dc33a759b79d62814ceb1ec27a0d1a84da9d7aab0609577427176fbb1b7

FROM ${JDK_IMAGE} AS build
ARG HTTPS_PROXY
ARG https_proxy
# Extra Maven arguments for the build stage, e.g. "-U" to retry downloads that failed earlier.
ARG MVN_EXTRA=""
WORKDIR /src
COPY .mvn .mvn
COPY mvnw pom.xml ./
COPY lint-model lint-model
COPY lint-testkit lint-testkit
COPY lint-rules lint-rules
COPY lint-linking lint-linking
COPY lint-upstream lint-upstream
COPY leaf-checker-client leaf-checker-client
COPY lint-engine lint-engine
COPY lint-service lint-service
COPY lint-cli lint-cli
COPY reference-ca reference-ca
COPY coverage-report coverage-report
COPY config config
# Optional extra CA bundle (PEM, one or more certificates) for a TLS-intercepting build proxy (build stage only; never copied to the runtime image).
RUN --mount=type=secret,id=build_ca,required=false --mount=type=cache,id=leaf-checker-m2,target=/root/.m2 \
    set -e; JOPTS=""; \
    if [ -s /run/secrets/build_ca ]; then \
      mkdir -p /tmp/ca && csplit -s -z -f /tmp/ca/c- /run/secrets/build_ca '/-----BEGIN CERTIFICATE-----/' '{*}' && \
      for c in /tmp/ca/c-*; do keytool -importcert -noprompt -cacerts -alias "build-$(basename $c)" -file "$c" -storepass changeit >/dev/null 2>&1 || true; done; fi; \
    if [ -n "$HTTPS_PROXY" ]; then h=${HTTPS_PROXY#*://}; h=${h%/}; JOPTS="-Dhttps.proxyHost=${h%:*} -Dhttps.proxyPort=${h##*:}"; fi; \
    export JAVA_TOOL_OPTIONS="$JOPTS" MAVEN_OPTS="$JOPTS"; \
    for i in 1 2 3 4 5; do ./mvnw -B -q -v >/dev/null && break; [ "$i" = 5 ] && exit 1; echo "Maven download failed, retry $i" >&2; sleep $((10 * i)); done; \
    ./mvnw -B -q -ntp $MVN_EXTRA -DskipTests -pl lint-service,lint-cli,reference-ca -am package; \
    cp lint-service/target/leaf-checker-service.jar /src/app.jar && \
    cp lint-cli/target/lint-cli-0.1.0-all.jar /src/leaf-checker-cli.jar && cp reference-ca/target/reference-ca-0.1.0-all.jar /src/reference-ca.jar

FROM ${JRE_IMAGE}
# Ubuntu security updates on top of the pinned base, then a dedicated non-root user
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade && rm -rf /var/lib/apt/lists/* && \
    groupadd --system --gid 10001 leafchecker && useradd --system --uid 10001 --gid leafchecker --home /app --shell /usr/sbin/nologin leafchecker && \
    mkdir -p /audit && chown 10001:10001 /audit && chmod 0750 /audit
WORKDIR /app
COPY --from=build /src/app.jar /app/app.jar
# CLI and reference CA (used by the 'tools' compose service and the smoke test; not started by default)
COPY --from=build /src/leaf-checker-cli.jar /src/reference-ca.jar /app/tools/
COPY deploy/policy /app/policy
ENV NIXI_LINT_POLICY_DIR=/app/policy \
    JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75 -XX:+ExitOnOutOfMemoryError -Djava.security.egd=file:/dev/urandom"
USER 10001:10001
EXPOSE 8443
HEALTHCHECK --interval=5s --timeout=3s --retries=40 CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8443 && printf 'GET /actuator/health/readiness HTTP/1.0\\r\\n\\r\\n' >&3 && grep -q '\"status\":\"UP\"' <&3"]
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
