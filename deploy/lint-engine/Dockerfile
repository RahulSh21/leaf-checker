# Leaf Checker external lint engine, built from a pinned upstream source tag (v1.54.0) on Ubuntu 24.04.
# The upstream project and the linters it bundles are credited in /NOTICE (their licences require it).
#
# Production SHOULD use the upstream release image pinned by digest (see docs/PINNED_VERSIONS.md). This file
# exists so the engine can be rebuilt reproducibly from source in restricted networks. The build steps mirror the
# upstream Dockerfile at the same tag; upstream Go module paths below cannot be renamed.
#
# Build:  docker build -t leaf-checker/lint-engine:1.54.0 deploy/lint-engine \
#           [--build-arg ENGINE_REF=v1.54.0] [--secret id=build_ca,src=/path/extra-ca.pem]
ARG UBUNTU_IMAGE=ubuntu:24.04@sha256:9c7f200c07e3d4a03e7249d2c16bf66a51120fb876aa2242cf31451412543289

FROM ${UBUNTU_IMAGE} AS build
ARG ENGINE_REF=v1.54.0
ARG ENGINE_COMMIT=d3a1b8a8411982bc8964629f9bc50fd268bfa5f1
ARG GO_TOOLCHAIN=go1.27.4
# 1 = download the badkeys blocklist at build time (upstream behaviour). 0 only for restricted build networks.
ARG BADKEYS_UPDATE_BL=1
ARG HTTPS_PROXY
ARG https_proxy
ENV DEBIAN_FRONTEND=noninteractive
# Optional extra CA (e.g. a corporate egress proxy). Only present in the discarded build stage.
RUN --mount=type=secret,id=build_ca,required=false \
    if [ -s /run/secrets/build_ca ]; then mkdir -p /usr/local/share/ca-certificates && cp /run/secrets/build_ca /usr/local/share/ca-certificates/build-ca.crt; fi; \
    apt-get update && apt-get install -y --no-install-recommends ca-certificates && update-ca-certificates && \
    apt-get install -y --no-install-recommends \
      binutils g++ gcc git make pkg-config curl golang-go \
      libgmp-dev libmpfr-dev libmpc-dev python3-dev python3-venv python-is-python3 pipx \
      ruby ruby-dev libfplll-dev protobuf-compiler libssl-dev rustc cargo && \
    rm -rf /var/lib/apt/lists/*
ENV PATH="/root/.local/bin:/root/go/bin:${PATH}" GOTOOLCHAIN=${GO_TOOLCHAIN} \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    PIP_CERT=/etc/ssl/certs/ca-certificates.crt
WORKDIR /app
RUN git clone https://github.com/pkimetal/pkimetal.git /app && git checkout ${ENGINE_REF} && \
    test "$(git rev-parse HEAD)" = "${ENGINE_COMMIT}"
COPY build-linters.sh /usr/local/bin/build-linters.sh
RUN BADKEYS_UPDATE_BL=${BADKEYS_UPDATE_BL} bash /usr/local/bin/build-linters.sh

FROM ${UBUNTU_IMAGE} AS runtime
ARG HTTPS_PROXY
ARG https_proxy
ENV DEBIAN_FRONTEND=noninteractive
RUN --mount=type=secret,id=build_ca,required=false \
    if [ -s /run/secrets/build_ca ]; then mkdir -p /usr/local/share/ca-certificates && cp /run/secrets/build_ca /usr/local/share/ca-certificates/build-ca.crt; fi; \
    apt-get update && apt-get install -y --no-install-recommends ca-certificates && update-ca-certificates && \
    apt-get install -y --no-install-recommends libgmp10 libmpfr6 libmpc3 libfplll8t64 openssl ruby python3 curl && apt-get -y upgrade && \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt gem install --no-document base64:0.2.0 public_suffix:6.0.2 simpleidn:0.2.3 && \
    rm -f /usr/local/share/ca-certificates/build-ca.crt && update-ca-certificates --fresh && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd -g 10002 lintengine && useradd -u 10002 -g 10002 -m -d /usr/local/lint-engine -s /usr/sbin/nologin lintengine && chgrp -R 0 /usr/local/lint-engine && chmod -R g=u /usr/local/lint-engine
ENV HOME=/usr/local/lint-engine HTTPS_PROXY= https_proxy=
WORKDIR /app
COPY --from=build /root/.cache/badkeys /usr/local/lint-engine/.cache/badkeys
COPY --from=build /usr/local/lint-engine /usr/local/lint-engine
COPY --from=build /app/lint-engine /app/finding_metadata.csv.* /app/
COPY entrypoint.sh /app/entrypoint.sh
USER 10002:10002
EXPOSE 8080 8081
HEALTHCHECK --interval=10s --timeout=3s --retries=30 CMD curl -fsS http://127.0.0.1:8081/readyz || exit 1
ENTRYPOINT ["/app/entrypoint.sh"]
