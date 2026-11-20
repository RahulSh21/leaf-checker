# syntax=docker/dockerfile:1.7
# Self-hosted pkimetal, built from a pinned upstream source tag on an Ubuntu 24.04 base.
#
# Why not the upstream GHCR image? Upstream publishes ghcr.io/pkimetal/pkimetal:v1.54.0 (Alpine based).
# Production SHOULD pin that image by digest (see docs/PINNED_VERSIONS.md). This file exists so the
# engine can be rebuilt reproducibly from source in restricted networks (no GHCR blob / Alpine CDN
# access). The build steps mirror upstream's Dockerfile at the same tag.
#
# Build:  docker build --network host -t nixi/pkimetal:v1.54.0-src deploy/pkimetal \
#           --build-arg PKIMETAL_REF=v1.54.0 [--secret id=build_ca,src=/path/extra-ca.pem]
ARG UBUNTU_IMAGE=ubuntu:24.04@sha256:9c7f200c07e3d4a03e7249d2c16bf66a51120fb876aa2242cf31451412543289

FROM ${UBUNTU_IMAGE} AS build
ARG PKIMETAL_REF=v1.54.0
ARG PKIMETAL_COMMIT=d3a1b8a8411982bc8964629f9bc50fd268bfa5f1
ARG GO_TOOLCHAIN=go1.27.3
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
RUN git clone https://github.com/pkimetal/pkimetal.git /app && git checkout ${PKIMETAL_REF} && \
    test "$(git rev-parse HEAD)" = "${PKIMETAL_COMMIT}"
COPY build-linters.sh /usr/local/bin/build-linters.sh
RUN BADKEYS_UPDATE_BL=${BADKEYS_UPDATE_BL} bash /usr/local/bin/build-linters.sh

FROM ${UBUNTU_IMAGE} AS runtime
ARG HTTPS_PROXY
ARG https_proxy
ENV DEBIAN_FRONTEND=noninteractive
RUN --mount=type=secret,id=build_ca,required=false \
    if [ -s /run/secrets/build_ca ]; then mkdir -p /usr/local/share/ca-certificates && cp /run/secrets/build_ca /usr/local/share/ca-certificates/build-ca.crt; fi; \
    apt-get update && apt-get install -y --no-install-recommends ca-certificates && update-ca-certificates && \
    apt-get install -y --no-install-recommends libgmp10 libmpfr6 libmpc3 libfplll8t64 openssl ruby python3 curl && \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt gem install --no-document base64:0.2.0 public_suffix:6.0.2 simpleidn:0.2.3 && \
    rm -f /usr/local/share/ca-certificates/build-ca.crt && update-ca-certificates --fresh && \
    rm -rf /var/lib/apt/lists/* && \
    useradd -u 1001 -m -d /usr/local/pkimetal pkimetal && chgrp -R 0 /usr/local/pkimetal && chmod -R g=u /usr/local/pkimetal
ENV HOME=/usr/local/pkimetal HTTPS_PROXY= https_proxy=
WORKDIR /app
COPY --from=build /root/.cache/badkeys /usr/local/pkimetal/.cache/badkeys
COPY --from=build /usr/local/pkimetal /usr/local/pkimetal
COPY --from=build /app/pkimetal /app/finding_metadata.csv.* /app/
USER 1001
EXPOSE 8080 8081
HEALTHCHECK --interval=10s --timeout=3s --retries=30 CMD curl -fsS http://127.0.0.1:8081/readyz || exit 1
CMD ["/app/pkimetal"]
