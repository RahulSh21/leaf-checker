# Pinned versions

| Component | Version | Pin |
|---|---|---|
| JDK (build/runtime) | Java 25 LTS | `eclipse-temurin:25-jdk-noble@sha256:3c35c595580ae3342eb34e5832e8e516ded8e767efa4a5fe61b8644d44847b8e`, `eclipse-temurin:25-jre-noble@sha256:23481dc33a759b79d62814ceb1ec27a0d1a84da9d7aab0609577427176fbb1b7` (local build used OpenJDK 25.0.5.1 from Ubuntu noble-updates) |
| Maven | 3.9.11 | `.mvn/wrapper/maven-wrapper.properties` (wrapper 3.3.4); enforcer requires Java [25,26) and Maven ≥ 3.9.11 |
| Spring Boot | 4.1.2 (2026-10-22) | parent POM; manages Spring Security, Tomcat, Jackson 3, Micrometer, JUnit, AssertJ |
| Bouncy Castle | bcprov/bcpkix 1.86 (2026-09-11) | `bouncycastle.version` (1.87 was 9 days old at build time; evaluate before upgrading) |
| picocli | 4.7.7 | `picocli.version` |
| External lint engine (upstream, see NOTICE) | v1.54.0, commit `d3a1b8a8411982bc8964629f9bc50fd268bfa5f1` | `deploy/lint-engine/Dockerfile` (source build, commit verified). Production: pin the upstream v1.54.0 release image (see NOTICE) by `@sha256:<digest>` via `LINT_ENGINE_IMAGE` |
| Ubuntu base (lint engine image) | 24.04 | `ubuntu:24.04@sha256:9c7f200c07e3d4a03e7249d2c16bf66a51120fb876aa2242cf31451412543289` |
| Go toolchain (lint engine build) | go1.27.4 | `GOTOOLCHAIN` in Dockerfile (security patch release; go.mod requires 1.27) |
| Linters (as reported by lint engine) | linter-a v3.7.3, linter-b v0.13.3, certlint v1.8.6, x509lint 2026-01-09 (103c92f2), ctlint 2026-11-03 (fc47b150), dwklint v2.1.0, rocacheck 2017-10-23 (afe73141), badkeys v0.0.22, ftfy v6.3.1, paranoid 2024-04-12 | pinned by lint engine go.mod at v1.54.0 |
| Poetry (lint engine build) | 2.2.1 + poetry-plugin-bundle 1.7.0 | `deploy/lint-engine/build-linters.sh` |
| GitHub Actions | checkout v7.0.1, setup-java v6.3.0, upload-artifact v7.0.2 | commit SHAs in `.github/workflows/ci.yml` |
| Built images (2026-11-20 re-run) | `leaf-checker/lint-engine:1.54.0` `sha256:fa395804…1f81`; `leaf-checker/service:0.1.0` `sha256:bcafdbcc…` | local image IDs |
