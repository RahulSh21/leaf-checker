# Licensing and redistribution guide

> This is an engineering summary to help plan a commercial distribution. It is **not legal advice**. Have counsel
> review it, and the upstream licence texts, before you sell or ship anything.

## 1. What is in a Leaf Checker delivery

| Part | What it is | Licence situation |
|---|---|---|
| **Leaf Checker Java code** (`lint-*`, `reference-ca`, scripts, policy, docs) | The code in this repository | Proprietary: the commercial licence in [`/LICENSE`](../LICENSE) (`LicenseRef-LeafChecker-Commercial`). Fill in the bracketed placeholders (licensor name, address, city, contact) and have counsel review it before first use. Commercial terms per customer go in the Order Form. |
| **Java runtime dependencies** (in `leaf-checker-service.jar`) | Spring Boot / Spring Framework, Jackson, Tomcat (embedded), Bouncy Castle, picocli, Micrometer and transitive dependencies | Permissive: Apache-2.0, plus the Bouncy Castle licence (MIT-style). Keep their notices. The exact list, with licences, is in the CycloneDX SBOM (`target/classes/META-INF/sbom/application.cdx.json`, also inside each jar). |
| **Test-only dependencies** | JUnit (EPL-2.0), AssertJ (Apache-2.0), Jazzer (Apache-2.0) | Used at build time only; not shipped in the jars or images. |
| **Lint engine container image** (`deploy/lint-engine`) | Built from upstream open-source projects (see `NOTICE`) | **Contains GPL-3.0 components**: pkimetal (the engine), ctlint and dwklint. The other linters are MIT or Apache-2.0. |
| **Base images** | Eclipse Temurin JRE 25 (Ubuntu noble), Ubuntu 24.04 | GPL/LGPL/other Ubuntu packages, and the Temurin licence (GPLv2 with Classpath Exception). These are standard obligations for any container product. |

## 2. Why the GPL components matter, and what they do *not* affect

The Java service and the lint engine are **separate programs**. They run in separate containers and talk only over
HTTP. They share no address space and link no libraries. The FSF's GPL FAQ treats programs that communicate at
arm's length like this (pipes, sockets, HTTP) as normally separate works. So the GPL obligations attach to the
**engine image you distribute**, not to the Java service. Confirm this reading with counsel for your jurisdiction and
distribution model.

If you **distribute the engine image** (hand it to a customer, put it in their registry, or ship an appliance), GPL-3.0
requires you to:

1. **Provide the complete corresponding source** of the GPL components, at the exact versions in the image. That
   means pkimetal at the pinned tag, ctlint and dwklint at the versions in pkimetal's `go.mod`, and the build scripts
   used. The build here is reproducible from `deploy/lint-engine/` (Dockerfile and `build-linters.sh` pin every
   version). Either ship the source alongside, or give a written offer valid for 3 years (GPL-3.0 §6).
2. **Include the licence texts and keep all copyright notices** (the `NOTICE` file, plus each project's licence file).
3. **Add no further restrictions** on those components. Customers may modify and redistribute them under GPL-3.0.
   Your commercial terms must not forbid this for the engine image.
4. **Installation information** (GPL-3.0 §6, "User Products") applies only to consumer devices. A server image sold
   to a CA is generally not a User Product. An appliance shipped to customers needs counsel's review.

Leaf Checker **does not modify** upstream source. `build-linters.sh` only substitutes version strings into the
upstream-provided `pyproject.toml` templates, as upstream's own build does. It compiles the engine binary under the
name `lint-engine` with build-time variables (`-X` flags). If you ever patch upstream code, those patches must be
offered under GPL-3.0 too.

## 3. Distribution options (pick one per customer)

| Option | What you ship | GPL obligations for you | Trade-off |
|---|---|---|---|
| **A. Customer builds the engine** | Java service image + `deploy/lint-engine/` build recipe; the customer runs `docker build` | None for the engine (you distribute no GPL binaries; the recipe is yours) | The customer needs network access to upstream sources at build time |
| **B. You ship the engine image** | Both images | Source for GPL parts + licence texts + written offer (section 2) | The simplest for the customer; you must keep source archives for each released version |
| **C. Managed service** (you operate it) | Nothing (network access only) | GPL-3.0 has no network clause; AGPL does not apply here | You operate a PKI-adjacent service, with the audit and contractual implications that brings |

For options A and B, `NOTICE` must be shipped with the product.

## 4. Things to settle before selling

- **Complete the licence**: `/LICENSE` is a commercial licence template with placeholders (`[LICENSOR LEGAL NAME]`,
  `[ADDRESS]`, `[CITY]`, `[CONTACT E-MAIL]`, and the optional territory in section 11.1). Section 4 already carves
  out the GPL and other third-party components. Prepare an Order Form template that states the Licence Scope
  (deployments, CA hierarchies), the term, fees and support levels.
- **Trademarks**: the product uses neutral names for the linters. Do not use upstream project names or logos in
  marketing in a way that implies endorsement. `NOTICE` keeps the required attribution.
- **CA/Browser Forum documents** are only *cited* (section numbers, short requirement summaries), not reproduced. If
  you bundle the full texts, check the CA/B Forum's IPR and copyright policy.
- **Synthetic demo keys** in `deploy/demo/keys` are test material, published deliberately. They must never be used
  for anything real, and customers must be told so (see `deploy/demo/keys/README.txt`).
- **Export control**: the product contains cryptography (Bouncy Castle, the JDK's providers, OpenSSL in the engine).
  Check the export classification for your target markets, for example the EAR "mass market" or ENC exemptions, or
  local rules.
- **No compliance claim**: a lint result is engineering evidence only. It is not a certification by the CA/B Forum,
  a root program, CCA India or an auditor. Contracts and marketing must not suggest otherwise
  (see `VERIFICATION_REPORT.md`).
