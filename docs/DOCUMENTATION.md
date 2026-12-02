# Leaf Checker documentation

Which document is for whom. The customer package (`docs/` in the release) contains all of them.

| Document | Audience | Content |
|---|---|---|
| [../README.md](../README.md) | Everyone | What Leaf Checker is, quick start, production notes |
| [USER_GUIDE.md](USER_GUIDE.md) | **User guide.** PKI operations, RA officers, compliance | Reading decisions, what to do when an order is held, the audit log and its verification, routine tasks, evidence for auditors |
| [INSTALLATION_AND_USAGE.md](INSTALLATION_AND_USAGE.md) | **Installation guide.** PKI engineers | Install (online, offline, Kubernetes), onboard a subordinate or root CA, daily use, troubleshooting |
| [INTEGRATION_GUIDE.md](INTEGRATION_GUIDE.md) | **Integration guide.** CA, RA and CRM developers | The contract, REST API behaviour, Java and Python SDKs, other languages, CA product patterns, CRM integration, integration acceptance tests |
| [SOFTWARE_DOCUMENTATION.md](SOFTWARE_DOCUMENTATION.md) | **Technical guide.** Architects, security reviewers | Architecture, decision and policy model, rules, linking, approvals, security model, configuration and API reference |
| [RUNBOOK.md](RUNBOOK.md) | Operations | Configuration, TLS, capacity, deploy, rollback, operational events |
| [HSM.md](HSM.md) | PKI engineers, key custodians | Approval key in a PKCS#11 HSM: configuration, key generation, rotation |
| [APPROVAL_REPLAY_STORE.md](APPROVAL_REPLAY_STORE.md) | CA developers, DBAs | Shared single-use store for clustered CAs |
| [CT_LOG_LIST.md](CT_LOG_LIST.md) | PKI engineers | Why and how to install and update the real CT log list; tested results |
| [KUBERNETES_DEPLOYMENT_AND_TESTING.md](KUBERNETES_DEPLOYMENT_AND_TESTING.md) | Platform engineers | Kubernetes deployment and acceptance testing |
| [../deploy/monitoring/README.md](../deploy/monitoring/README.md) | Operations | Prometheus alerts and Grafana dashboard |
| [RELEASE_AND_DELIVERY.md](RELEASE_AND_DELIVERY.md) | Vendor, customer | Package contents, signature verification, install, vendor release procedure |
| [CLI.md](CLI.md) | PKI engineers | CLI commands and exit codes |
| [VAPT_REPORT.md](VAPT_REPORT.md), [VERIFICATION_REPORT.md](VERIFICATION_REPORT.md) | Security, compliance | Security self-assessment and verification evidence |
| [COVERAGE_MATRIX.md](COVERAGE_MATRIX.md), [REQUIREMENTS_MATRIX.md](REQUIREMENTS_MATRIX.md), [SOURCES.md](SOURCES.md), [PINNED_VERSIONS.md](PINNED_VERSIONS.md) | Compliance | What is covered, from which sources, at which versions |
| [LICENSING.md](LICENSING.md), [../LICENSE](../LICENSE), [../NOTICE](../NOTICE) | Legal | Commercial licence and third-party licences |
