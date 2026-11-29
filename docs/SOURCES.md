# Sources, revisions and access status

Checked on 2026-11-28. "Text verified" means the requirement text was read from the source for this release (from
the CA/B Forum's GitHub repositories at the commits shown). "Unverified" means the item is cited from prior knowledge
or a search-result snippet, and must be re-verified before any profile that depends on it is activated.

Scope of this release: TLS server (DV, OV, IV, EV), EV and non-EV code signing, timestamping, S/MIME (four validation
types × three generations), Certificate Transparency (SCT verification), RSASSA-PSS, and Precertificate Signing CAs,
plus the supporting CRL, OCSP, TLS client, responder and CA profiles. DSC and eSign are out of scope.

| Source | Revision / commit | Sections used | Effective | Access | Status |
|---|---|---|---|---|---|
| CA/B Forum TLS Baseline Requirements | 2.3.1, `cabforum/servercert@3574ae80` | 1.6.1, 3.2.2.6, 4.9.7, 4.9.9, 4.9.10, 6.1.5, 6.1.6, 6.3.2, 7.1.2.4 (PSC, retired 2026-03-15), 7.1.2.7.x (DV/OV/IV/EV subject tables, extensions), 7.1.2.8.x, 7.1.2.9, 7.1.2.11.x, 7.1.3.1, 7.1.3.2 (incl. exact RSASSA-PSS encodings), 7.1.4.2 (encoding and order), 7.1.4.3, 7.1.6.1, 7.2, 7.3 | 2026-10-04 (2.3.1); 6.3.2 dates 2026-03-15 / 2027-03-15 / 2029-03-15 | raw.githubusercontent.com | Text verified |
| CA/B Forum EV Guidelines | 2.0.4, `cabforum/servercert@3574ae80` | 7.1.2.1, 7.1.2.2 (cabfOrganizationIdentifier), 7.1.4.2 (subject attributes, businessCategory, jurisdiction, serialNumber), 7.1.4.3, 7.1.6.1 | current | raw.githubusercontent.com | Text verified |
| CA/B Forum S/MIME Baseline Requirements | 1.0.17, `cabforum/smime@86ed93ea` | 6.1.5, 6.3.2 (825 / 1185 days), 7.1.2.3 (EKU, key usage per generation, CDP/AIA, SAN, LEI, Adobe and subjectDirectoryAttributes extensions), 7.1.4.2.1–7.1.4.2.6 (subject tables per validation type × generation), 7.1.6.1 (OIDs; **Legacy issuance prohibited from 2025-07-15**, SMC08) | per section | raw.githubusercontent.com | Text verified |
| CA/B Forum Code Signing BRs | 3.11.0, `cabforum/code-signing@cbf97739` | 6.1.5.2 (RSA ≥ 3072), 6.3.2 (460 days from 2026-03-01; TSA ≤ 135 months), 7.1.2.3 (KU, EKU, CDP, AIA, AKI), 7.1.4.2.2–7.1.4.2.4 (subject; EV), 7.1.6.1/7.1.6.4 (exactly one reserved OID from 2026-09-15) | per section | raw.githubusercontent.com | Text verified |
| Chrome CT Policy | `chromium/ct-policy@72e28560` | Embedded SCTs: 2 SCTs ≤ 180 days, otherwise 3; at least 2 operators; at least one from a currently usable/qualified/readonly log | current | raw.githubusercontent.com | Text verified |
| Chrome CT log list (v3 schema) | v3 | `operators[].logs[]` / `tiled_logs[]`: `log_id`, `key`, `state`, `temporal_interval` | current | www.gstatic.com **blocked** | Schema implemented; production list installed with `scripts/update-ct-log-list.sh` (signature-verified) |
| Mozilla Root Store Policy | 3.1, `mozilla/pkipolicy@bb613bb3` | applicability only | current | raw.githubusercontent.com | Text read; no rules encoded |
| RFC 5280 (+6818, 8398, 8399, 9549, 9598) | May 2008 | 4.1–4.2, 5, 6.1 | – | rfc-editor.org blocked | Unverified (from knowledge) |
| RFC 4055 / RFC 8017 (RSASSA-PSS parameters) | 2005 / 2016 | AlgorithmIdentifier parameters | – | blocked | Unverified; BR 7.1.3.2 gives the exact encodings that are enforced |
| RFC 6960 | June 2013 | 4.1.1, 4.2 | – | blocked | Unverified |
| RFC 6962 | June 2013 | 3.1 (precertificates, PSC), 3.2 (SCT signed data), 3.3 (SCT list) | – | blocked | Unverified; the SCT signed-data layout is also cross-checked by verifying real ECDSA SCTs in tests |
| RFC 3161 | August 2001 | 2.3 | – | blocked | Unverified |
| External lint engine (upstream, see NOTICE) | v1.54.0, commit `d3a1b8a8` | request/post.go, linter/linter.go (completion semantics), config/config.go (settings, worker pools) | – | github.com | Source read |
| x509lint `checks.c` | master | `CheckPSSSig` (salt lengths) | – | raw.githubusercontent.com | Source read: expects salt 40/48 for SHA-384/512, contrary to BR 7.1.3.2.1 (48/64); waived, see VAPT_REPORT.md |
| CCA Guidelines for issuance of SSL certificates (CCA-SSL) | 1.4, Aug 2020 (snippet) | – | 2020-08 | cca.gov.in unreachable | Unverified; only the RFC 5280 baseline applies to `nixi-tls-server-cca-ssl` |
| RCAI SSL Root CPS | 4.6, 21 Jan 2026 (snippet) | – | 2026-01-21 | unreachable | Unverified |
| NIXI CA CP/CPS, profile specifications, issuer authorizations | **not supplied** | – | – | – | Missing evidence for every NIXI profile |

## What was not done because of access limits

- No NIXI or Bharat Trust document was available. Every `nixi-*` profile therefore stays `EVIDENCE_MISSING` /
  `UNAVAILABLE`, until the CP/CPS, the profile specifications, the issuing CA certificates and the authorizations are
  supplied and reviewed.
- cca.gov.in did not resolve from the build environment. No CCA-specific SSL rule beyond RFC 5280 is encoded for the
  CCA SSL hierarchy candidate.
- www.gstatic.com was blocked, so the real Chrome log list could not be installed. The demo profiles use a
  SYNTHETIC log list with real ECDSA log keys. Production must run `scripts/update-ct-log-list.sh` with the pinned
  Google signing key.
- The badkeys blocklist (update.badkeys.info) was blocked during the lint engine build. badkeys runs without its
  blocklist and is not in any required-linter set. Production builds must use `BADKEYS_UPDATE_BL=1`, or the upstream
  image.
