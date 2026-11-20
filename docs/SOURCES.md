# Sources, revisions and access status

Checked on 2026-11-20. "Text verified" means the requirement text was read from the source for this release.
"Unverified" means the item is cited from a search-result snippet or prior knowledge and must be re-verified before any
profile depending on it is activated.

| Source | Revision / commit | Sections used | Effective | Access | Status |
|---|---|---|---|---|---|
| CA/B Forum TLS Baseline Requirements | 2.3.1 (SC104), `cabforum/servercert@3574ae80` | 1.6.1, 4.9.7, 4.9.9, 4.9.10, 6.1.5, 6.1.6, 6.3.2, 7.1.2.7.x, 7.1.2.8.x, 7.1.2.11.x, 7.1.3.x, 7.1.4.x, 7.2, 7.3 | 2026-10-04 (2.3.1); 6.3.2 dates 2026-03-15 / 2027-03-15 / 2029-03-15 | raw.githubusercontent.com | Text verified |
| CA/B Forum S/MIME Baseline Requirements | 1.0.16 (SMC018), `cabforum/smime@466cb409` | 6.3.2, 7.1.2.3, 7.1.6.1 | per section | raw.githubusercontent.com | Text verified |
| CA/B Forum Code Signing BRs | 3.11.0 (CSC-32), `cabforum/code-signing@cbf97739` | 6.1.5, 6.3.2 (460 days from 2026-03-01), 7.1.6 reserved OIDs (mandatory from 2026-09-15) | per section | raw.githubusercontent.com | Text verified |
| Chrome CT Policy | `chromium/ct-policy@72e28560` | Embedded SCTs (2 SCTs ≤180 days, 3 otherwise) | current | raw.githubusercontent.com | Text verified |
| Mozilla Root Store Policy | 3.1, `mozilla/pkipolicy@bb613bb3` | applicability only | current | raw.githubusercontent.com | Text read; no rules encoded |
| Chrome Root Program Policy | – | – | – | googlechrome.github.io blocked | Not retrieved; no rules encoded |
| RFC 5280 (+6818, 8398, 8399, 9549, 9598) | May 2008 | 4.1–4.2, 5, 6.1 | – | rfc-editor.org blocked | Unverified (from knowledge) |
| RFC 6960 | June 2013 | 4.1.1, 4.2 | – | blocked | Unverified |
| RFC 6962 | June 2013 | 3.1, 3.3 | – | blocked | Unverified |
| RFC 3161 | August 2001 | 2.3 | – | blocked | Unverified |
| External lint engine (upstream, see NOTICE) | v1.54.0, commit `d3a1b8a8` | request/post.go, linter/linter.go (completion semantics) | – | github.com | Source read |
| CCA X.509 Certificate Policy for India PKI | latest located: v1.0 (Dec 2010), secondary copy | – | – | cca.gov.in **unreachable** (DNS blocked) | Unverified; no rules encoded |
| CCA Interoperability Guidelines (CCA-IOG) | search shows 3.x | – | – | unreachable | Unverified; no rules encoded |
| CCA Guidelines for issuance of SSL certificates (CCA-SSL) | 1.4, Aug 2020 (snippet) | – | 2020-08 | unreachable | Unverified; no rules encoded |
| RCAI SSL Root CPS | 4.6, 21 Jan 2026 (snippet) | – | 2026-01-21 | unreachable | Unverified; no rules encoded |
| RCAI CPS | unknown | – | – | unreachable | Unverified |
| CCA e-authentication guidelines for eSign (CCA-EAUTH) | 1.7, 27 Jan 2021 (snippet) | eSign certificate validity ≤ 30 min (snippet) | 2021-01-27 | unreachable | **Candidate overlay only**: `cca-esign-candidate-unverified` |
| CCA Identity Verification Guidelines | 2.4, 01 Apr 2024 (snippet) | – | 2024-04-01 | unreachable | Listed as external evidence |
| NIXI CA CP/CPS, profile specifications, issuer authorizations | **not supplied** | – | – | – | Missing evidence for every NIXI profile |

## What was not done because of access limits

- cca.gov.in did not resolve from the build environment, so no CCA-specific OID, validity period, subject attribute
  or issuer restriction is encoded. The one exception is the clearly labelled, unverified eSign lifetime candidate.
  The domain can be allowed in the build environment's network settings and the documents re-read to close this gap.
- No NIXI or Bharat Trust document was available. Public search found a NIXI SSL CA tender (2023) and an ISO
  certificate listing "NIXI CA / Bharat Trust" services (DSC, eSign, TLS/SSL, code signing, time stamping). Neither
  is evidence of licensing, CPS approval or root-program inclusion.
- The badkeys blocklist (update.badkeys.info) was blocked during the lint engine build. badkeys runs without its
  blocklist and is not in any required-linter set. Production builds must use `BADKEYS_UPDATE_BL=1`, or the upstream
  image.
