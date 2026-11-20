# Profile coverage matrix

Generated from policy `2026.11.20-1` (sha256 `30b287daea985c74855ec28c4ba321d59bc6ea7ccc64047049efdc955630853a`) by `scripts/gen-matrices.py`. Authorization status and implementation status are independent; activation is PRODUCTION only when the issuer is AUTHORIZED for the exact profile **and** implementation is VERIFIED. No NIXI profile meets that today.

## Summary

| Profile | Family | Trust program | Types / phases | Authorization | Implementation | Activation | Native bindings | Required engines |
|---|---|---|---|---|---|---|---|---|
| `nixi-code-signing-ov`@2026.11.0 | code-signing | PUBLIC_CODESIGNING | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 31 | external-engine:csbr_leaf_codesigning_ov [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-dsc-document-signer`@2026.11.0 | dsc | CCA_INDIA_PKI | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | PARTIAL | **UNAVAILABLE** | 24 | external-engine:rfc5280_leaf_documentsigning [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-dsc-individual-encryption`@2026.11.0 | dsc | CCA_INDIA_PKI | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | PARTIAL | **UNAVAILABLE** | 24 | external-engine:rfc5280_leaf [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-dsc-individual-signing`@2026.11.0 | dsc | CCA_INDIA_PKI | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | PARTIAL | **UNAVAILABLE** | 24 | external-engine:rfc5280_leaf [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-dsc-organisational-person-signing`@2026.11.0 | dsc | CCA_INDIA_PKI | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | PARTIAL | **UNAVAILABLE** | 24 | external-engine:rfc5280_leaf [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-esign-individual`@2026.11.0 | esign | CCA_INDIA_PKI | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | PARTIAL | **UNAVAILABLE** | 25 | external-engine:rfc5280_leaf [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-issuing-ca`@2026.11.0 | ca | CCA_INDIA_PKI | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | PARTIAL | **UNAVAILABLE** | 28 | external-engine:rfc5280_subordinate [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-ocsp-responder`@2026.11.0 | ocsp-responder | PUBLIC_WEBPKI | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 33 | external-engine:tbr_leaf_ocspsigning [certlint, dwklint, linter-a, linter-b, rocacheck, x509lint] |
| `nixi-ocsp-response`@2026.11.0 | ocsp | PUBLIC_WEBPKI | OCSP_RESPONSE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 10 | external-engine:tbr_ocspresponse [linter-a, linter-b] |
| `nixi-smime-mailbox-strict-signing`@2026.11.0 | smime | PUBLIC_SMIME | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 36 | external-engine:sbr_leaf_smime_mv_strict [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-subscriber-crl`@2026.11.0 | crl | PUBLIC_WEBPKI | CRL / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 23 | external-engine:tbr_crl [linter-a, linter-b] |
| `nixi-tls-server-cca-ssl`@2026.11.0 | tls-server | CCA_INDIA_SSL | CERTIFICATE, PRECERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | PARTIAL | **UNAVAILABLE** | 24 | external-engine:rfc5280_leaf_tlsserver [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-tls-server-dv-public`@2026.11.0 | tls-server | PUBLIC_WEBPKI | CERTIFICATE, PRECERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 53 | external-engine:tbr_leaf_tlsserver_dv/tbr_leaf_tlsserver_dv_precertificate [certlint, ctlint, dwklint, linter-a, linter-b, rocacheck, x509lint] |
| `nixi-tls-server-ov-public`@2026.11.0 | tls-server | PUBLIC_WEBPKI | CERTIFICATE, PRECERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | PARTIAL | **UNAVAILABLE** | 51 | external-engine:tbr_leaf_tlsserver_ov/tbr_leaf_tlsserver_ov_precertificate [certlint, ctlint, dwklint, linter-a, linter-b, rocacheck, x509lint] |
| `nixi-tsa`@2026.11.0 | timestamping | CCA_INDIA_PKI | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | PARTIAL | **UNAVAILABLE** | 26 | external-engine:csbr_leaf_timestamping [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-ca-crl`@2026.11.0 | crl | SYNTHETIC_DEMO | CRL / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 22 | external-engine:tbr_arl [linter-a, linter-b] |
| `synthetic-demo-code-signing`@2026.11.0 | code-signing | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 31 | external-engine:csbr_leaf_codesigning_ov [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-ocsp-responder-cert`@2026.11.0 | ocsp-responder | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 33 | external-engine:tbr_leaf_ocspsigning [certlint, dwklint, linter-a, linter-b, rocacheck, x509lint] |
| `synthetic-demo-ocsp-response`@2026.11.0 | ocsp | SYNTHETIC_DEMO | OCSP_RESPONSE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 10 | external-engine:tbr_ocspresponse [linter-a, linter-b] |
| `synthetic-demo-root-ca`@2026.11.0 | ca | SYNTHETIC_DEMO | CERTIFICATE / POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 21 | external-engine:rfc5280_root [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-smime-mailbox-strict-signing`@2026.11.0 | smime | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 36 | external-engine:sbr_leaf_smime_mv_strict [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-subordinate-ca`@2026.11.0 | ca | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 28 | external-engine:rfc5280_subordinate [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-subscriber-crl`@2026.11.0 | crl | SYNTHETIC_DEMO | CRL / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 23 | external-engine:tbr_crl [linter-a, linter-b] |
| `synthetic-demo-tls-client`@2026.11.0 | tls-client | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 26 | external-engine:rfc5280_leaf_tlsclient [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-tls-server-dv`@2026.11.0 | tls-server | SYNTHETIC_DEMO | CERTIFICATE, PRECERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 53 | external-engine:tbr_leaf_tlsserver_dv/tbr_leaf_tlsserver_dv_precertificate [certlint, ctlint, dwklint, linter-a, linter-b, rocacheck, x509lint] |
| `synthetic-demo-tsa`@2026.11.0 | timestamping | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 26 | external-engine:csbr_leaf_timestamping [dwklint, linter-a, linter-b, rocacheck] |

## Per-profile detail

### `nixi-code-signing-ov` — NIXI candidate: code signing OV

- Trust hierarchy: UNKNOWN
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.4.1`, `NIXI CPS OID: MISSING` — status: PARTIAL
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-csbr-code-signing`
- Governing sources:
  - CA/B Forum Code Signing Baseline Requirements 3.11.0 (cabforum/code-signing@cbf97739) §7.1.2.3 [VERIFIED_TEXT]
  - Mozilla Root Store Policy 3.1 (mozilla/pkipolicy@bb613bb3) §2-5 [VERIFIED_TEXT]
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved NIXI CA CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved NIXI certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Root program inclusion for code signing (Microsoft)
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-code-signing
  - gap: OV subject table natively
- Obligations requiring evidence outside the linter: Subscriber key in hardware (CSBR 6.2.7.4)

### `nixi-dsc-document-signer` — NIXI candidate: DSC document signer (organisation/system) (variant to be verified against CCA IOG)

- Trust hierarchy: CCA Root (RCAI) > NIXI CA > NIXI sub-CA (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `CCA India PKI policy OID for this class: MISSING` — status: MISSING
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`
- Governing sources:
  - CCA X.509 Certificate Policy for India PKI UNKNOWN (latest copy located: v1.0, Dec 2010, secondary source) §- [UNVERIFIED]
  - CCA Interoperability Guidelines for DSC (CCA-IOG) UNKNOWN (search shows v3.x; text unreachable) §- [UNVERIFIED]
  - RCAI CPS UNKNOWN §- [UNVERIFIED]
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved NIXI CA CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved NIXI certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: CCA licence for NIXI CA under IT Act s.24 covering this certificate class
  - MISSING: CCA-approved NIXI CPS version
- Implementation: **PARTIAL** — RFC 5280 + linking rules only
  - gap: CCA IOG profile: KU/EKU, subject DN attributes (incl. India-specific attributes), policy OIDs per assurance class, validity
  - gap: Source text unreachable from the build environment (cca.gov.in)
- Obligations requiring evidence outside the linter: Identity verification per CCA Identity Verification Guidelines (IVG); Key generation in FIPS 140 / CC certified token (CCA guidelines, unverified)

### `nixi-dsc-individual-encryption` — NIXI candidate: DSC individual encryption (variant to be verified against CCA IOG)

- Trust hierarchy: CCA Root (RCAI) > NIXI CA > NIXI sub-CA (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `CCA India PKI policy OID for this class: MISSING` — status: MISSING
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`
- Governing sources:
  - CCA X.509 Certificate Policy for India PKI UNKNOWN (latest copy located: v1.0, Dec 2010, secondary source) §- [UNVERIFIED]
  - CCA Interoperability Guidelines for DSC (CCA-IOG) UNKNOWN (search shows v3.x; text unreachable) §- [UNVERIFIED]
  - RCAI CPS UNKNOWN §- [UNVERIFIED]
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved NIXI CA CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved NIXI certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: CCA licence for NIXI CA under IT Act s.24 covering this certificate class
  - MISSING: CCA-approved NIXI CPS version
- Implementation: **PARTIAL** — RFC 5280 + linking rules only
  - gap: CCA IOG profile: KU/EKU, subject DN attributes (incl. India-specific attributes), policy OIDs per assurance class, validity
  - gap: Source text unreachable from the build environment (cca.gov.in)
- Obligations requiring evidence outside the linter: Identity verification per CCA Identity Verification Guidelines (IVG); Key generation in FIPS 140 / CC certified token (CCA guidelines, unverified)

### `nixi-dsc-individual-signing` — NIXI candidate: DSC individual signing (variant to be verified against CCA IOG)

- Trust hierarchy: CCA Root (RCAI) > NIXI CA > NIXI sub-CA (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `CCA India PKI policy OID for this class: MISSING` — status: MISSING
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`
- Governing sources:
  - CCA X.509 Certificate Policy for India PKI UNKNOWN (latest copy located: v1.0, Dec 2010, secondary source) §- [UNVERIFIED]
  - CCA Interoperability Guidelines for DSC (CCA-IOG) UNKNOWN (search shows v3.x; text unreachable) §- [UNVERIFIED]
  - RCAI CPS UNKNOWN §- [UNVERIFIED]
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved NIXI CA CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved NIXI certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: CCA licence for NIXI CA under IT Act s.24 covering this certificate class
  - MISSING: CCA-approved NIXI CPS version
- Implementation: **PARTIAL** — RFC 5280 + linking rules only
  - gap: CCA IOG profile: KU/EKU, subject DN attributes (incl. India-specific attributes), policy OIDs per assurance class, validity
  - gap: Source text unreachable from the build environment (cca.gov.in)
- Obligations requiring evidence outside the linter: Identity verification per CCA Identity Verification Guidelines (IVG); Key generation in FIPS 140 / CC certified token (CCA guidelines, unverified)

### `nixi-dsc-organisational-person-signing` — NIXI candidate: DSC organisational person signing (variant to be verified against CCA IOG)

- Trust hierarchy: CCA Root (RCAI) > NIXI CA > NIXI sub-CA (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `CCA India PKI policy OID for this class: MISSING` — status: MISSING
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`
- Governing sources:
  - CCA X.509 Certificate Policy for India PKI UNKNOWN (latest copy located: v1.0, Dec 2010, secondary source) §- [UNVERIFIED]
  - CCA Interoperability Guidelines for DSC (CCA-IOG) UNKNOWN (search shows v3.x; text unreachable) §- [UNVERIFIED]
  - RCAI CPS UNKNOWN §- [UNVERIFIED]
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved NIXI CA CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved NIXI certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: CCA licence for NIXI CA under IT Act s.24 covering this certificate class
  - MISSING: CCA-approved NIXI CPS version
- Implementation: **PARTIAL** — RFC 5280 + linking rules only
  - gap: CCA IOG profile: KU/EKU, subject DN attributes (incl. India-specific attributes), policy OIDs per assurance class, validity
  - gap: Source text unreachable from the build environment (cca.gov.in)
- Obligations requiring evidence outside the linter: Identity verification per CCA Identity Verification Guidelines (IVG); Key generation in FIPS 140 / CC certified token (CCA guidelines, unverified)

### `nixi-esign-individual` — NIXI candidate: eSign signer certificate (online, one-time key)

- Trust hierarchy: CCA Root (RCAI) > NIXI CA > NIXI eSign CA (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `CCA eSign policy OID: MISSING` — status: MISSING
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cca-esign-candidate-unverified`
- Governing sources:
  - CCA e-authentication guidelines for eSign (CCA-EAUTH) 1.7 (27.01.2021) per search snippet §- (eff. 2021-01-27) [UNVERIFIED]
  - CCA X.509 Certificate Policy for India PKI UNKNOWN (latest copy located: v1.0, Dec 2010, secondary source) §- [UNVERIFIED]
  - CCA Interoperability Guidelines for DSC (CCA-IOG) UNKNOWN (search shows v3.x; text unreachable) §- [UNVERIFIED]
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved NIXI CA CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved NIXI certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: CCA licence for NIXI CA under IT Act s.24 covering this certificate class
  - MISSING: CCA-approved NIXI CPS version
  - MISSING: Evidence NIXI is an empanelled eSign Service Provider (ESP) and its CA is permitted to issue eSign certificates
  - MISSING: Verified eSign certificate profile (validity, KU, subject fields, policy OIDs)
- Implementation: **PARTIAL** — RFC 5280 + linking + CANDIDATE 30-minute lifetime (unverified snippet)
  - gap: CCA IOG profile: KU/EKU, subject DN attributes (incl. India-specific attributes), policy OIDs per assurance class, validity
  - gap: Source text unreachable from the build environment (cca.gov.in)
  - gap: eSign subject attributes (e.g. pseudonym/eKYC-derived fields) and issuer restrictions
- Obligations requiring evidence outside the linter: Aadhaar/eKYC authentication evidence; One-time key deletion after signing (HSM evidence)

### `nixi-issuing-ca` — NIXI candidate: issuing / subordinate / cross CA certificate

- Trust hierarchy: CCA Root (RCAI) > NIXI CA (not evidenced)
- Authorized issuer: CCA (RCAI) / NIXI root (no approved issuer bundle)
- Policy OIDs: `MISSING` — status: MISSING
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `rfc5280-ca-certificate`, `platform-linking-certificate`
- Governing sources:
  - CCA X.509 Certificate Policy for India PKI UNKNOWN (latest copy located: v1.0, Dec 2010, secondary source) §- [UNVERIFIED]
  - CCA Interoperability Guidelines for DSC (CCA-IOG) UNKNOWN (search shows v3.x; text unreachable) §- [UNVERIFIED]
  - RCAI CPS UNKNOWN §- [UNVERIFIED]
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (eff. 2026-10-04) [VERIFIED_TEXT]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved NIXI CA CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved NIXI certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: CCA licence for NIXI CA under IT Act s.24 covering this certificate class
  - MISSING: CCA-approved NIXI CPS version
  - MISSING: RCAI-issued NIXI CA certificate and its approved profile
- Implementation: **PARTIAL** — RFC 5280 CA rules + linking
  - gap: CCA IOG CA profile
  - gap: BR 7.1.2.x subordinate CA profile variants
  - gap: Cross-certificate profile
- Obligations requiring evidence outside the linter: Key ceremony; CCADB disclosure if publicly trusted

### `nixi-ocsp-responder` — NIXI candidate: delegated OCSP responder certificate

- Trust hierarchy: UNKNOWN
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: none — status: N/A
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-tls-br-ocsp-responder`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (eff. 2026-10-04) [VERIFIED_TEXT]
  - RFC 6960 June 2013 §4.2 [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved NIXI CA CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved NIXI certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-ocsp-responder-cert
  - gap: CCA hierarchy variant not encoded
- Obligations requiring evidence outside the linter: none listed

### `nixi-ocsp-response` — NIXI candidate: OCSP response (public TLS hierarchy)

- Trust hierarchy: UNKNOWN
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: none — status: N/A
- Phases: PRE_SIGN, POST_SIGN; artifact types: OCSP_RESPONSE
- Overlays: `rfc6960-ocsp`, `cabf-tls-br-ocsp`, `platform-linking-ocsp`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (eff. 2026-10-04) [VERIFIED_TEXT]
  - RFC 6960 June 2013 §4.2 [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved NIXI CA CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved NIXI certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-ocsp-response
  - gap: CCA OCSP profile not encoded
- Obligations requiring evidence outside the linter: Status correctness vs CA database

### `nixi-smime-mailbox-strict-signing` — NIXI candidate: S/MIME mailbox-validated strict, signing-only

- Trust hierarchy: UNKNOWN
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.5.1.3`, `NIXI CPS OID: MISSING` — status: PARTIAL
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-mailbox-strict`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.16 (cabforum/smime@466cb409) §7.1.2.3 [VERIFIED_TEXT]
  - Mozilla Root Store Policy 3.1 (mozilla/pkipolicy@bb613bb3) §2-5 [VERIFIED_TEXT]
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved NIXI CA CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved NIXI certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Root program inclusion for email protection
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-smime-mailbox-strict-signing
  - gap: Other SBR validation types/generations
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2)

### `nixi-subscriber-crl` — NIXI candidate: subscriber CRL (public TLS hierarchy)

- Trust hierarchy: UNKNOWN
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: none — status: N/A
- Phases: PRE_SIGN, POST_SIGN; artifact types: CRL
- Overlays: `rfc5280-crl`, `cabf-tls-br-crl-subscriber`, `platform-linking-crl`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (eff. 2026-10-04) [VERIFIED_TEXT]
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved NIXI CA CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved NIXI certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-subscriber-crl
  - gap: CCA CRL profile and frequency (CCA IOG) not encoded
- Obligations requiring evidence outside the linter: CRL completeness vs CA database

### `nixi-tls-server-cca-ssl` — NIXI candidate: TLS server certificate under the CCA/RCAI SSL hierarchy

- Trust hierarchy: RCAI SSL Root (per RCAI SSL CPS) > NIXI SSL CA (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `CCA India PKI SSL policy OID: MISSING` — status: MISSING
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE, PRECERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`
- Governing sources:
  - CCA Guidelines for issuance of SSL certificates (CCA-SSL) 1.4 (Aug 2020) per search snippet §- (eff. 2020-08-01) [UNVERIFIED]
  - RCAI SSL Root CPS 4.6 (21 Jan 2026) per search snippet §- (eff. 2026-01-21) [UNVERIFIED]
  - CCA X.509 Certificate Policy for India PKI UNKNOWN (latest copy located: v1.0, Dec 2010, secondary source) §- [UNVERIFIED]
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved NIXI CA CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved NIXI certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: CCA approval of NIXI SSL CPS (CCA-SSL requires a CCA-approved CPS for SSL issuance)
  - MISSING: CCA certification of the NIXI SSL CA certificate
  - MISSING: Full text of CCA-SSL v1.4 and RCAI SSL CPS v4.6 (unreachable from the build environment)
- Implementation: **PARTIAL** — Only RFC 5280 + linking rules; CCA-SSL specific rules not encoded because the source text could not be retrieved
  - gap: CCA-SSL validity, KU/EKU, subject, policy OID rules
  - gap: Applicability of CA/B BR to the CCA SSL hierarchy
- Obligations requiring evidence outside the linter: CCA SSL issuance from a separate offline system (CCA SSL FAQ, unverified)

### `nixi-tls-server-dv-public` — NIXI candidate: publicly-trusted TLS server DV

- Trust hierarchy: UNKNOWN: Bharat Trust / NIXI public TLS root (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.2.1`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE, PRECERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-tls-br-subscriber`, `cabf-tls-br-dv`, `chrome-ct-policy`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (eff. 2026-10-04) [VERIFIED_TEXT]
  - Chrome Certificate Transparency Policy chromium/ct-policy@72e28560 §Embedded SCTs [VERIFIED_TEXT]
  - Mozilla Root Store Policy 3.1 (mozilla/pkipolicy@bb613bb3) §2-5 [VERIFIED_TEXT]
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved NIXI CA CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved NIXI certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence that the NIXI/Bharat Trust root is included for TLS server authentication in each relevant root program (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports covering the issuing CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Technical rules identical to synthetic-demo-tls-server-dv
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Domain/IP control validation per BR 3.2.2.4/3.2.2.5 and CAA checking (BR 3.2.2.8); CSPRNG serial generation (BR 7.1.2.7); CT log submission and SCT verification against the trusted log list; Key compromise / weak-key blocklists beyond engines (BR 6.1.1.3); Audits (WebTrust/ETSI), CCADB disclosure, root program inclusion

### `nixi-tls-server-ov-public` — NIXI candidate: publicly-trusted TLS server OV

- Trust hierarchy: UNKNOWN
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.2.2`, `NIXI CPS OID: MISSING` — status: PARTIAL
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE, PRECERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-tls-br-subscriber`, `chrome-ct-policy`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (eff. 2026-10-04) [VERIFIED_TEXT]
  - Chrome Certificate Transparency Policy chromium/ct-policy@72e28560 §Embedded SCTs [VERIFIED_TEXT]
  - Mozilla Root Store Policy 3.1 (mozilla/pkipolicy@bb613bb3) §2-5 [VERIFIED_TEXT]
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved NIXI CA CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved NIXI certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence that the NIXI/Bharat Trust root is included for TLS server authentication in each relevant root program (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports covering the issuing CA
- Implementation: **PARTIAL** — BR subscriber rules apply; OV-specific subject table (BR 7.1.2.7.4) and OV policy OID binding not encoded natively
  - gap: OV subject attribute table
  - gap: OV reserved OID binding
- Obligations requiring evidence outside the linter: Domain/IP control validation per BR 3.2.2.4/3.2.2.5 and CAA checking (BR 3.2.2.8); CSPRNG serial generation (BR 7.1.2.7); CT log submission and SCT verification against the trusted log list; Key compromise / weak-key blocklists beyond engines (BR 6.1.1.3); Audits (WebTrust/ETSI), CCADB disclosure, root program inclusion; Organization identity validation (BR 3.2.2.1)

### `nixi-tsa` — NIXI candidate: time-stamping authority certificate

- Trust hierarchy: UNKNOWN (CCA time-stamping or public code-signing hierarchy - to be decided)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `MISSING` — status: MISSING
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `rfc3161-tsa`
- Governing sources:
  - RFC 3161 August 2001 §2.3 [UNVERIFIED]
  - CCA Interoperability Guidelines for DSC (CCA-IOG) UNKNOWN (search shows v3.x; text unreachable) §- [UNVERIFIED]
  - CA/B Forum Code Signing Baseline Requirements 3.11.0 (cabforum/code-signing@cbf97739) §7.1.2.3 [VERIFIED_TEXT]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved NIXI CA CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved NIXI certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: CCA licence for NIXI CA under IT Act s.24 covering this certificate class
  - MISSING: CCA-approved NIXI CPS version
  - MISSING: Decision on which trust program governs the TSA
- Implementation: **PARTIAL** — RFC 3161 EKU rule only
  - gap: CCA time stamping guidelines
  - gap: CSBR TSA rules if public code signing applies
- Obligations requiring evidence outside the linter: TSA clock and audit

### `synthetic-demo-ca-crl` — SYNTHETIC demo: CRL covering CA certificates (ARL)

- Trust hierarchy: Root R1
- Authorized issuer: NIXI-SYNTHETIC Demo Root CA R1 (bundle `synthetic-demo` digest `6d5990e0d8bd4b47…`)
- Policy OIDs: none — status: N/A
- Phases: PRE_SIGN, POST_SIGN; artifact types: CRL
- Overlays: `rfc5280-crl`, `cabf-tls-br-crl-ca`, `platform-linking-crl`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (eff. 2026-10-04) [VERIFIED_TEXT]
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — RFC 5280 + BR 7.2 CA CRL rules + external-engine tbr_arl
- Obligations requiring evidence outside the linter: Completeness of revoked CA entries

### `synthetic-demo-code-signing` — SYNTHETIC demo: code signing (OV)

- Trust hierarchy: Root R1 > Issuing CA (G2)
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (bundle `synthetic-demo` digest `6d5990e0d8bd4b47…`)
- Policy OIDs: `2.23.140.1.4.1` — status: VERIFIED (CSBR 7.1.6)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-csbr-code-signing`
- Governing sources:
  - CA/B Forum Code Signing Baseline Requirements 3.11.0 (cabforum/code-signing@cbf97739) §7.1.2.3 [VERIFIED_TEXT]
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native CSBR rules + external-engine csbr_leaf_codesigning_ov
  - gap: OV subject attribute table not encoded natively (engines only)
- Obligations requiring evidence outside the linter: Organization identity validation (CSBR 3.2.2); Subscriber key protection in HSM/hardware (CSBR 6.2.7.4)

### `synthetic-demo-ocsp-responder-cert` — SYNTHETIC demo: delegated OCSP responder certificate

- Trust hierarchy: Root R1 > Issuing CA (G2) > responder
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (bundle `synthetic-demo` digest `6d5990e0d8bd4b47…`)
- Policy OIDs: none — status: SHOULD NOT be present (BR 7.1.2.8.8)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-tls-br-ocsp-responder`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (eff. 2026-10-04) [VERIFIED_TEXT]
  - RFC 6960 June 2013 §4.2 [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — BR 7.1.2.8 rules + external-engine tbr_leaf_ocspsigning
- Obligations requiring evidence outside the linter: Responder key protection

### `synthetic-demo-ocsp-response` — SYNTHETIC demo: OCSP response for subscriber certificates

- Trust hierarchy: Issuing CA (G2) or delegated responder
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (bundle `synthetic-demo` digest `6d5990e0d8bd4b47…`)
- Policy OIDs: none — status: N/A
- Phases: PRE_SIGN, POST_SIGN; artifact types: OCSP_RESPONSE
- Overlays: `rfc6960-ocsp`, `cabf-tls-br-ocsp`, `platform-linking-ocsp`
- Governing sources:
  - RFC 6960 June 2013 §4.2 [UNVERIFIED]
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (eff. 2026-10-04) [VERIFIED_TEXT]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — RFC 6960 + BR 4.9.10 rules + responder/CertID linking + external-engine tbr_ocspresponse
- Obligations requiring evidence outside the linter: Status correctness vs CA database; unassigned serial handling (BR 4.9.10)

### `synthetic-demo-root-ca` — SYNTHETIC demo: self-signed root CA certificate (post-sign only)

- Trust hierarchy: self-signed
- Authorized issuer: self (no approved issuer bundle)
- Policy OIDs: none — status: NOT CHECKED
- Phases: POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `rfc5280-ca-certificate`, `platform-linking-self-signed`
- Governing sources:
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — RFC 5280 CA rules + self-signature; PRE_SIGN approvals for roots are not supported (offline ceremony)
- Obligations requiring evidence outside the linter: Root key ceremony, root program inclusion

### `synthetic-demo-smime-mailbox-strict-signing` — SYNTHETIC demo: S/MIME mailbox-validated strict, signing-only

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > Issuing CA (G2)
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (bundle `synthetic-demo` digest `6d5990e0d8bd4b47…`)
- Policy OIDs: `2.23.140.1.5.1.3` — status: VERIFIED (SBR 7.1.6.1)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-mailbox-strict`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.16 (cabforum/smime@466cb409) §7.1.2.3 [VERIFIED_TEXT]
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native SBR strict rules + external-engine sbr_leaf_smime_mv_strict
  - gap: Other S/MIME validation types and generations are not implemented
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); CAA for email (SBR 3.2.2.3)

### `synthetic-demo-subordinate-ca` — SYNTHETIC demo: issuing / subordinate CA certificate

- Trust hierarchy: Root R1 > subordinate
- Authorized issuer: NIXI-SYNTHETIC Demo Root CA R1 (bundle `synthetic-demo` digest `6d5990e0d8bd4b47…`)
- Policy OIDs: none — status: NOT CHECKED
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `rfc5280-ca-certificate`, `platform-linking-certificate`
- Governing sources:
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (eff. 2026-10-04) [VERIFIED_TEXT]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — RFC 5280 CA rules + external-engine rfc5280_subordinate
  - gap: BR 7.1.2.x subordinate profiles (TLS/S-MIME specific) not encoded natively
- Obligations requiring evidence outside the linter: Key ceremony evidence; Cross-certificate disclosure (CCADB)

### `synthetic-demo-subscriber-crl` — SYNTHETIC demo: full CRL covering subscriber certificates

- Trust hierarchy: Issuing CA (G2)
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (bundle `synthetic-demo` digest `6d5990e0d8bd4b47…`)
- Policy OIDs: none — status: N/A
- Phases: PRE_SIGN, POST_SIGN; artifact types: CRL
- Overlays: `rfc5280-crl`, `cabf-tls-br-crl-subscriber`, `platform-linking-crl`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (eff. 2026-10-04) [VERIFIED_TEXT]
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — RFC 5280 + BR 7.2 CRL rules + external-engine tbr_crl
- Obligations requiring evidence outside the linter: Completeness of revoked entries vs CA database; Publication within 24h of revocation

### `synthetic-demo-tls-client` — SYNTHETIC demo: TLS client authentication certificate

- Trust hierarchy: Root R1 > Issuing CA (G2)
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (bundle `synthetic-demo` digest `6d5990e0d8bd4b47…`)
- Policy OIDs: none — status: NONE
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `platform-tls-client`
- Governing sources:
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — RFC 5280 rules + clientAuth EKU + external-engine rfc5280_leaf_tlsclient
- Obligations requiring evidence outside the linter: Subscriber identity validation per applicable CPS

### `synthetic-demo-tls-server-dv` — SYNTHETIC demo: publicly-trusted-style TLS server DV certificate / precertificate

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2)
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) (bundle `synthetic-demo` digest `6d5990e0d8bd4b47…`)
- Policy OIDs: `2.23.140.1.2.1` — status: VERIFIED (CA/B reserved OID, BR 7.1.6.1)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE, PRECERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-tls-br-subscriber`, `cabf-tls-br-dv`, `chrome-ct-policy`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (eff. 2026-10-04) [VERIFIED_TEXT]
  - Chrome Certificate Transparency Policy chromium/ct-policy@72e28560 §Embedded SCTs [VERIFIED_TEXT]
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native BR/RFC rules + external-engine tbr_leaf_tlsserver_dv; CT log verification not implemented
- Obligations requiring evidence outside the linter: Domain/IP control validation per BR 3.2.2.4/3.2.2.5 and CAA checking (BR 3.2.2.8); CSPRNG serial generation (BR 7.1.2.7); CT log submission and SCT verification against the trusted log list; Key compromise / weak-key blocklists beyond engines (BR 6.1.1.3); Audits (WebTrust/ETSI), CCADB disclosure, root program inclusion

### `synthetic-demo-tsa` — SYNTHETIC demo: time-stamping authority certificate

- Trust hierarchy: Root R1 > Issuing CA (G2)
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (bundle `synthetic-demo` digest `6d5990e0d8bd4b47…`)
- Policy OIDs: none — status: NONE REQUIRED BY RFC 3161
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `rfc3161-tsa`
- Governing sources:
  - RFC 3161 August 2001 §2.3 [UNVERIFIED]
  - CA/B Forum Code Signing Baseline Requirements 3.11.0 (cabforum/code-signing@cbf97739) §7.1.2.3 [VERIFIED_TEXT]
  - RFC 5280 May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — RFC 3161 EKU rule + external-engine csbr_leaf_timestamping
  - gap: CSBR TSA validity and key-size rules not encoded natively
- Obligations requiring evidence outside the linter: TSA clock accuracy and audit (CSBR 6.8)

## Candidate families not loaded as profiles (NOT_IMPLEMENTED)

| Candidate | Source | Why not implemented |
|---|---|---|
| TLS server EV (and EV precertificate) | CA/B EV Guidelines | EVG not loaded; EV subject/jurisdiction rules not encoded |
| TLS server IV | BR 7.1.2.7.3 | IV subject table not encoded |
| S/MIME mailbox legacy/multipurpose; organization-, sponsor-, individual-validated (all generations) | SBR 1.0.16 7.1.2.3, 7.1.6.1 | Only mailbox-validated strict signing-only is encoded |
| S/MIME strict key-management (encryption) and dual-use | SBR 7.1.2.3(e) | KU variants not yet bound as profiles |
| EV code signing | CSBR 2.23.140.1.3 | EV subject rules not encoded |
| DSC organisational/government/other classes; DSC encryption for organisations | CCA IOG (text unavailable) | Profile variants cannot be verified without the CCA IOG text |
| eSign variants (e.g. organisational eSign, assurance levels) | CCA eSign guidelines (text unavailable) | Variants and OIDs unverified |
| Cross-certificates (TLS/S/MIME specific BR 7.1.2.2 profiles) | BR 7.1.2.2 | Only the generic RFC 5280 CA profile is encoded |
| Precertificate Signing Certificates | BR 7.1.2.4 / RFC 6962 | Not supported; LINK-PRECERT-FINAL-MATCH rejects precerts from a different issuer |
