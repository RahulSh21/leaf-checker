# Profile coverage matrix

Generated from policy `2026.11.28-1` (sha256 `a28f79b7d03f4a23084228497e76abd065bca6c068e8bf0b55302de7f0834a3b`) by `scripts/gen-matrices.py`. Authorization status and implementation status are independent; activation is PRODUCTION only when the issuer is AUTHORIZED for the exact profile **and** implementation is VERIFIED. No NIXI profile meets that today.

## Summary

| Profile | Family | Trust program | Types / phases | Authorization | Implementation | Activation | Native bindings | Required engines |
|---|---|---|---|---|---|---|---|---|
| `nixi-code-signing-ev`@2026.11.1 | code-signing | PUBLIC_CODESIGNING | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 41 | external-engine:csbr_leaf_codesigning_ev [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-code-signing-ov`@2026.11.1 | code-signing | PUBLIC_CODESIGNING | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 40 | external-engine:csbr_leaf_codesigning_ov [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-ocsp-responder-cert`@2026.11.1 | ocsp-responder | PUBLIC_WEBPKI | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 33 | external-engine:tbr_leaf_ocspsigning [certlint, dwklint, linter-a, linter-b, rocacheck, x509lint] |
| `nixi-ocsp-response`@2026.11.1 | ocsp | PUBLIC_WEBPKI | OCSP_RESPONSE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 10 | external-engine:tbr_ocspresponse [linter-a, linter-b] |
| `nixi-precert-signing-ca`@2026.11.1 | ca | PUBLIC_WEBPKI | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 33 | external-engine:tbr_subordinate_precertsigning [certlint, ctlint, dwklint, linter-a, linter-b, rocacheck, x509lint] |
| `nixi-smime-iv-legacy`@2026.11.1 | smime | PUBLIC_SMIME | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 45 | external-engine:sbr_leaf_smime_iv_legacy [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-smime-iv-multipurpose`@2026.11.1 | smime | PUBLIC_SMIME | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 45 | external-engine:sbr_leaf_smime_iv_multipurpose [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-smime-iv-strict`@2026.11.1 | smime | PUBLIC_SMIME | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 44 | external-engine:sbr_leaf_smime_iv_strict [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-smime-mv-legacy`@2026.11.1 | smime | PUBLIC_SMIME | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 45 | external-engine:sbr_leaf_smime_mv_legacy [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-smime-mv-multipurpose`@2026.11.1 | smime | PUBLIC_SMIME | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 45 | external-engine:sbr_leaf_smime_mv_multipurpose [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-smime-mv-strict`@2026.11.1 | smime | PUBLIC_SMIME | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 44 | external-engine:sbr_leaf_smime_mv_strict [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-smime-ov-legacy`@2026.11.1 | smime | PUBLIC_SMIME | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 46 | external-engine:sbr_leaf_smime_ov_legacy [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-smime-ov-multipurpose`@2026.11.1 | smime | PUBLIC_SMIME | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 46 | external-engine:sbr_leaf_smime_ov_multipurpose [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-smime-ov-strict`@2026.11.1 | smime | PUBLIC_SMIME | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 45 | external-engine:sbr_leaf_smime_ov_strict [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-smime-sv-legacy`@2026.11.1 | smime | PUBLIC_SMIME | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 45 | external-engine:sbr_leaf_smime_sv_legacy [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-smime-sv-multipurpose`@2026.11.1 | smime | PUBLIC_SMIME | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 45 | external-engine:sbr_leaf_smime_sv_multipurpose [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-smime-sv-strict`@2026.11.1 | smime | PUBLIC_SMIME | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 44 | external-engine:sbr_leaf_smime_sv_strict [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-subscriber-crl`@2026.11.1 | crl | PUBLIC_WEBPKI | CRL / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 23 | external-engine:tbr_crl [linter-a, linter-b] |
| `nixi-tls-client`@2026.11.1 | tls-client | PUBLIC_WEBPKI | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 26 | external-engine:rfc5280_leaf_tlsclient [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-tls-server-cca-ssl`@2026.11.1 | tls-server | CCA_INDIA_SSL | CERTIFICATE, PRECERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | PARTIAL | **UNAVAILABLE** | 24 | external-engine:rfc5280_leaf_tlsserver [dwklint, linter-a, linter-b, rocacheck] |
| `nixi-tls-server-dv`@2026.11.1 | tls-server | PUBLIC_WEBPKI | CERTIFICATE, PRECERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 56 | external-engine:tbr_leaf_tlsserver_dv/tbr_leaf_tlsserver_dv_precertificate [certlint, ctlint, dwklint, linter-a, linter-b, rocacheck, x509lint] |
| `nixi-tls-server-ev`@2026.11.1 | tls-server | PUBLIC_WEBPKI | CERTIFICATE, PRECERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 59 | external-engine:tevg_leaf_tlsserver_ev/tevg_leaf_tlsserver_ev_precertificate [certlint, ctlint, dwklint, linter-a, linter-b, rocacheck, x509lint] |
| `nixi-tls-server-iv`@2026.11.1 | tls-server | PUBLIC_WEBPKI | CERTIFICATE, PRECERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 57 | external-engine:tbr_leaf_tlsserver_iv/tbr_leaf_tlsserver_iv_precertificate [certlint, ctlint, dwklint, linter-a, linter-b, rocacheck, x509lint] |
| `nixi-tls-server-ov`@2026.11.1 | tls-server | PUBLIC_WEBPKI | CERTIFICATE, PRECERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 57 | external-engine:tbr_leaf_tlsserver_ov/tbr_leaf_tlsserver_ov_precertificate [certlint, ctlint, dwklint, linter-a, linter-b, rocacheck, x509lint] |
| `nixi-tsa`@2026.11.1 | timestamping | PUBLIC_CODESIGNING | CERTIFICATE / PRE_SIGN, POST_SIGN | EVIDENCE_MISSING | IMPLEMENTED_UNVERIFIED | **UNAVAILABLE** | 40 | external-engine:csbr_leaf_timestamping [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-ca-crl`@2026.11.1 | crl | SYNTHETIC_DEMO | CRL / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 22 | external-engine:tbr_arl [linter-a, linter-b] |
| `synthetic-demo-code-signing-ev`@2026.11.1 | code-signing | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 41 | external-engine:csbr_leaf_codesigning_ev [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-code-signing-ov`@2026.11.1 | code-signing | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 40 | external-engine:csbr_leaf_codesigning_ov [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-ocsp-responder-cert`@2026.11.1 | ocsp-responder | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 33 | external-engine:tbr_leaf_ocspsigning [certlint, dwklint, linter-a, linter-b, rocacheck, x509lint] |
| `synthetic-demo-ocsp-response`@2026.11.1 | ocsp | SYNTHETIC_DEMO | OCSP_RESPONSE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 10 | external-engine:tbr_ocspresponse [linter-a, linter-b] |
| `synthetic-demo-precert-signing-ca`@2026.11.1 | ca | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 33 | external-engine:tbr_subordinate_precertsigning [certlint, ctlint, dwklint, linter-a, linter-b, rocacheck, x509lint] |
| `synthetic-demo-root-ca`@2026.11.1 | ca | SYNTHETIC_DEMO | CERTIFICATE / POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 21 | external-engine:rfc5280_root [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-smime-iv-legacy`@2026.11.1 | smime | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 45 | external-engine:sbr_leaf_smime_iv_legacy [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-smime-iv-multipurpose`@2026.11.1 | smime | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 45 | external-engine:sbr_leaf_smime_iv_multipurpose [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-smime-iv-strict`@2026.11.1 | smime | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 44 | external-engine:sbr_leaf_smime_iv_strict [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-smime-mv-legacy`@2026.11.1 | smime | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 45 | external-engine:sbr_leaf_smime_mv_legacy [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-smime-mv-multipurpose`@2026.11.1 | smime | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 45 | external-engine:sbr_leaf_smime_mv_multipurpose [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-smime-mv-strict`@2026.11.1 | smime | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 44 | external-engine:sbr_leaf_smime_mv_strict [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-smime-ov-legacy`@2026.11.1 | smime | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 46 | external-engine:sbr_leaf_smime_ov_legacy [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-smime-ov-multipurpose`@2026.11.1 | smime | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 46 | external-engine:sbr_leaf_smime_ov_multipurpose [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-smime-ov-strict`@2026.11.1 | smime | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 45 | external-engine:sbr_leaf_smime_ov_strict [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-smime-sv-legacy`@2026.11.1 | smime | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 45 | external-engine:sbr_leaf_smime_sv_legacy [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-smime-sv-multipurpose`@2026.11.1 | smime | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 45 | external-engine:sbr_leaf_smime_sv_multipurpose [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-smime-sv-strict`@2026.11.1 | smime | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 44 | external-engine:sbr_leaf_smime_sv_strict [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-subordinate-ca`@2026.11.1 | ca | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 28 | external-engine:rfc5280_subordinate [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-subscriber-crl`@2026.11.1 | crl | SYNTHETIC_DEMO | CRL / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 23 | external-engine:tbr_crl [linter-a, linter-b] |
| `synthetic-demo-tls-client`@2026.11.1 | tls-client | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 26 | external-engine:rfc5280_leaf_tlsclient [dwklint, linter-a, linter-b, rocacheck] |
| `synthetic-demo-tls-server-dv`@2026.11.1 | tls-server | SYNTHETIC_DEMO | CERTIFICATE, PRECERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 56 | external-engine:tbr_leaf_tlsserver_dv/tbr_leaf_tlsserver_dv_precertificate [certlint, ctlint, dwklint, linter-a, linter-b, rocacheck, x509lint] |
| `synthetic-demo-tls-server-ev`@2026.11.1 | tls-server | SYNTHETIC_DEMO | CERTIFICATE, PRECERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 59 | external-engine:tevg_leaf_tlsserver_ev/tevg_leaf_tlsserver_ev_precertificate [certlint, ctlint, dwklint, linter-a, linter-b, rocacheck, x509lint] |
| `synthetic-demo-tls-server-iv`@2026.11.1 | tls-server | SYNTHETIC_DEMO | CERTIFICATE, PRECERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 57 | external-engine:tbr_leaf_tlsserver_iv/tbr_leaf_tlsserver_iv_precertificate [certlint, ctlint, dwklint, linter-a, linter-b, rocacheck, x509lint] |
| `synthetic-demo-tls-server-ov`@2026.11.1 | tls-server | SYNTHETIC_DEMO | CERTIFICATE, PRECERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 57 | external-engine:tbr_leaf_tlsserver_ov/tbr_leaf_tlsserver_ov_precertificate [certlint, ctlint, dwklint, linter-a, linter-b, rocacheck, x509lint] |
| `synthetic-demo-tsa`@2026.11.1 | timestamping | SYNTHETIC_DEMO | CERTIFICATE / PRE_SIGN, POST_SIGN | SYNTHETIC_DEMO_ONLY | IMPLEMENTED_UNVERIFIED | **SYNTHETIC_DEMO** | 40 | external-engine:csbr_leaf_timestamping [dwklint, linter-a, linter-b, rocacheck] |

## Per-profile detail

### `nixi-code-signing-ev` — NIXI candidate: EV code signing certificate

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.3`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-csbr-subscriber`, `cabf-csbr-ev`
- Governing sources:
  - CA/B Forum Code Signing Baseline Requirements 3.11.0 (cabforum/code-signing@cbf97739) §7.1 [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-code-signing-ev
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Organization/individual identity validation (CSBR 3.2); Subscriber key protection in hardware (CSBR 6.2.7.4); High-risk / signing service controls; EV identity verification (CSBR 3.2.2 / EVG)

### `nixi-code-signing-ov` — NIXI candidate: Code signing certificate (non-EV)

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.4.1`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-csbr-subscriber`, `cabf-csbr-ov`
- Governing sources:
  - CA/B Forum Code Signing Baseline Requirements 3.11.0 (cabforum/code-signing@cbf97739) §7.1 [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-code-signing-ov
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Organization/individual identity validation (CSBR 3.2); Subscriber key protection in hardware (CSBR 6.2.7.4); High-risk / signing service controls

### `nixi-ocsp-responder-cert` — NIXI candidate: Delegated OCSP responder certificate

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: none — status: N/A
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-tls-br-ocsp-responder`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.8 (eff. 2026-10-04) [VERIFIED_TEXT]
  - RFC 6960 June 2013 §4.2 [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-ocsp-responder-cert
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Responder key protection

### `nixi-ocsp-response` — NIXI candidate: OCSP response for subscriber certificates

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: none — status: N/A
- Phases: PRE_SIGN, POST_SIGN; artifact types: OCSP_RESPONSE
- Overlays: `rfc6960-ocsp`, `cabf-tls-br-ocsp`, `platform-linking-ocsp`
- Governing sources:
  - RFC 6960 June 2013 §4.2 [UNVERIFIED]
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §4.9.10 (eff. 2026-10-04) [VERIFIED_TEXT]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-ocsp-response
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Status correctness vs CA database; unassigned serial handling (BR 4.9.10)

### `nixi-precert-signing-ca` — NIXI candidate: Precertificate Signing CA certificate (BR 7.1.2.4; retired for public TLS from 2026-03-15)

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: none — status: N/A
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `rfc5280-ca-certificate`, `platform-linking-certificate`, `cabf-tls-br-precert-signing-ca`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.4 (eff. 2026-10-04) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-precert-signing-ca
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Key ceremony evidence; CCADB disclosure

### `nixi-smime-iv-legacy` — NIXI candidate: S/MIME Individual-validated Legacy

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.5.4.1`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-legacy`, `cabf-sbr-individual-legacy`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-smime-iv-legacy
  - gap: Legacy Generation issuance is prohibited from 2025-07-15 (SBR 7.1.6.1); profile kept for verification of earlier certificates
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `nixi-smime-iv-multipurpose` — NIXI candidate: S/MIME Individual-validated Multipurpose

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.5.4.2`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-multipurpose`, `cabf-sbr-individual-multipurpose`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-smime-iv-multipurpose
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `nixi-smime-iv-strict` — NIXI candidate: S/MIME Individual-validated Strict

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.5.4.3`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-strict`, `cabf-sbr-individual-strict`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-smime-iv-strict
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `nixi-smime-mv-legacy` — NIXI candidate: S/MIME Mailbox-validated Legacy

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.5.1.1`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-legacy`, `cabf-sbr-mailbox-legacy`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-smime-mv-legacy
  - gap: Legacy Generation issuance is prohibited from 2025-07-15 (SBR 7.1.6.1); profile kept for verification of earlier certificates
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `nixi-smime-mv-multipurpose` — NIXI candidate: S/MIME Mailbox-validated Multipurpose

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.5.1.2`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-multipurpose`, `cabf-sbr-mailbox-multipurpose`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-smime-mv-multipurpose
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `nixi-smime-mv-strict` — NIXI candidate: S/MIME Mailbox-validated Strict

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.5.1.3`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-strict`, `cabf-sbr-mailbox-strict`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-smime-mv-strict
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `nixi-smime-ov-legacy` — NIXI candidate: S/MIME Organization-validated Legacy

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.5.2.1`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-legacy`, `cabf-sbr-organization-legacy`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-smime-ov-legacy
  - gap: Legacy Generation issuance is prohibited from 2025-07-15 (SBR 7.1.6.1); profile kept for verification of earlier certificates
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `nixi-smime-ov-multipurpose` — NIXI candidate: S/MIME Organization-validated Multipurpose

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.5.2.2`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-multipurpose`, `cabf-sbr-organization-multipurpose`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-smime-ov-multipurpose
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `nixi-smime-ov-strict` — NIXI candidate: S/MIME Organization-validated Strict

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.5.2.3`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-strict`, `cabf-sbr-organization-strict`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-smime-ov-strict
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `nixi-smime-sv-legacy` — NIXI candidate: S/MIME Sponsor-validated Legacy

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.5.3.1`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-legacy`, `cabf-sbr-sponsor-legacy`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-smime-sv-legacy
  - gap: Legacy Generation issuance is prohibited from 2025-07-15 (SBR 7.1.6.1); profile kept for verification of earlier certificates
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `nixi-smime-sv-multipurpose` — NIXI candidate: S/MIME Sponsor-validated Multipurpose

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.5.3.2`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-multipurpose`, `cabf-sbr-sponsor-multipurpose`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-smime-sv-multipurpose
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `nixi-smime-sv-strict` — NIXI candidate: S/MIME Sponsor-validated Strict

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.5.3.3`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-strict`, `cabf-sbr-sponsor-strict`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-smime-sv-strict
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `nixi-subscriber-crl` — NIXI candidate: Full CRL covering subscriber certificates

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: none — status: N/A
- Phases: PRE_SIGN, POST_SIGN; artifact types: CRL
- Overlays: `rfc5280-crl`, `cabf-tls-br-crl-subscriber`, `platform-linking-crl`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §4.9.7, 7.2 (eff. 2026-10-04) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-subscriber-crl
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Completeness of revoked entries vs CA database; Publication within 24h of revocation

### `nixi-tls-client` — NIXI candidate: TLS client authentication certificate

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: none — status: N/A
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `platform-tls-client`
- Governing sources:
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-tls-client
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Subscriber identity validation per applicable CPS

### `nixi-tls-server-cca-ssl` — NIXI candidate: TLS server certificate under the CCA/RCAI SSL hierarchy

- Trust hierarchy: RCAI SSL Root (per RCAI SSL CPS) > NIXI SSL CA (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `CCA India PKI SSL policy OID: MISSING` — status: MISSING
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE, PRECERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`
- Governing sources:
  - CCA Guidelines for issuance of SSL certificates (CCA-SSL) 1.4 (Aug 2020) per search snippet §- (eff. 2020-08-01) [UNVERIFIED]
  - RCAI SSL Root CPS 4.6 (21 Jan 2026) per search snippet §- (eff. 2026-01-21) [UNVERIFIED]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: CCA approval of the NIXI SSL CPS
  - MISSING: CCA certification of the NIXI SSL CA certificate
  - MISSING: Full text of CCA-SSL v1.4 and RCAI SSL CPS v4.6 (unreachable from the build environment)
  - MISSING: Decision whether CA/B BR, EVG and CT requirements apply to the CCA SSL hierarchy
- Implementation: **PARTIAL** — RFC 5280 + linking rules only
  - gap: CCA-SSL validity, KU/EKU, subject and policy OID rules
- Obligations requiring evidence outside the linter: CCA SSL issuance from a separate offline system (CCA SSL FAQ, unverified)

### `nixi-tls-server-dv` — NIXI candidate: TLS server DV certificate / precertificate

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.2.1`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE, PRECERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-tls-br-subscriber`, `cabf-tls-br-dv`, `chrome-ct-policy`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (eff. 2026-10-04) [VERIFIED_TEXT]
  - Chrome Certificate Transparency Policy chromium/ct-policy@72e28560 §Embedded SCTs [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-tls-server-dv
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Domain/IP control validation per BR 3.2.2.4/3.2.2.5 and CAA checking (BR 3.2.2.8); CSPRNG serial generation (BR 7.1.2.7); CT log submission; currency of the pinned CT log list; Key compromise / weak-key blocklists beyond engines (BR 6.1.1.3); Audits (WebTrust/ETSI), CCADB disclosure, root program inclusion

### `nixi-tls-server-ev` — NIXI candidate: TLS server EV certificate / precertificate

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.1`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE, PRECERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-tls-br-subscriber`, `cabf-evg-subscriber`, `chrome-ct-policy`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.5 (eff. 2026-10-04) [VERIFIED_TEXT]
  - CA/B Forum EV Guidelines 2.0.4 (cabforum/servercert@3574ae80) §7.1 [VERIFIED_TEXT]
  - Chrome Certificate Transparency Policy chromium/ct-policy@72e28560 §Embedded SCTs [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-tls-server-ev
  - gap: Onion Domain Name validation (EVG Appendix B) is external evidence
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Domain/IP control validation per BR 3.2.2.4/3.2.2.5 and CAA checking (BR 3.2.2.8); CSPRNG serial generation (BR 7.1.2.7); CT log submission; currency of the pinned CT log list; Key compromise / weak-key blocklists beyond engines (BR 6.1.1.3); Audits (WebTrust/ETSI), CCADB disclosure, root program inclusion; EV verification of legal existence, identity, operational existence, signer authority (EVG 3.2); Disclosure of Registration/Incorporating Agencies (EVG 3.2.2.1.3)

### `nixi-tls-server-iv` — NIXI candidate: TLS server IV certificate / precertificate

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.2.3`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE, PRECERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-tls-br-subscriber`, `cabf-tls-br-iv`, `chrome-ct-policy`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (eff. 2026-10-04) [VERIFIED_TEXT]
  - Chrome Certificate Transparency Policy chromium/ct-policy@72e28560 §Embedded SCTs [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-tls-server-iv
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Domain/IP control validation per BR 3.2.2.4/3.2.2.5 and CAA checking (BR 3.2.2.8); CSPRNG serial generation (BR 7.1.2.7); CT log submission; currency of the pinned CT log list; Key compromise / weak-key blocklists beyond engines (BR 6.1.1.3); Audits (WebTrust/ETSI), CCADB disclosure, root program inclusion

### `nixi-tls-server-ov` — NIXI candidate: TLS server OV certificate / precertificate

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.2.2`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE, PRECERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-tls-br-subscriber`, `cabf-tls-br-ov`, `chrome-ct-policy`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (eff. 2026-10-04) [VERIFIED_TEXT]
  - Chrome Certificate Transparency Policy chromium/ct-policy@72e28560 §Embedded SCTs [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-tls-server-ov
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: Domain/IP control validation per BR 3.2.2.4/3.2.2.5 and CAA checking (BR 3.2.2.8); CSPRNG serial generation (BR 7.1.2.7); CT log submission; currency of the pinned CT log list; Key compromise / weak-key blocklists beyond engines (BR 6.1.1.3); Audits (WebTrust/ETSI), CCADB disclosure, root program inclusion

### `nixi-tsa` — NIXI candidate: Timestamp authority certificate

- Trust hierarchy: UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)
- Authorized issuer: UNKNOWN (no approved issuer bundle)
- Policy OIDs: `2.23.140.1.4.2`, `NIXI CPS OID: MISSING` — status: PARTIAL (CA/B OID verified; NIXI OID missing)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-csbr-subscriber`, `cabf-csbr-tsa`, `rfc3161-tsa`
- Governing sources:
  - CA/B Forum Code Signing Baseline Requirements 3.11.0 (cabforum/code-signing@cbf97739) §6.3.2, 7.1.2.3 [VERIFIED_TEXT]
  - RFC 3161 August 2001 §2.3 [UNVERIFIED]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - NIXI CA CP/CPS and profile specifications NOT SUPPLIED §- [UNVERIFIED]
- Authorization: **EVIDENCE_MISSING**
  - MISSING: Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)
  - MISSING: Approved certificate profile specification for this profile (field-by-field)
  - MISSING: Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile
  - MISSING: Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows
  - MISSING: Independent verification report of this profile's rule set against the approved specification
  - MISSING: Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)
  - MISSING: Current WebTrust/ETSI audit reports
- Implementation: **IMPLEMENTED_UNVERIFIED** — Same rules as synthetic-demo-tsa
  - gap: Not verified against an approved NIXI profile specification
- Obligations requiring evidence outside the linter: TSA clock accuracy and audit (CSBR 6.8); TSA key usage period: 15 months (CSBR 6.3.2)

### `synthetic-demo-ca-crl` — SYNTHETIC demo: CRL covering CA certificates (ARL)

- Trust hierarchy: Root R1
- Authorized issuer: NIXI-SYNTHETIC Demo Root CA R1 (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: none — status: N/A
- Phases: PRE_SIGN, POST_SIGN; artifact types: CRL
- Overlays: `rfc5280-crl`, `cabf-tls-br-crl-ca`, `platform-linking-crl`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §4.9.7, 7.2 (eff. 2026-10-04) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — RFC 5280 + BR 7.2 CA CRL rules + engine tbr_arl
- Obligations requiring evidence outside the linter: Completeness of revoked CA entries

### `synthetic-demo-code-signing-ev` — SYNTHETIC demo: EV code signing certificate

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: `2.23.140.1.3` — status: VERIFIED (CA/B reserved OID)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-csbr-subscriber`, `cabf-csbr-ev`
- Governing sources:
  - CA/B Forum Code Signing Baseline Requirements 3.11.0 (cabforum/code-signing@cbf97739) §7.1 [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native CSBR EV rules + engine csbr_leaf_codesigning_ev
- Obligations requiring evidence outside the linter: Organization/individual identity validation (CSBR 3.2); Subscriber key protection in hardware (CSBR 6.2.7.4); High-risk / signing service controls; EV identity verification (CSBR 3.2.2 / EVG)

### `synthetic-demo-code-signing-ov` — SYNTHETIC demo: Code signing certificate (non-EV)

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: `2.23.140.1.4.1` — status: VERIFIED (CA/B reserved OID)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-csbr-subscriber`, `cabf-csbr-ov`
- Governing sources:
  - CA/B Forum Code Signing Baseline Requirements 3.11.0 (cabforum/code-signing@cbf97739) §7.1 [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native CSBR rules + engine csbr_leaf_codesigning_ov
- Obligations requiring evidence outside the linter: Organization/individual identity validation (CSBR 3.2); Subscriber key protection in hardware (CSBR 6.2.7.4); High-risk / signing service controls

### `synthetic-demo-ocsp-responder-cert` — SYNTHETIC demo: Delegated OCSP responder certificate

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: none — status: N/A
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-tls-br-ocsp-responder`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.8 (eff. 2026-10-04) [VERIFIED_TEXT]
  - RFC 6960 June 2013 §4.2 [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — BR 7.1.2.8 rules + engine tbr_leaf_ocspsigning
- Obligations requiring evidence outside the linter: Responder key protection

### `synthetic-demo-ocsp-response` — SYNTHETIC demo: OCSP response for subscriber certificates

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: none — status: N/A
- Phases: PRE_SIGN, POST_SIGN; artifact types: OCSP_RESPONSE
- Overlays: `rfc6960-ocsp`, `cabf-tls-br-ocsp`, `platform-linking-ocsp`
- Governing sources:
  - RFC 6960 June 2013 §4.2 [UNVERIFIED]
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §4.9.10 (eff. 2026-10-04) [VERIFIED_TEXT]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — RFC 6960 + BR 4.9.10 rules + responder/CertID linking + engine tbr_ocspresponse
- Obligations requiring evidence outside the linter: Status correctness vs CA database; unassigned serial handling (BR 4.9.10)

### `synthetic-demo-precert-signing-ca` — SYNTHETIC demo: Precertificate Signing CA certificate (BR 7.1.2.4; retired for public TLS from 2026-03-15)

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: none — status: N/A
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `rfc5280-ca-certificate`, `platform-linking-certificate`, `cabf-tls-br-precert-signing-ca`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.4 (eff. 2026-10-04) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — BR 7.1.2.4 rules; the profile is retired from 2026-03-15 (POLICY-PROFILE-RETIRED)
- Obligations requiring evidence outside the linter: Key ceremony evidence; CCADB disclosure

### `synthetic-demo-root-ca` — SYNTHETIC demo: self-signed root CA certificate (post-sign only)

- Trust hierarchy: self-signed
- Authorized issuer: self (no approved issuer bundle)
- Policy OIDs: none — status: NOT CHECKED
- Phases: POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `rfc5280-ca-certificate`, `platform-linking-self-signed`
- Governing sources:
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — RFC 5280 CA rules + self-signature; PRE_SIGN approvals for roots are not supported (offline ceremony)
- Obligations requiring evidence outside the linter: Root key ceremony, root program inclusion

### `synthetic-demo-smime-iv-legacy` — SYNTHETIC demo: S/MIME Individual-validated Legacy

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: `2.23.140.1.5.4.1` — status: VERIFIED (CA/B reserved OID)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-legacy`, `cabf-sbr-individual-legacy`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native SBR rules (validation type x generation, signing/key-management/dual-use key usage) + engine sbr_leaf_smime_iv_legacy
  - gap: Legacy Generation issuance is prohibited from 2025-07-15 (SBR 7.1.6.1); profile kept for verification of earlier certificates
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `synthetic-demo-smime-iv-multipurpose` — SYNTHETIC demo: S/MIME Individual-validated Multipurpose

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: `2.23.140.1.5.4.2` — status: VERIFIED (CA/B reserved OID)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-multipurpose`, `cabf-sbr-individual-multipurpose`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native SBR rules (validation type x generation, signing/key-management/dual-use key usage) + engine sbr_leaf_smime_iv_multipurpose
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `synthetic-demo-smime-iv-strict` — SYNTHETIC demo: S/MIME Individual-validated Strict

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: `2.23.140.1.5.4.3` — status: VERIFIED (CA/B reserved OID)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-strict`, `cabf-sbr-individual-strict`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native SBR rules (validation type x generation, signing/key-management/dual-use key usage) + engine sbr_leaf_smime_iv_strict
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `synthetic-demo-smime-mv-legacy` — SYNTHETIC demo: S/MIME Mailbox-validated Legacy

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: `2.23.140.1.5.1.1` — status: VERIFIED (CA/B reserved OID)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-legacy`, `cabf-sbr-mailbox-legacy`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native SBR rules (validation type x generation, signing/key-management/dual-use key usage) + engine sbr_leaf_smime_mv_legacy
  - gap: Legacy Generation issuance is prohibited from 2025-07-15 (SBR 7.1.6.1); profile kept for verification of earlier certificates
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `synthetic-demo-smime-mv-multipurpose` — SYNTHETIC demo: S/MIME Mailbox-validated Multipurpose

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: `2.23.140.1.5.1.2` — status: VERIFIED (CA/B reserved OID)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-multipurpose`, `cabf-sbr-mailbox-multipurpose`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native SBR rules (validation type x generation, signing/key-management/dual-use key usage) + engine sbr_leaf_smime_mv_multipurpose
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `synthetic-demo-smime-mv-strict` — SYNTHETIC demo: S/MIME Mailbox-validated Strict

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: `2.23.140.1.5.1.3` — status: VERIFIED (CA/B reserved OID)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-strict`, `cabf-sbr-mailbox-strict`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native SBR rules (validation type x generation, signing/key-management/dual-use key usage) + engine sbr_leaf_smime_mv_strict
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `synthetic-demo-smime-ov-legacy` — SYNTHETIC demo: S/MIME Organization-validated Legacy

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: `2.23.140.1.5.2.1` — status: VERIFIED (CA/B reserved OID)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-legacy`, `cabf-sbr-organization-legacy`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native SBR rules (validation type x generation, signing/key-management/dual-use key usage) + engine sbr_leaf_smime_ov_legacy
  - gap: Legacy Generation issuance is prohibited from 2025-07-15 (SBR 7.1.6.1); profile kept for verification of earlier certificates
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `synthetic-demo-smime-ov-multipurpose` — SYNTHETIC demo: S/MIME Organization-validated Multipurpose

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: `2.23.140.1.5.2.2` — status: VERIFIED (CA/B reserved OID)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-multipurpose`, `cabf-sbr-organization-multipurpose`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native SBR rules (validation type x generation, signing/key-management/dual-use key usage) + engine sbr_leaf_smime_ov_multipurpose
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `synthetic-demo-smime-ov-strict` — SYNTHETIC demo: S/MIME Organization-validated Strict

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: `2.23.140.1.5.2.3` — status: VERIFIED (CA/B reserved OID)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-strict`, `cabf-sbr-organization-strict`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native SBR rules (validation type x generation, signing/key-management/dual-use key usage) + engine sbr_leaf_smime_ov_strict
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `synthetic-demo-smime-sv-legacy` — SYNTHETIC demo: S/MIME Sponsor-validated Legacy

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: `2.23.140.1.5.3.1` — status: VERIFIED (CA/B reserved OID)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-legacy`, `cabf-sbr-sponsor-legacy`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native SBR rules (validation type x generation, signing/key-management/dual-use key usage) + engine sbr_leaf_smime_sv_legacy
  - gap: Legacy Generation issuance is prohibited from 2025-07-15 (SBR 7.1.6.1); profile kept for verification of earlier certificates
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `synthetic-demo-smime-sv-multipurpose` — SYNTHETIC demo: S/MIME Sponsor-validated Multipurpose

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: `2.23.140.1.5.3.2` — status: VERIFIED (CA/B reserved OID)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-multipurpose`, `cabf-sbr-sponsor-multipurpose`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native SBR rules (validation type x generation, signing/key-management/dual-use key usage) + engine sbr_leaf_smime_sv_multipurpose
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `synthetic-demo-smime-sv-strict` — SYNTHETIC demo: S/MIME Sponsor-validated Strict

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: `2.23.140.1.5.3.3` — status: VERIFIED (CA/B reserved OID)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-sbr-subscriber`, `cabf-sbr-gen-strict`, `cabf-sbr-sponsor-strict`
- Governing sources:
  - CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 7.1.4.2 (eff. 2026-11-20) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native SBR rules (validation type x generation, signing/key-management/dual-use key usage) + engine sbr_leaf_smime_sv_strict
- Obligations requiring evidence outside the linter: Mailbox control validation (SBR 3.2.2); Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4); CAA for email (SBR 3.2.2.3); Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)

### `synthetic-demo-subordinate-ca` — SYNTHETIC demo: issuing / subordinate CA certificate

- Trust hierarchy: Root R1 > subordinate
- Authorized issuer: NIXI-SYNTHETIC Demo Root CA R1 (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: none — status: NOT CHECKED
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `rfc5280-ca-certificate`, `platform-linking-certificate`
- Governing sources:
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.10 (eff. 2026-10-04) [VERIFIED_TEXT]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — RFC 5280 CA rules + engine rfc5280_subordinate
  - gap: BR 7.1.2.x TLS/S-MIME specific subordinate profiles not encoded natively
- Obligations requiring evidence outside the linter: Key ceremony evidence; Cross-certificate disclosure (CCADB)

### `synthetic-demo-subscriber-crl` — SYNTHETIC demo: Full CRL covering subscriber certificates

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: none — status: N/A
- Phases: PRE_SIGN, POST_SIGN; artifact types: CRL
- Overlays: `rfc5280-crl`, `cabf-tls-br-crl-subscriber`, `platform-linking-crl`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §4.9.7, 7.2 (eff. 2026-10-04) [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — RFC 5280 + BR 7.2 CRL rules + engine tbr_crl
- Obligations requiring evidence outside the linter: Completeness of revoked entries vs CA database; Publication within 24h of revocation

### `synthetic-demo-tls-client` — SYNTHETIC demo: TLS client authentication certificate

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: none — status: N/A
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `platform-tls-client`
- Governing sources:
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — RFC 5280 rules + clientAuth EKU + engine rfc5280_leaf_tlsclient
- Obligations requiring evidence outside the linter: Subscriber identity validation per applicable CPS

### `synthetic-demo-tls-server-dv` — SYNTHETIC demo: TLS server DV certificate / precertificate

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: `2.23.140.1.2.1` — status: VERIFIED (CA/B reserved OID)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE, PRECERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-tls-br-subscriber`, `cabf-tls-br-dv`, `chrome-ct-policy`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (eff. 2026-10-04) [VERIFIED_TEXT]
  - Chrome Certificate Transparency Policy chromium/ct-policy@72e28560 §Embedded SCTs [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native BR rules + verified SCTs (pinned log list) + engine tbr_leaf_tlsserver_dv
- Obligations requiring evidence outside the linter: Domain/IP control validation per BR 3.2.2.4/3.2.2.5 and CAA checking (BR 3.2.2.8); CSPRNG serial generation (BR 7.1.2.7); CT log submission; currency of the pinned CT log list; Key compromise / weak-key blocklists beyond engines (BR 6.1.1.3); Audits (WebTrust/ETSI), CCADB disclosure, root program inclusion

### `synthetic-demo-tls-server-ev` — SYNTHETIC demo: TLS server EV certificate / precertificate

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: `2.23.140.1.1` — status: VERIFIED (CA/B reserved OID)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE, PRECERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-tls-br-subscriber`, `cabf-evg-subscriber`, `chrome-ct-policy`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.5 (eff. 2026-10-04) [VERIFIED_TEXT]
  - CA/B Forum EV Guidelines 2.0.4 (cabforum/servercert@3574ae80) §7.1 [VERIFIED_TEXT]
  - Chrome Certificate Transparency Policy chromium/ct-policy@72e28560 §Embedded SCTs [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native BR + EVG subject/extension rules + verified SCTs + engine tevg_leaf_tlsserver_ev
  - gap: Onion Domain Name validation (EVG Appendix B) is external evidence
- Obligations requiring evidence outside the linter: Domain/IP control validation per BR 3.2.2.4/3.2.2.5 and CAA checking (BR 3.2.2.8); CSPRNG serial generation (BR 7.1.2.7); CT log submission; currency of the pinned CT log list; Key compromise / weak-key blocklists beyond engines (BR 6.1.1.3); Audits (WebTrust/ETSI), CCADB disclosure, root program inclusion; EV verification of legal existence, identity, operational existence, signer authority (EVG 3.2); Disclosure of Registration/Incorporating Agencies (EVG 3.2.2.1.3)

### `synthetic-demo-tls-server-iv` — SYNTHETIC demo: TLS server IV certificate / precertificate

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: `2.23.140.1.2.3` — status: VERIFIED (CA/B reserved OID)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE, PRECERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-tls-br-subscriber`, `cabf-tls-br-iv`, `chrome-ct-policy`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (eff. 2026-10-04) [VERIFIED_TEXT]
  - Chrome Certificate Transparency Policy chromium/ct-policy@72e28560 §Embedded SCTs [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native BR rules + verified SCTs (pinned log list) + engine tbr_leaf_tlsserver_iv
- Obligations requiring evidence outside the linter: Domain/IP control validation per BR 3.2.2.4/3.2.2.5 and CAA checking (BR 3.2.2.8); CSPRNG serial generation (BR 7.1.2.7); CT log submission; currency of the pinned CT log list; Key compromise / weak-key blocklists beyond engines (BR 6.1.1.3); Audits (WebTrust/ETSI), CCADB disclosure, root program inclusion

### `synthetic-demo-tls-server-ov` — SYNTHETIC demo: TLS server OV certificate / precertificate

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: `2.23.140.1.2.2` — status: VERIFIED (CA/B reserved OID)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE, PRECERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-tls-br-subscriber`, `cabf-tls-br-ov`, `chrome-ct-policy`
- Governing sources:
  - CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (eff. 2026-10-04) [VERIFIED_TEXT]
  - Chrome Certificate Transparency Policy chromium/ct-policy@72e28560 §Embedded SCTs [VERIFIED_TEXT]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native BR rules + verified SCTs (pinned log list) + engine tbr_leaf_tlsserver_ov
- Obligations requiring evidence outside the linter: Domain/IP control validation per BR 3.2.2.4/3.2.2.5 and CAA checking (BR 3.2.2.8); CSPRNG serial generation (BR 7.1.2.7); CT log submission; currency of the pinned CT log list; Key compromise / weak-key blocklists beyond engines (BR 6.1.1.3); Audits (WebTrust/ETSI), CCADB disclosure, root program inclusion

### `synthetic-demo-tsa` — SYNTHETIC demo: Timestamp authority certificate

- Trust hierarchy: NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA
- Authorized issuer: NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA (bundle `synthetic-demo` digest `6aa724270d86aed7…`)
- Policy OIDs: `2.23.140.1.4.2` — status: VERIFIED (CA/B reserved OID)
- Phases: PRE_SIGN, POST_SIGN; artifact types: CERTIFICATE
- Overlays: `rfc5280-certificate`, `platform-linking-certificate`, `cabf-csbr-subscriber`, `cabf-csbr-tsa`, `rfc3161-tsa`
- Governing sources:
  - CA/B Forum Code Signing Baseline Requirements 3.11.0 (cabforum/code-signing@cbf97739) §6.3.2, 7.1.2.3 [VERIFIED_TEXT]
  - RFC 3161 August 2001 §2.3 [UNVERIFIED]
  - RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]
- Authorization: **SYNTHETIC_DEMO_ONLY**
  - evidence: Synthetic hierarchy generated by DemoPkiGenerator; not a real CA
- Implementation: **IMPLEMENTED_UNVERIFIED** — Native CSBR TSA rules + engine csbr_leaf_timestamping
- Obligations requiring evidence outside the linter: TSA clock accuracy and audit (CSBR 6.8); TSA key usage period: 15 months (CSBR 6.3.2)

## Out of scope or not implemented

| Item | Source | Status |
|---|---|---|
| DSC and eSign (CCA India) certificates | CCA IOG / eSign guidelines | Out of scope for this product (TLS, EV, code signing, S/MIME, CT only) |
| Cross-certificates and TLS/S-MIME specific subordinate CA profiles | BR 7.1.2.2, 7.1.2.10; SBR 7.1.2.2 | Only the generic RFC 5280 CA profile is encoded natively; the engine checks rfc5280_subordinate |
| Onion domain names in EV certificates | EVG Appendix B / BR Appendix C | EV profile rejects wildcards except .onion; onion validation evidence is external |
| CT log submission and log inclusion proofs | RFC 6962 4.5/4.6, Chrome CT policy | SCT signatures and log states are verified; inclusion (audit) proofs are not fetched |
| Mozilla / Apple / Microsoft root-program specific rules | Root store policies | Not encoded beyond what the BRs and linters check |
| Code-signing signing-service and key-protection obligations | CSBR 6.2.7 | Process obligations, external evidence |
