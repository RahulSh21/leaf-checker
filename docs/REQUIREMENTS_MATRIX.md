# Requirement-to-rule matrix

Generated from policy `2026.11.28-1` by `scripts/gen-matrices.py`. Each row is one overlay binding: a requirement from one source revision bound to one stable rule ID, with its severity (ERROR/FATAL = blocking, WARNING = non-blocking), effective window and time basis. `[VERIFIED_TEXT]` = checked against the source text for this release; `[UNVERIFIED]` = cited from knowledge or a search snippet and must be re-verified.

## Overlay `cabf-csbr-ev` — Code Signing BR EV code signing certificate

Source: CA/B Forum Code Signing Baseline Requirements 3.11.0 (cabforum/code-signing@cbf97739) §7.1.4.2.2, 7.1.4.2.4, 7.1.6 [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_CODESIGNING, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 6.3.2 | Validity period does not exceed the profile maximum in effect | `VALIDITY-MAX` | ERROR | — → 2026-03-01T00:00:00Z (NOT_BEFORE) | `{"maxMonths":39}` | CertificateRulesTest#validityMaximum<br>CertificateRulesTest#validityMaximumEffectiveDateBoundary |
| 6.3.2 | Validity period does not exceed the profile maximum in effect | `VALIDITY-MAX` | ERROR | 2026-03-01T00:00:00Z → — (NOT_BEFORE) | `{"maxDays":460}` | CertificateRulesTest#validityMaximum<br>CertificateRulesTest#validityMaximumEffectiveDateBoundary |
| 7.1.2.3(f) | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","required":["1.3.6.1.5.5.7.3.3"],"permitted":["1.3.6.1.4.1.311.10.3.13","1.3.6.1.5.5.7.3.4","1.3.6.1.4.1.311.3.10.3.12"],"forbidden":["2.5…` | CertificateRulesTest#extendedKeyUsage |
| 7.1.2.3(f) (other values SHOULD NOT) | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | WARNING | — → — (ISSUANCE_TIME) | `{"presence":"MUST","required":["1.3.6.1.5.5.7.3.3"],"permitted":["1.3.6.1.4.1.311.10.3.13","1.3.6.1.5.5.7.3.4","1.3.6.1.4.1.311.3.10.3.12"],"forbidden":["2.5…` | CertificateRulesTest#extendedKeyUsage |
| 7.1.6.1, 7.1.6.4 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | 2026-09-15T00:00:00Z → — (NOT_BEFORE) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.3"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1"]}` | CertificateRulesTest#certificatePolicies |
| 7.1.4.2.2, 7.1.4.2.4 | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | ERROR | — → — (ISSUANCE_TIME) | `{"required":["2.5.4.3","2.5.4.10","2.5.4.15","1.3.6.1.4.1.311.60.2.1.3","2.5.4.5","2.5.4.6"],"requireOneOf":["2.5.4.8\|2.5.4.7"],"forbidden":["0.9.2342.19200…` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |
| 7.1.4.2.4(b,c) | businessCategory is one of the four EV values and jurisdictionCountryName is a two-letter code | `EV-BUSINESS-CATEGORY` | ERROR | — → — (ISSUANCE_TIME) | `{}` | SubjectRulesTest#evBusinessCategory |

## Overlay `cabf-csbr-ov` — Code Signing BR non-EV code signing certificate

Source: CA/B Forum Code Signing Baseline Requirements 3.11.0 (cabforum/code-signing@cbf97739) §7.1.4.2.2, 7.1.4.2.3, 7.1.6 [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_CODESIGNING, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 6.3.2 | Validity period does not exceed the profile maximum in effect | `VALIDITY-MAX` | ERROR | — → 2026-03-01T00:00:00Z (NOT_BEFORE) | `{"maxMonths":39}` | CertificateRulesTest#validityMaximum<br>CertificateRulesTest#validityMaximumEffectiveDateBoundary |
| 6.3.2 | Validity period does not exceed the profile maximum in effect | `VALIDITY-MAX` | ERROR | 2026-03-01T00:00:00Z → — (NOT_BEFORE) | `{"maxDays":460}` | CertificateRulesTest#validityMaximum<br>CertificateRulesTest#validityMaximumEffectiveDateBoundary |
| 7.1.2.3(f) | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","required":["1.3.6.1.5.5.7.3.3"],"permitted":["1.3.6.1.4.1.311.10.3.13","1.3.6.1.5.5.7.3.4","1.3.6.1.4.1.311.3.10.3.12"],"forbidden":["2.5…` | CertificateRulesTest#extendedKeyUsage |
| 7.1.2.3(f) (other values SHOULD NOT) | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | WARNING | — → — (ISSUANCE_TIME) | `{"presence":"MUST","required":["1.3.6.1.5.5.7.3.3"],"permitted":["1.3.6.1.4.1.311.10.3.13","1.3.6.1.5.5.7.3.4","1.3.6.1.4.1.311.3.10.3.12"],"forbidden":["2.5…` | CertificateRulesTest#extendedKeyUsage |
| 7.1.6.1, 7.1.6.4 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | 2026-09-15T00:00:00Z → — (NOT_BEFORE) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.4.1"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1"]}` | CertificateRulesTest#certificatePolicies |
| 7.1.4.2.2, 7.1.4.2.3 | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | ERROR | — → — (ISSUANCE_TIME) | `{"required":["2.5.4.3","2.5.4.10","2.5.4.6"],"requireOneOf":["2.5.4.8\|2.5.4.7"],"forbidden":["0.9.2342.19200300.100.1.25"],"atMostOnce":["2.5.4.3","2.5.4.10…` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |

## Overlay `cabf-csbr-subscriber` — Code Signing BR subscriber (code signing and timestamp) certificate

Source: CA/B Forum Code Signing Baseline Requirements 3.11.0 (cabforum/code-signing@cbf97739) §6.3.2, 7.1.2.3 [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_CODESIGNING, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 6.1.5.2 | Public key algorithm, parameters and size are permitted and well-formed | `ALG-SPKI-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d0101010500","301306072a8648ce3d020106082a8648ce3d030107","301006072a8648ce3d020106052b81040022","301006072a8648ce3d020…` | CertificateRulesTest#publicKeyRsaSize<br>CertificateRulesTest#publicKeyEcParams |
| 7.1.3.2 (PKCS#1 v1.5, RSASSA-PSS, ECDSA) | Signature AlgorithmIdentifier is an exact permitted encoding | `ALG-SIGNATURE-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d01010b0500","300d06092a864886f70d01010c0500","300d06092a864886f70d01010d0500","304106092a864886f70d01010a3034a00f300d0…` | CertificateRulesTest#signatureAlgorithmEncoding |
| 7.1.2.3(e) | keyUsage presence, criticality, encoding and bits match the profile | `X509-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","critical":true,"rsaPermitted":["digitalSignature","nonRepudiation","keyEncipherment","dataEncipherment","keyAgreement"],"rsaRequired":["d…` | CertificateRulesTest#keyUsage<br>CertificateRulesTest#keyUsageEcEncipherment |
| 7.1.2.3(e) (other bits SHOULD NOT) | keyUsage presence, criticality, encoding and bits match the profile | `X509-KEY-USAGE` | WARNING | — → — (ISSUANCE_TIME) | `{"presence":"MUST","critical":true,"rsaPermitted":["digitalSignature"],"rsaRequired":["digitalSignature"],"ecPermitted":["digitalSignature"],"ecRequired":["d…` | CertificateRulesTest#keyUsage<br>CertificateRulesTest#keyUsageEcEncipherment |
| 7.1.2.3(b) | cRLDistributionPoints presence and form | `X509-CRL-DISTRIBUTION-POINTS` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST"}` | CertificateRulesTest#crlDistributionPoints |
| 7.1.2.3(c) | authorityInformationAccess uses only permitted methods and HTTP URIs | `X509-AIA` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","requireCaIssuers":true,"httpOnly":true}` | CertificateRulesTest#authorityInformationAccess |
| 7.1.2.3(g) | authorityKeyIdentifier presence and form | `X509-AUTHORITY-KEY-ID` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST"}` | CertificateRulesTest#authorityKeyIdentifier |
| 7.1.2.3(d) | basicConstraints matches the profile | `X509-BASIC-CONSTRAINTS` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MAY","ca":false,"pathLen":"absent"}` | CertificateRulesTest#basicConstraints |
| (BR 7.1.4.2 encodings, applied as guidance) | Subject attributes use BR 7.1.4.2 encodings, lengths and relative order | `SUBJECT-BR-ENCODING-ORDER` | WARNING | — → — (ISSUANCE_TIME) | `{}` | SubjectRulesTest#brEncodingOrder |
| 7.1 (serialNumber) | Serial number large enough to contain 64 bits of CSPRNG output | `BR-SERIAL-64BIT` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#serialEntropy |

## Overlay `cabf-csbr-tsa` — Code Signing BR timestamp authority certificate

Source: CA/B Forum Code Signing Baseline Requirements 3.11.0 (cabforum/code-signing@cbf97739) §6.3.2, 7.1.2.3(f) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_CODESIGNING, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 6.3.2 (Timestamp Certificate at most 135 months) | Validity period does not exceed the profile maximum in effect | `VALIDITY-MAX` | ERROR | — → — (NOT_BEFORE) | `{"maxMonths":135}` | CertificateRulesTest#validityMaximum<br>CertificateRulesTest#validityMaximumEffectiveDateBoundary |
| 7.1.2.3(f) | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","critical":true,"required":["1.3.6.1.5.5.7.3.8"],"permitted":[],"forbidden":["2.5.29.37.0","1.3.6.1.5.5.7.3.1"],"allowOthers":true}` | CertificateRulesTest#extendedKeyUsage |
| 7.1.2.3(f) (other values SHOULD NOT) | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | WARNING | — → — (ISSUANCE_TIME) | `{"presence":"MUST","required":["1.3.6.1.5.5.7.3.8"],"permitted":[],"allowOthers":false}` | CertificateRulesTest#extendedKeyUsage |
| 7.1.6.1, 7.1.6.4 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | 2026-09-15T00:00:00Z → — (NOT_BEFORE) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.4.2"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1"]}` | CertificateRulesTest#certificatePolicies |
| 7.1.4.2.2 | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | ERROR | — → — (ISSUANCE_TIME) | `{"required":["2.5.4.3"],"forbidden":["0.9.2342.19200300.100.1.25"]}` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |

## Overlay `cabf-evg-subscriber` — EV Guidelines subscriber (TLS) certificate

Source: CA/B Forum EV Guidelines 2.0.4 (cabforum/servercert@3574ae80) §7.1 [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| BR 7.1.2.7.5 / EVG 7.1.6.1 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.1"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1"]}` | CertificateRulesTest#certificatePolicies |
| EVG 7.1.2.1 (no wildcards except Onion; no IP addresses) | SAN contains only valid public dNSName/iPAddress identities | `TLS-SAN-IDENTITIES` | ERROR | — → — (ISSUANCE_TIME) | `{"allowWildcard":false,"wildcardOnionOnly":true,"allowIp":false}` | CertificateRulesTest#tlsSanIdentities<br>CertificateRulesTest#tlsSanWildcardAndIdn<br>CertificateRulesTest#tlsSanReservedIp |
| EVG 7.1.4.2 | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | ERROR | — → — (ISSUANCE_TIME) | `{"required":["2.5.4.10","2.5.4.15","1.3.6.1.4.1.311.60.2.1.3","2.5.4.5","2.5.4.6"],"requireOneOf":["2.5.4.8\|2.5.4.7"],"forbidden":["2.5.4.11"],"allowOnly":[…` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |
| EVG 7.1.4.2.3, 7.1.4.2.4 | businessCategory is one of the four EV values and jurisdictionCountryName is a two-letter code | `EV-BUSINESS-CATEGORY` | ERROR | — → — (ISSUANCE_TIME) | `{}` | SubjectRulesTest#evBusinessCategory |
| EVG 7.1.2.2, 7.1.4.2.8 | organizationIdentifier follows the Registration Scheme syntax (and matches the CABF extension) | `SUBJECT-ORGANIZATION-IDENTIFIER` | ERROR | — → — (ISSUANCE_TIME) | `{"requireCabfExtension":true}` | SubjectRulesTest#organizationIdentifier |
| EVG 7.1.4.3(3) | cRLDistributionPoints presence and form | `X509-CRL-DISTRIBUTION-POINTS` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"BR_SUBSCRIBER","shortLivedMaxSeconds":0}` | CertificateRulesTest#crlDistributionPoints |

## Overlay `cabf-sbr-gen-legacy` — S/MIME BR Legacy generation

Source: CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 6.3.2 (eff. 2026-11-20) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_SMIME, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.6.1 | The certificate profile is no longer permitted by the governing source — _Legacy profiles remain for POST_SIGN verification and replay of certificates issued before 2025-07-15_ | `POLICY-PROFILE-RETIRED` | ERROR | 2025-07-15T00:00:00Z → — (ISSUANCE_TIME) | `{"reason":"SBR 7.1.6.1 (SMC08): effective July 15, 2025 S/MIME Subscriber Certificates SHALL NOT be issued using the Legacy Generation profiles"}` | CertificateRulesTest#profileRetired |
| 7.1.2.3(f) Legacy (other values MAY before 2027-07-01) | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | ERROR | — → 2027-07-01T00:00:00Z (NOT_BEFORE) | `{"presence":"MUST","required":["1.3.6.1.5.5.7.3.4"],"permitted":["1.3.6.1.5.5.7.3.2"],"forbidden":["1.3.6.1.5.5.7.3.1","1.3.6.1.5.5.7.3.3","1.3.6.1.5.5.7.3.8…` | CertificateRulesTest#extendedKeyUsage |
| 7.1.2.3(f) Legacy (SMC018, from 2027-07-01) | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | ERROR | 2027-07-01T00:00:00Z → — (NOT_BEFORE) | `{"presence":"MUST","required":["1.3.6.1.5.5.7.3.4"],"permitted":["1.3.6.1.5.5.7.3.2"],"forbidden":["1.3.6.1.5.5.7.3.1","1.3.6.1.5.5.7.3.3","1.3.6.1.5.5.7.3.8…` | CertificateRulesTest#extendedKeyUsage |
| 6.3.2 | Validity period does not exceed the profile maximum in effect | `VALIDITY-MAX` | ERROR | — → — (NOT_BEFORE) | `{"maxDays":1185}` | CertificateRulesTest#validityMaximum<br>CertificateRulesTest#validityMaximumEffectiveDateBoundary |
| 7.1.2.3(e) | S/MIME keyUsage matches a signing, key-management or dual-use pattern for the generation | `SMIME-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"generation":"LEGACY","usage":"ANY"}` | CertificateRulesTest#smimeKeyUsage |
| 7.1.2.3(b) | cRLDistributionPoints presence and form | `X509-CRL-DISTRIBUTION-POINTS` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","uriPolicy":"ONE_HTTP"}` | CertificateRulesTest#crlDistributionPoints |
| 7.1.2.3(c) | authorityInformationAccess uses only permitted methods and HTTP URIs | `X509-AIA` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MAY","uriPolicy":"ONE_HTTP","httpOnly":false}` | CertificateRulesTest#authorityInformationAccess |
| 7.1.2.3(c) (SHOULD; caIssuers SHOULD) | authorityInformationAccess uses only permitted methods and HTTP URIs | `X509-AIA` | WARNING | — → — (ISSUANCE_TIME) | `{"presence":"MAY","requireCaIssuers":true,"uriPolicy":"ONE_HTTP","httpOnly":false}` | CertificateRulesTest#authorityInformationAccess |
| 7.1.4.2.1 | S/MIME mailbox identities are well-formed (incl. internationalised addresses) | `SMIME-MAILBOX-IDENTITIES` | ERROR | — → — (ISSUANCE_TIME) | `{"requireMailbox":true,"allowOtherNameTypes":true}` | CertificateRulesTest#smimeMailbox |

## Overlay `cabf-sbr-gen-multipurpose` — S/MIME BR Multipurpose generation

Source: CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 6.3.2 (eff. 2026-11-20) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_SMIME, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.2.3(f) Multipurpose (other values MAY before 2027-07-01) | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | ERROR | — → 2027-07-01T00:00:00Z (NOT_BEFORE) | `{"presence":"MUST","required":["1.3.6.1.5.5.7.3.4"],"permitted":["1.3.6.1.5.5.7.3.2"],"forbidden":["1.3.6.1.5.5.7.3.1","1.3.6.1.5.5.7.3.3","1.3.6.1.5.5.7.3.8…` | CertificateRulesTest#extendedKeyUsage |
| 7.1.2.3(f) Multipurpose (SMC018, from 2027-07-01) | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | ERROR | 2027-07-01T00:00:00Z → — (NOT_BEFORE) | `{"presence":"MUST","required":["1.3.6.1.5.5.7.3.4"],"permitted":["1.3.6.1.5.5.7.3.2"],"forbidden":["1.3.6.1.5.5.7.3.1","1.3.6.1.5.5.7.3.3","1.3.6.1.5.5.7.3.8…` | CertificateRulesTest#extendedKeyUsage |
| 6.3.2 | Validity period does not exceed the profile maximum in effect | `VALIDITY-MAX` | ERROR | — → — (NOT_BEFORE) | `{"maxDays":825}` | CertificateRulesTest#validityMaximum<br>CertificateRulesTest#validityMaximumEffectiveDateBoundary |
| 7.1.2.3(e) | S/MIME keyUsage matches a signing, key-management or dual-use pattern for the generation | `SMIME-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"generation":"MULTIPURPOSE","usage":"ANY"}` | CertificateRulesTest#smimeKeyUsage |
| 7.1.2.3(b) | cRLDistributionPoints presence and form | `X509-CRL-DISTRIBUTION-POINTS` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","uriPolicy":"ALL_HTTP"}` | CertificateRulesTest#crlDistributionPoints |
| 7.1.2.3(c) | authorityInformationAccess uses only permitted methods and HTTP URIs | `X509-AIA` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MAY","uriPolicy":"ALL_HTTP","httpOnly":true}` | CertificateRulesTest#authorityInformationAccess |
| 7.1.2.3(c) (SHOULD; caIssuers SHOULD) | authorityInformationAccess uses only permitted methods and HTTP URIs | `X509-AIA` | WARNING | — → — (ISSUANCE_TIME) | `{"presence":"MAY","requireCaIssuers":true,"uriPolicy":"ALL_HTTP","httpOnly":true}` | CertificateRulesTest#authorityInformationAccess |
| 7.1.4.2.1 | S/MIME mailbox identities are well-formed (incl. internationalised addresses) | `SMIME-MAILBOX-IDENTITIES` | ERROR | — → — (ISSUANCE_TIME) | `{"requireMailbox":true,"allowOtherNameTypes":true}` | CertificateRulesTest#smimeMailbox |
| 7.1.2.3(j), (m) | Profile-forbidden extensions are absent | `X509-EXT-FORBIDDEN` | ERROR | — → — (ISSUANCE_TIME) | `{"oids":["2.5.29.9"]}` | CertificateRulesTest#forbiddenExtension |

## Overlay `cabf-sbr-gen-strict` — S/MIME BR Strict generation

Source: CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 6.3.2 (eff. 2026-11-20) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_SMIME, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.2.3(f) Strict | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","required":["1.3.6.1.5.5.7.3.4"],"permitted":[],"forbidden":["1.3.6.1.5.5.7.3.1","1.3.6.1.5.5.7.3.3","1.3.6.1.5.5.7.3.8","2.5.29.37.0"],"a…` | CertificateRulesTest#extendedKeyUsage |
| 6.3.2 | Validity period does not exceed the profile maximum in effect | `VALIDITY-MAX` | ERROR | — → — (NOT_BEFORE) | `{"maxDays":825}` | CertificateRulesTest#validityMaximum<br>CertificateRulesTest#validityMaximumEffectiveDateBoundary |
| 7.1.2.3(e) | S/MIME keyUsage matches a signing, key-management or dual-use pattern for the generation | `SMIME-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"generation":"STRICT","usage":"ANY"}` | CertificateRulesTest#smimeKeyUsage |
| 7.1.2.3(b) | cRLDistributionPoints presence and form | `X509-CRL-DISTRIBUTION-POINTS` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","uriPolicy":"ALL_HTTP"}` | CertificateRulesTest#crlDistributionPoints |
| 7.1.2.3(c) | authorityInformationAccess uses only permitted methods and HTTP URIs | `X509-AIA` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MAY","uriPolicy":"ALL_HTTP","httpOnly":true}` | CertificateRulesTest#authorityInformationAccess |
| 7.1.2.3(c) (SHOULD; caIssuers SHOULD) | authorityInformationAccess uses only permitted methods and HTTP URIs | `X509-AIA` | WARNING | — → — (ISSUANCE_TIME) | `{"presence":"MAY","requireCaIssuers":true,"uriPolicy":"ALL_HTTP","httpOnly":true}` | CertificateRulesTest#authorityInformationAccess |
| 7.1.4.2.1 | S/MIME mailbox identities are well-formed (incl. internationalised addresses) | `SMIME-MAILBOX-IDENTITIES` | ERROR | — → — (ISSUANCE_TIME) | `{"requireMailbox":true,"allowOtherNameTypes":false}` | CertificateRulesTest#smimeMailbox |
| 7.1.2.3(j), (m) | Profile-forbidden extensions are absent | `X509-EXT-FORBIDDEN` | ERROR | — → — (ISSUANCE_TIME) | `{"oids":["2.5.29.9","1.2.840.113583.1.1.9.1","1.2.840.113583.1.1.9.2"]}` | CertificateRulesTest#forbiddenExtension |

## Overlay `cabf-sbr-individual-legacy` — S/MIME BR Individual-validated Legacy

Source: CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.4.2, 7.1.6.1 (eff. 2026-11-20) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_SMIME, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.6.1 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.5.4.1"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1","1.3.6.1.5.5.7.2…` | CertificateRulesTest#certificatePolicies |
| 7.1.4.2.6 | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | ERROR | — → — (ISSUANCE_TIME) | `{"required":[],"forbidden":["2.5.4.10","2.5.4.11","2.5.4.97"],"atMostOnce":["2.5.4.3","2.5.4.10","2.5.4.6","2.5.4.65"]}` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |
| 7.1.4.2.1, 7.1.4.2.2 | S/MIME commonName, pseudonym, personal name and emailAddress are consistent with the SAN | `SMIME-SUBJECT-CONSISTENCY` | ERROR | — → — (ISSUANCE_TIME) | `{"type":"INDIVIDUAL","requireNameOrPseudonym":false}` | SubjectRulesTest#smimeSubjectConsistency |
| 7.1.2.3(l) Legal Entity Identifier | Profile-forbidden extensions are absent | `X509-EXT-FORBIDDEN` | ERROR | — → — (ISSUANCE_TIME) | `{"oids":["1.3.6.1.4.1.52266.1","1.3.6.1.4.1.52266.2"]}` | CertificateRulesTest#forbiddenExtension |

## Overlay `cabf-sbr-individual-multipurpose` — S/MIME BR Individual-validated Multipurpose

Source: CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.4.2, 7.1.6.1 (eff. 2026-11-20) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_SMIME, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.6.1 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.5.4.2"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1","1.3.6.1.5.5.7.2…` | CertificateRulesTest#certificatePolicies |
| 7.1.4.2.6 | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | ERROR | — → — (ISSUANCE_TIME) | `{"required":[],"forbidden":["2.5.4.10","2.5.4.11","2.5.4.97"],"atMostOnce":["2.5.4.3","2.5.4.10","2.5.4.6","2.5.4.65"],"allowOnly":["2.5.4.3","2.5.4.42","2.5…` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |
| 7.1.4.2.1, 7.1.4.2.2 | S/MIME commonName, pseudonym, personal name and emailAddress are consistent with the SAN | `SMIME-SUBJECT-CONSISTENCY` | ERROR | — → — (ISSUANCE_TIME) | `{"type":"INDIVIDUAL","requireNameOrPseudonym":true}` | SubjectRulesTest#smimeSubjectConsistency |
| 7.1.2.3(l) Legal Entity Identifier | Profile-forbidden extensions are absent | `X509-EXT-FORBIDDEN` | ERROR | — → — (ISSUANCE_TIME) | `{"oids":["1.3.6.1.4.1.52266.1","1.3.6.1.4.1.52266.2"]}` | CertificateRulesTest#forbiddenExtension |

## Overlay `cabf-sbr-individual-strict` — S/MIME BR Individual-validated Strict

Source: CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.4.2, 7.1.6.1 (eff. 2026-11-20) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_SMIME, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.6.1 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.5.4.3"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1","1.3.6.1.5.5.7.2…` | CertificateRulesTest#certificatePolicies |
| 7.1.4.2.6 | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | ERROR | — → — (ISSUANCE_TIME) | `{"required":[],"forbidden":["2.5.4.10","2.5.4.11","2.5.4.97","2.5.4.9","2.5.4.17"],"atMostOnce":["2.5.4.3","2.5.4.10","2.5.4.6","2.5.4.65"],"allowOnly":["2.5…` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |
| 7.1.4.2.1, 7.1.4.2.2 | S/MIME commonName, pseudonym, personal name and emailAddress are consistent with the SAN | `SMIME-SUBJECT-CONSISTENCY` | ERROR | — → — (ISSUANCE_TIME) | `{"type":"INDIVIDUAL","requireNameOrPseudonym":true}` | SubjectRulesTest#smimeSubjectConsistency |
| 7.1.2.3(l) Legal Entity Identifier | Profile-forbidden extensions are absent | `X509-EXT-FORBIDDEN` | ERROR | — → — (ISSUANCE_TIME) | `{"oids":["1.3.6.1.4.1.52266.1","1.3.6.1.4.1.52266.2"]}` | CertificateRulesTest#forbiddenExtension |

## Overlay `cabf-sbr-mailbox-legacy` — S/MIME BR Mailbox-validated Legacy

Source: CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.4.2, 7.1.6.1 (eff. 2026-11-20) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_SMIME, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.6.1 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.5.1.1"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1","1.3.6.1.5.5.7.2…` | CertificateRulesTest#certificatePolicies |
| 7.1.4.2.3 | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | ERROR | — → — (ISSUANCE_TIME) | `{"required":[],"forbidden":[],"atMostOnce":["2.5.4.3","2.5.4.10","2.5.4.6","2.5.4.65"],"allowOnly":["2.5.4.3","2.5.4.5","1.2.840.113549.1.9.1"]}` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |
| 7.1.4.2.1, 7.1.4.2.2 | S/MIME commonName, pseudonym, personal name and emailAddress are consistent with the SAN | `SMIME-SUBJECT-CONSISTENCY` | ERROR | — → — (ISSUANCE_TIME) | `{"type":"MAILBOX","requireNameOrPseudonym":false}` | SubjectRulesTest#smimeSubjectConsistency |
| 7.1.2.3(l) Legal Entity Identifier | Profile-forbidden extensions are absent | `X509-EXT-FORBIDDEN` | ERROR | — → — (ISSUANCE_TIME) | `{"oids":["1.3.6.1.4.1.52266.1","1.3.6.1.4.1.52266.2"]}` | CertificateRulesTest#forbiddenExtension |

## Overlay `cabf-sbr-mailbox-multipurpose` — S/MIME BR Mailbox-validated Multipurpose

Source: CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.4.2, 7.1.6.1 (eff. 2026-11-20) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_SMIME, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.6.1 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.5.1.2"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1","1.3.6.1.5.5.7.2…` | CertificateRulesTest#certificatePolicies |
| 7.1.4.2.3 | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | ERROR | — → — (ISSUANCE_TIME) | `{"required":[],"forbidden":[],"atMostOnce":["2.5.4.3","2.5.4.10","2.5.4.6","2.5.4.65"],"allowOnly":["2.5.4.3","2.5.4.5","1.2.840.113549.1.9.1"]}` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |
| 7.1.4.2.1, 7.1.4.2.2 | S/MIME commonName, pseudonym, personal name and emailAddress are consistent with the SAN | `SMIME-SUBJECT-CONSISTENCY` | ERROR | — → — (ISSUANCE_TIME) | `{"type":"MAILBOX","requireNameOrPseudonym":false}` | SubjectRulesTest#smimeSubjectConsistency |
| 7.1.2.3(l) Legal Entity Identifier | Profile-forbidden extensions are absent | `X509-EXT-FORBIDDEN` | ERROR | — → — (ISSUANCE_TIME) | `{"oids":["1.3.6.1.4.1.52266.1","1.3.6.1.4.1.52266.2"]}` | CertificateRulesTest#forbiddenExtension |

## Overlay `cabf-sbr-mailbox-strict` — S/MIME BR Mailbox-validated Strict

Source: CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.4.2, 7.1.6.1 (eff. 2026-11-20) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_SMIME, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.6.1 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.5.1.3"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1","1.3.6.1.5.5.7.2…` | CertificateRulesTest#certificatePolicies |
| 7.1.4.2.3 | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | ERROR | — → — (ISSUANCE_TIME) | `{"required":[],"forbidden":[],"atMostOnce":["2.5.4.3","2.5.4.10","2.5.4.6","2.5.4.65"],"allowOnly":["2.5.4.3","2.5.4.5","1.2.840.113549.1.9.1"]}` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |
| 7.1.4.2.1, 7.1.4.2.2 | S/MIME commonName, pseudonym, personal name and emailAddress are consistent with the SAN | `SMIME-SUBJECT-CONSISTENCY` | ERROR | — → — (ISSUANCE_TIME) | `{"type":"MAILBOX","requireNameOrPseudonym":false}` | SubjectRulesTest#smimeSubjectConsistency |
| 7.1.2.3(l) Legal Entity Identifier | Profile-forbidden extensions are absent | `X509-EXT-FORBIDDEN` | ERROR | — → — (ISSUANCE_TIME) | `{"oids":["1.3.6.1.4.1.52266.1","1.3.6.1.4.1.52266.2"]}` | CertificateRulesTest#forbiddenExtension |

## Overlay `cabf-sbr-organization-legacy` — S/MIME BR Organization-validated Legacy

Source: CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.4.2, 7.1.6.1 (eff. 2026-11-20) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_SMIME, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.6.1 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.5.2.1"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1","1.3.6.1.5.5.7.2…` | CertificateRulesTest#certificatePolicies |
| 7.1.4.2.4 | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | ERROR | — → — (ISSUANCE_TIME) | `{"required":["2.5.4.10","2.5.4.97"],"forbidden":["2.5.4.42","2.5.4.4","2.5.4.65","2.5.4.12"],"atMostOnce":["2.5.4.3","2.5.4.10","2.5.4.6","2.5.4.65"]}` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |
| 7.1.4.2.1, 7.1.4.2.2 | S/MIME commonName, pseudonym, personal name and emailAddress are consistent with the SAN | `SMIME-SUBJECT-CONSISTENCY` | ERROR | — → — (ISSUANCE_TIME) | `{"type":"ORGANIZATION","requireNameOrPseudonym":false}` | SubjectRulesTest#smimeSubjectConsistency |
| 7.1.4.2.2(d) | organizationIdentifier follows the Registration Scheme syntax (and matches the CABF extension) | `SUBJECT-ORGANIZATION-IDENTIFIER` | ERROR | — → — (ISSUANCE_TIME) | `{"allowNoReference":true}` | SubjectRulesTest#organizationIdentifier |
| 7.1.2.3(l) Legal Entity Identifier | Profile-forbidden extensions are absent | `X509-EXT-FORBIDDEN` | ERROR | — → — (ISSUANCE_TIME) | `{"oids":["1.3.6.1.4.1.52266.2"]}` | CertificateRulesTest#forbiddenExtension |

## Overlay `cabf-sbr-organization-multipurpose` — S/MIME BR Organization-validated Multipurpose

Source: CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.4.2, 7.1.6.1 (eff. 2026-11-20) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_SMIME, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.6.1 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.5.2.2"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1","1.3.6.1.5.5.7.2…` | CertificateRulesTest#certificatePolicies |
| 7.1.4.2.4 | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | ERROR | — → — (ISSUANCE_TIME) | `{"required":["2.5.4.10","2.5.4.97"],"forbidden":["2.5.4.42","2.5.4.4","2.5.4.65","2.5.4.12"],"atMostOnce":["2.5.4.3","2.5.4.10","2.5.4.6","2.5.4.65"],"allowO…` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |
| 7.1.4.2.1, 7.1.4.2.2 | S/MIME commonName, pseudonym, personal name and emailAddress are consistent with the SAN | `SMIME-SUBJECT-CONSISTENCY` | ERROR | — → — (ISSUANCE_TIME) | `{"type":"ORGANIZATION","requireNameOrPseudonym":false}` | SubjectRulesTest#smimeSubjectConsistency |
| 7.1.4.2.2(d) | organizationIdentifier follows the Registration Scheme syntax (and matches the CABF extension) | `SUBJECT-ORGANIZATION-IDENTIFIER` | ERROR | — → — (ISSUANCE_TIME) | `{"allowNoReference":true}` | SubjectRulesTest#organizationIdentifier |
| 7.1.2.3(l) Legal Entity Identifier | Profile-forbidden extensions are absent | `X509-EXT-FORBIDDEN` | ERROR | — → — (ISSUANCE_TIME) | `{"oids":["1.3.6.1.4.1.52266.2"]}` | CertificateRulesTest#forbiddenExtension |

## Overlay `cabf-sbr-organization-strict` — S/MIME BR Organization-validated Strict

Source: CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.4.2, 7.1.6.1 (eff. 2026-11-20) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_SMIME, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.6.1 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.5.2.3"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1","1.3.6.1.5.5.7.2…` | CertificateRulesTest#certificatePolicies |
| 7.1.4.2.4 | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | ERROR | — → — (ISSUANCE_TIME) | `{"required":["2.5.4.10","2.5.4.97"],"forbidden":["2.5.4.42","2.5.4.4","2.5.4.65","2.5.4.12","2.5.4.9","2.5.4.17"],"atMostOnce":["2.5.4.3","2.5.4.10","2.5.4.6…` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |
| 7.1.4.2.1, 7.1.4.2.2 | S/MIME commonName, pseudonym, personal name and emailAddress are consistent with the SAN | `SMIME-SUBJECT-CONSISTENCY` | ERROR | — → — (ISSUANCE_TIME) | `{"type":"ORGANIZATION","requireNameOrPseudonym":false}` | SubjectRulesTest#smimeSubjectConsistency |
| 7.1.4.2.2(d) | organizationIdentifier follows the Registration Scheme syntax (and matches the CABF extension) | `SUBJECT-ORGANIZATION-IDENTIFIER` | ERROR | — → — (ISSUANCE_TIME) | `{"allowNoReference":true}` | SubjectRulesTest#organizationIdentifier |
| 7.1.2.3(l) Legal Entity Identifier | Profile-forbidden extensions are absent | `X509-EXT-FORBIDDEN` | ERROR | — → — (ISSUANCE_TIME) | `{"oids":["1.3.6.1.4.1.52266.2"]}` | CertificateRulesTest#forbiddenExtension |

## Overlay `cabf-sbr-sponsor-legacy` — S/MIME BR Sponsor-validated Legacy

Source: CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.4.2, 7.1.6.1 (eff. 2026-11-20) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_SMIME, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.6.1 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.5.3.1"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1","1.3.6.1.5.5.7.2…` | CertificateRulesTest#certificatePolicies |
| 7.1.4.2.5 | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | ERROR | — → — (ISSUANCE_TIME) | `{"required":["2.5.4.10","2.5.4.97"],"forbidden":[],"atMostOnce":["2.5.4.3","2.5.4.10","2.5.4.6","2.5.4.65"]}` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |
| 7.1.4.2.1, 7.1.4.2.2 | S/MIME commonName, pseudonym, personal name and emailAddress are consistent with the SAN | `SMIME-SUBJECT-CONSISTENCY` | ERROR | — → — (ISSUANCE_TIME) | `{"type":"SPONSOR","requireNameOrPseudonym":false}` | SubjectRulesTest#smimeSubjectConsistency |
| 7.1.4.2.2(d) | organizationIdentifier follows the Registration Scheme syntax (and matches the CABF extension) | `SUBJECT-ORGANIZATION-IDENTIFIER` | ERROR | — → — (ISSUANCE_TIME) | `{"allowNoReference":true}` | SubjectRulesTest#organizationIdentifier |

## Overlay `cabf-sbr-sponsor-multipurpose` — S/MIME BR Sponsor-validated Multipurpose

Source: CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.4.2, 7.1.6.1 (eff. 2026-11-20) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_SMIME, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.6.1 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.5.3.2"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1","1.3.6.1.5.5.7.2…` | CertificateRulesTest#certificatePolicies |
| 7.1.4.2.5 | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | ERROR | — → — (ISSUANCE_TIME) | `{"required":["2.5.4.10","2.5.4.97"],"forbidden":[],"atMostOnce":["2.5.4.3","2.5.4.10","2.5.4.6","2.5.4.65"],"allowOnly":["2.5.4.3","2.5.4.10","2.5.4.11","2.5…` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |
| 7.1.4.2.1, 7.1.4.2.2 | S/MIME commonName, pseudonym, personal name and emailAddress are consistent with the SAN | `SMIME-SUBJECT-CONSISTENCY` | ERROR | — → — (ISSUANCE_TIME) | `{"type":"SPONSOR","requireNameOrPseudonym":true}` | SubjectRulesTest#smimeSubjectConsistency |
| 7.1.4.2.2(d) | organizationIdentifier follows the Registration Scheme syntax (and matches the CABF extension) | `SUBJECT-ORGANIZATION-IDENTIFIER` | ERROR | — → — (ISSUANCE_TIME) | `{"allowNoReference":true}` | SubjectRulesTest#organizationIdentifier |

## Overlay `cabf-sbr-sponsor-strict` — S/MIME BR Sponsor-validated Strict

Source: CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.4.2, 7.1.6.1 (eff. 2026-11-20) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_SMIME, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.6.1 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.5.3.3"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1","1.3.6.1.5.5.7.2…` | CertificateRulesTest#certificatePolicies |
| 7.1.4.2.5 | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | ERROR | — → — (ISSUANCE_TIME) | `{"required":["2.5.4.10","2.5.4.97"],"forbidden":["2.5.4.9","2.5.4.17"],"atMostOnce":["2.5.4.3","2.5.4.10","2.5.4.6","2.5.4.65"],"allowOnly":["2.5.4.3","2.5.4…` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |
| 7.1.4.2.1, 7.1.4.2.2 | S/MIME commonName, pseudonym, personal name and emailAddress are consistent with the SAN | `SMIME-SUBJECT-CONSISTENCY` | ERROR | — → — (ISSUANCE_TIME) | `{"type":"SPONSOR","requireNameOrPseudonym":true}` | SubjectRulesTest#smimeSubjectConsistency |
| 7.1.4.2.2(d) | organizationIdentifier follows the Registration Scheme syntax (and matches the CABF extension) | `SUBJECT-ORGANIZATION-IDENTIFIER` | ERROR | — → — (ISSUANCE_TIME) | `{"allowNoReference":true}` | SubjectRulesTest#organizationIdentifier |

## Overlay `cabf-sbr-subscriber` — S/MIME BR subscriber certificate (all validation types and generations)

Source: CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3, 6.1.5 (eff. 2026-11-20) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_SMIME, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.3.2 | Signature AlgorithmIdentifier is an exact permitted encoding | `ALG-SIGNATURE-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d01010b0500","300d06092a864886f70d01010c0500","300d06092a864886f70d01010d0500","304106092a864886f70d01010a3034a00f300d0…` | CertificateRulesTest#signatureAlgorithmEncoding |
| 6.1.5 | Public key algorithm, parameters and size are permitted and well-formed | `ALG-SPKI-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d0101010500","301306072a8648ce3d020106082a8648ce3d030107","301006072a8648ce3d020106052b81040022","301006072a8648ce3d020…` | CertificateRulesTest#publicKeyRsaSize<br>CertificateRulesTest#publicKeyEcParams |
| 7.1.2.3(g) | authorityKeyIdentifier presence and form | `X509-AUTHORITY-KEY-ID` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST"}` | CertificateRulesTest#authorityKeyIdentifier |
| 7.1.2.3(d) | basicConstraints matches the profile | `X509-BASIC-CONSTRAINTS` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MAY","ca":false,"pathLen":"absent"}` | CertificateRulesTest#basicConstraints |
| 7.1.2.3(h) | subjectAltName presence and criticality | `X509-SAN-PRESENCE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST"}` | CertificateRulesTest#sanPresence |
| 7.1.2.3(n) (SHOULD be present) | subjectKeyIdentifier presence and value | `X509-SUBJECT-KEY-ID` | WARNING | — → — (ISSUANCE_TIME) | `{"presence":"MUST"}` | CertificateRulesTest#subjectKeyIdentifier |
| 7.1.2.3(e) (SHOULD be critical) | keyUsage presence, criticality, encoding and bits match the profile | `X509-KEY-USAGE` | WARNING | — → — (ISSUANCE_TIME) | `{"presence":"MUST","critical":true,"rsaPermitted":["digitalSignature","nonRepudiation","keyEncipherment","dataEncipherment"],"ecPermitted":["digitalSignature…` | CertificateRulesTest#keyUsage<br>CertificateRulesTest#keyUsageEcEncipherment |
| 7.1 (serialNumber) | Serial number large enough to contain 64 bits of CSPRNG output | `BR-SERIAL-64BIT` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#serialEntropy |

## Overlay `cabf-tls-br-crl-ca` — TLS BR CRL profile for CRLs covering CA certificates

Source: CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §4.9.7, 7.2 (eff. 2026-10-04) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, SYNTHETIC_DEMO, PUBLIC_SMIME, PUBLIC_CODESIGNING.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.3.2 | CRL signature AlgorithmIdentifier is an exact permitted encoding | `CRL-SIGNATURE-ALG-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d01010b0500","300d06092a864886f70d01010c0500","300d06092a864886f70d01010d0500","304106092a864886f70d01010a3034a00f300d0…` | RevocationRulesTest#crlSigAlgAllowed |
| 7.2.2 | CRL extensions are unique, DER and permitted | `CRL-EXTENSIONS` | ERROR | — → — (ISSUANCE_TIME) | `{"allowed":["2.5.29.35","2.5.29.20","2.5.29.28"]}` | RevocationRulesTest#crlExtensions |
| 7.2.2 CRLReasons | CRL entry reasonCode values are permitted | `CRL-ENTRY-REASON` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedReasons":["1","3","4","5","9"]}` | RevocationRulesTest#crlEntryReason |
| 7.2 (at most 12 months; 366 days used) | nextUpdate is present and within the maximum interval after thisUpdate | `CRL-NEXTUPDATE-INTERVAL` | ERROR | — → — (THIS_UPDATE) | `{"maxIntervalSeconds":31622400}` | RevocationRulesTest#crlNextUpdateInterval |
| 4.9.7 | CRL is current at the trusted evaluation time | `CRL-FRESHNESS` | ERROR | — → — (ISSUANCE_TIME) | `{"maxFutureSkewSeconds":300,"maxAgeSeconds":31622400}` | RevocationRulesTest#crlFreshness |
| 7.2.2.1 | IssuingDistributionPoint matches the declared CRL scope | `CRL-SCOPE-IDP` | ERROR | — → — (ISSUANCE_TIME) | `{"scope":"FULL"}` | RevocationRulesTest#crlScope |

## Overlay `cabf-tls-br-crl-subscriber` — TLS BR CRL profile for CRLs covering subscriber certificates

Source: CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §4.9.7, 7.2 (eff. 2026-10-04) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, SYNTHETIC_DEMO, PUBLIC_SMIME, PUBLIC_CODESIGNING.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.3.2 | CRL signature AlgorithmIdentifier is an exact permitted encoding | `CRL-SIGNATURE-ALG-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d01010b0500","300d06092a864886f70d01010c0500","300d06092a864886f70d01010d0500","304106092a864886f70d01010a3034a00f300d0…` | RevocationRulesTest#crlSigAlgAllowed |
| 7.2.2 | CRL extensions are unique, DER and permitted | `CRL-EXTENSIONS` | ERROR | — → — (ISSUANCE_TIME) | `{"allowed":["2.5.29.35","2.5.29.20","2.5.29.28"]}` | RevocationRulesTest#crlExtensions |
| 7.2.2 CRLReasons | CRL entry reasonCode values are permitted | `CRL-ENTRY-REASON` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedReasons":["1","3","4","5","9"]}` | RevocationRulesTest#crlEntryReason |
| 7.2 (nextUpdate at most 10 days) | nextUpdate is present and within the maximum interval after thisUpdate | `CRL-NEXTUPDATE-INTERVAL` | ERROR | — → — (THIS_UPDATE) | `{"maxIntervalSeconds":864000}` | RevocationRulesTest#crlNextUpdateInterval |
| 4.9.7 (update at least every 7 days) | CRL is current at the trusted evaluation time | `CRL-FRESHNESS` | ERROR | — → — (ISSUANCE_TIME) | `{"maxFutureSkewSeconds":300,"maxAgeSeconds":604800}` | RevocationRulesTest#crlFreshness |
| 7.2, 7.2.2.1 | IssuingDistributionPoint matches the declared CRL scope | `CRL-SCOPE-IDP` | ERROR | — → — (ISSUANCE_TIME) | `{"scope":"FULL"}` | RevocationRulesTest#crlScope |
| 7.2.2 (strictly increasing) | cRLNumber present, non-critical, in range and strictly increasing | `CRL-NUMBER` | ERROR | — → — (ISSUANCE_TIME) | `{"requirePrevious":true}` | RevocationRulesTest#crlNumber<br>RevocationRulesTest#crlNumberMonotonic |

## Overlay `cabf-tls-br-dv` — TLS BR Domain Validated subject and policy

Source: CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.2 (eff. 2026-10-04) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.2.7.2, 7.1.6.1 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.2.1"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1"]}` | CertificateRulesTest#certificatePolicies |
| 7.1.2.7.12, 3.2.2.6 | SAN contains only valid public dNSName/iPAddress identities | `TLS-SAN-IDENTITIES` | ERROR | — → — (ISSUANCE_TIME) | `{"allowWildcard":true,"allowIp":true}` | CertificateRulesTest#tlsSanIdentities<br>CertificateRulesTest#tlsSanWildcardAndIdn<br>CertificateRulesTest#tlsSanReservedIp |
| 7.1.2.7.2 (DV subject table) | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | ERROR | — → — (ISSUANCE_TIME) | `{"allowOnly":["2.5.4.6","2.5.4.3"],"atMostOnce":["2.5.4.6","2.5.4.3"]}` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |

## Overlay `cabf-tls-br-iv` — TLS BR Individual Validated subject and policy

Source: CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.3 (eff. 2026-10-04) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.2.7.3, 7.1.6.1 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.2.3"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1"]}` | CertificateRulesTest#certificatePolicies |
| 7.1.2.7.12, 3.2.2.6 | SAN contains only valid public dNSName/iPAddress identities | `TLS-SAN-IDENTITIES` | ERROR | — → — (ISSUANCE_TIME) | `{"allowWildcard":true,"allowIp":true}` | CertificateRulesTest#tlsSanIdentities<br>CertificateRulesTest#tlsSanWildcardAndIdn<br>CertificateRulesTest#tlsSanReservedIp |
| 7.1.2.7.3 (IV subject table) | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | ERROR | — → — (ISSUANCE_TIME) | `{"required":["2.5.4.6","2.5.4.4","2.5.4.42"],"requireOneOf":["2.5.4.8\|2.5.4.7"],"forbidden":["2.5.4.11"],"atMostOnce":["2.5.4.6","2.5.4.3","2.5.4.8","2.5.4.…` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |
| 7.1.2.7.3 (NOT RECOMMENDED attributes) | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | WARNING | — → — (ISSUANCE_TIME) | `{"forbidden":["2.5.4.17","2.5.4.9","2.5.4.10","2.5.4.3"],"allowOnly":["2.5.4.6","2.5.4.8","2.5.4.7","2.5.4.17","2.5.4.9","2.5.4.10","2.5.4.4","2.5.4.42","2.5…` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |

## Overlay `cabf-tls-br-ocsp-responder` — TLS BR OCSP responder certificate profile

Source: CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.8 (eff. 2026-10-04) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.2.8.5 | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","required":["1.3.6.1.5.5.7.3.9"],"permitted":[],"allowOthers":false}` | CertificateRulesTest#extendedKeyUsage |
| 7.1.2.8.7 | keyUsage presence, criticality, encoding and bits match the profile | `X509-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","critical":true,"rsaPermitted":["digitalSignature"],"rsaRequired":["digitalSignature"],"ecPermitted":["digitalSignature"],"ecRequired":["d…` | CertificateRulesTest#keyUsage<br>CertificateRulesTest#keyUsageEcEncipherment |
| 7.1.2.8.2, 7.1.2.8.6 | Profile-required extensions are present with required criticality | `X509-EXT-REQUIRED` | ERROR | — → — (ISSUANCE_TIME) | `{"oids":["1.3.6.1.5.5.7.48.1.5","2.5.29.35"],"nonCriticalOids":["1.3.6.1.5.5.7.48.1.5"]}` | CertificateRulesTest#requiredExtension |
| 7.1.2.8.2 | Profile-forbidden extensions are absent | `X509-EXT-FORBIDDEN` | ERROR | — → — (ISSUANCE_TIME) | `{"oids":["2.5.29.30","2.5.29.17","2.5.29.31"]}` | CertificateRulesTest#forbiddenExtension |
| 7.1.2.8.4 | basicConstraints matches the profile | `X509-BASIC-CONSTRAINTS` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MAY","ca":false,"critical":true,"pathLen":"absent"}` | CertificateRulesTest#basicConstraints |
| 7.1.2.8.1 | notBefore is close to the trusted signing time | `VALIDITY-NOTBEFORE-SIGNING-TIME` | ERROR | — → — (ISSUANCE_TIME) | `{"maxBackdateSeconds":86400,"maxFutureSeconds":0}` | CertificateRulesTest#notBeforeSkew |
| 7.1.2.8 | Serial number large enough to contain 64 bits of CSPRNG output | `BR-SERIAL-64BIT` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#serialEntropy |
| 7.1.3.2 | Signature AlgorithmIdentifier is an exact permitted encoding | `ALG-SIGNATURE-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d01010b0500","300d06092a864886f70d01010c0500","300d06092a864886f70d01010d0500","304106092a864886f70d01010a3034a00f300d0…` | CertificateRulesTest#signatureAlgorithmEncoding |
| 7.1.3.1 | Public key algorithm, parameters and size are permitted and well-formed | `ALG-SPKI-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d0101010500","301306072a8648ce3d020106082a8648ce3d030107","301006072a8648ce3d020106052b81040022","301006072a8648ce3d020…` | CertificateRulesTest#publicKeyRsaSize<br>CertificateRulesTest#publicKeyEcParams |

## Overlay `cabf-tls-br-ocsp` — TLS BR OCSP response requirements

Source: CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §4.9.9, 4.9.10, 7.3 (eff. 2026-10-04) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, SYNTHETIC_DEMO, PUBLIC_SMIME, PUBLIC_CODESIGNING.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 4.9.10 | Each SingleResponse has nextUpdate and an interval within bounds | `OCSP-VALIDITY-INTERVAL` | ERROR | — → — (PRODUCED_AT) | `{"minSeconds":28800,"maxSeconds":864000}` | RevocationRulesTest#ocspValidityInterval |
| 4.9.9 (no later than four days after thisUpdate) | producedAt/thisUpdate not in the future, response not stale or expired | `OCSP-FRESHNESS` | ERROR | — → — (ISSUANCE_TIME) | `{"maxFutureSkewSeconds":300,"maxAgeSeconds":345600}` | RevocationRulesTest#ocspFreshness |
| 7.1.3.2 | BasicOCSPResponse signatureAlgorithm is an exact permitted encoding | `OCSP-SIGNATURE-ALG-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d01010b0500","300d06092a864886f70d01010c0500","300d06092a864886f70d01010d0500","304106092a864886f70d01010a3034a00f300d0…` | RevocationRulesTest#ocspSigAlg |
| 7.3.2 | SingleResponses are within count limits and carry no reasonCode extension | `OCSP-SINGLE-RESPONSES` | ERROR | — → — (ISSUANCE_TIME) | `{"maxResponses":1}` | RevocationRulesTest#ocspSingleResponses |

## Overlay `cabf-tls-br-ov` — TLS BR Organization Validated subject and policy

Source: CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.4 (eff. 2026-10-04) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.2.7.4, 7.1.6.1 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.2.2"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1"]}` | CertificateRulesTest#certificatePolicies |
| 7.1.2.7.12, 3.2.2.6 | SAN contains only valid public dNSName/iPAddress identities | `TLS-SAN-IDENTITIES` | ERROR | — → — (ISSUANCE_TIME) | `{"allowWildcard":true,"allowIp":true}` | CertificateRulesTest#tlsSanIdentities<br>CertificateRulesTest#tlsSanWildcardAndIdn<br>CertificateRulesTest#tlsSanReservedIp |
| 7.1.2.7.4 (OV subject table) | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | ERROR | — → — (ISSUANCE_TIME) | `{"required":["2.5.4.6","2.5.4.10"],"requireOneOf":["2.5.4.8\|2.5.4.7"],"forbidden":["2.5.4.4","2.5.4.42","2.5.4.11"],"atMostOnce":["2.5.4.6","2.5.4.10","2.5.…` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |
| 7.1.2.7.4 (NOT RECOMMENDED attributes) | Subject attributes satisfy the profile's required/forbidden/permitted table | `SUBJECT-PROFILE` | WARNING | — → — (ISSUANCE_TIME) | `{"forbidden":["2.5.4.17","2.5.4.9","2.5.4.3"],"allowOnly":["0.9.2342.19200300.100.1.25","2.5.4.6","2.5.4.8","2.5.4.7","2.5.4.17","2.5.4.9","2.5.4.10","2.5.4.…` | SubjectRulesTest#subjectProfileRequiredAndForbidden<br>SubjectRulesTest#subjectProfileOneOfAndAllowOnly<br>SubjectRulesTest#subjectProfileMetadataOnly |

## Overlay `cabf-tls-br-precert-signing-ca` — TLS BR Technically Constrained Precertificate Signing CA (retired 2026-03-15)

Source: CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.4 (eff. 2026-10-04) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.2.4 | The certificate profile is no longer permitted by the governing source | `POLICY-PROFILE-RETIRED` | ERROR | 2026-03-15T00:00:00Z → — (ISSUANCE_TIME) | `{"reason":"BR 7.1.2.4: effective 2026-03-15 this Certificate Profile MUST NOT be used"}` | CertificateRulesTest#profileRetired |
| 7.1.2.4.2 | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","critical":false,"required":["1.3.6.1.4.1.11129.2.4.4"],"permitted":[],"allowOthers":false}` | CertificateRulesTest#extendedKeyUsage |
| 7.1.2.4.1 | Profile-required extensions are present with required criticality | `X509-EXT-REQUIRED` | ERROR | — → — (ISSUANCE_TIME) | `{"oids":["2.5.29.35","2.5.29.19","2.5.29.32","2.5.29.31","2.5.29.15","2.5.29.14","2.5.29.37"],"criticalOids":["2.5.29.19","2.5.29.15"],"nonCriticalOids":["2.…` | CertificateRulesTest#requiredExtension |
| 7.1.2.4 | Serial number large enough to contain 64 bits of CSPRNG output | `BR-SERIAL-64BIT` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#serialEntropy |
| 7.1.3.2 | Signature AlgorithmIdentifier is an exact permitted encoding | `ALG-SIGNATURE-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d01010b0500","300d06092a864886f70d01010c0500","300d06092a864886f70d01010d0500","304106092a864886f70d01010a3034a00f300d0…` | CertificateRulesTest#signatureAlgorithmEncoding |

## Overlay `cabf-tls-br-subscriber` — TLS BR subscriber (server) certificate profile

Source: CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (eff. 2026-10-04) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 6.3.2 | Validity period does not exceed the profile maximum in effect | `VALIDITY-MAX` | ERROR | — → 2026-03-15T00:00:00Z (NOT_BEFORE) | `{"maxDays":398}` | CertificateRulesTest#validityMaximum<br>CertificateRulesTest#validityMaximumEffectiveDateBoundary |
| 6.3.2 | Validity period does not exceed the profile maximum in effect | `VALIDITY-MAX` | ERROR | 2026-03-15T00:00:00Z → 2027-03-15T00:00:00Z (NOT_BEFORE) | `{"maxDays":200}` | CertificateRulesTest#validityMaximum<br>CertificateRulesTest#validityMaximumEffectiveDateBoundary |
| 6.3.2 | Validity period does not exceed the profile maximum in effect | `VALIDITY-MAX` | ERROR | 2027-03-15T00:00:00Z → 2029-03-15T00:00:00Z (NOT_BEFORE) | `{"maxDays":100}` | CertificateRulesTest#validityMaximum<br>CertificateRulesTest#validityMaximumEffectiveDateBoundary |
| 6.3.2 | Validity period does not exceed the profile maximum in effect | `VALIDITY-MAX` | ERROR | 2029-03-15T00:00:00Z → — (NOT_BEFORE) | `{"maxDays":47}` | CertificateRulesTest#validityMaximum<br>CertificateRulesTest#validityMaximumEffectiveDateBoundary |
| 7.1.2.7 (notBefore) | notBefore is close to the trusted signing time | `VALIDITY-NOTBEFORE-SIGNING-TIME` | ERROR | — → — (ISSUANCE_TIME) | `{"maxBackdateSeconds":172800,"maxFutureSeconds":172800}` | CertificateRulesTest#notBeforeSkew |
| 7.1.2.7 (serialNumber) | Serial number large enough to contain 64 bits of CSPRNG output | `BR-SERIAL-64BIT` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#serialEntropy |
| 7.1.3.2 (PKCS#1 v1.5, RSASSA-PSS, ECDSA) | Signature AlgorithmIdentifier is an exact permitted encoding | `ALG-SIGNATURE-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d01010b0500","300d06092a864886f70d01010c0500","300d06092a864886f70d01010d0500","304106092a864886f70d01010a3034a00f300d0…` | CertificateRulesTest#signatureAlgorithmEncoding |
| 6.1.5, 6.1.6, 7.1.3.1 | Public key algorithm, parameters and size are permitted and well-formed | `ALG-SPKI-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d0101010500","301306072a8648ce3d020106082a8648ce3d030107","301006072a8648ce3d020106052b81040022","301006072a8648ce3d020…` | CertificateRulesTest#publicKeyRsaSize<br>CertificateRulesTest#publicKeyEcParams |
| 7.1.2.7.11 | keyUsage presence, criticality, encoding and bits match the profile | `X509-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MAY","critical":true,"rsaPermitted":["digitalSignature","keyEncipherment","dataEncipherment"],"rsaRequireOneOf":["digitalSignature","keyEncipher…` | CertificateRulesTest#keyUsage<br>CertificateRulesTest#keyUsageEcEncipherment |
| 7.1.2.7.11 (SHOULD / NOT RECOMMENDED) | keyUsage presence, criticality, encoding and bits match the profile | `X509-KEY-USAGE` | WARNING | — → — (ISSUANCE_TIME) | `{"presence":"MUST","critical":true,"rsaPermitted":["digitalSignature","keyEncipherment"],"rsaRequired":["digitalSignature"],"ecPermitted":["digitalSignature"…` | CertificateRulesTest#keyUsage<br>CertificateRulesTest#keyUsageEcEncipherment |
| 7.1.2.7.10 | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","critical":false,"required":["1.3.6.1.5.5.7.3.1"],"permitted":["1.3.6.1.5.5.7.3.2"],"forbidden":["1.3.6.1.5.5.7.3.3","1.3.6.1.5.5.7.3.4","…` | CertificateRulesTest#extendedKeyUsage |
| 7.1.2.7.10 (any other value NOT RECOMMENDED) | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | WARNING | — → — (ISSUANCE_TIME) | `{"presence":"MUST","required":["1.3.6.1.5.5.7.3.1"],"permitted":["1.3.6.1.5.5.7.3.2"],"allowOthers":false}` | CertificateRulesTest#extendedKeyUsage |
| 7.1.2.7.8 | basicConstraints matches the profile | `X509-BASIC-CONSTRAINTS` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MAY","ca":false,"critical":true,"pathLen":"absent"}` | CertificateRulesTest#basicConstraints |
| 7.1.2.7.6 (NOT RECOMMENDED) | subjectKeyIdentifier presence and value | `X509-SUBJECT-KEY-ID` | WARNING | — → — (ISSUANCE_TIME) | `{"presence":"MUST_NOT"}` | CertificateRulesTest#subjectKeyIdentifier |
| 7.1.2.11.1 | authorityKeyIdentifier presence and form | `X509-AUTHORITY-KEY-ID` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST"}` | CertificateRulesTest#authorityKeyIdentifier |
| 7.1.2.7.12 | subjectAltName presence and criticality | `X509-SAN-PRESENCE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST"}` | CertificateRulesTest#sanPresence |
| 7.1.4.3 | commonName, if present, is one of the SAN values | `TLS-SUBJECT-CN-FROM-SAN` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#commonNameNotInSan |
| 7.1.4.2 | Subject attributes use BR 7.1.4.2 encodings, lengths and relative order | `SUBJECT-BR-ENCODING-ORDER` | ERROR | — → — (ISSUANCE_TIME) | `{}` | SubjectRulesTest#brEncodingOrder |
| 7.1.2.7.7 | authorityInformationAccess uses only permitted methods and HTTP URIs | `X509-AIA` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MAY","httpOnly":true}` | CertificateRulesTest#authorityInformationAccess |
| 7.1.2.7.7 (caIssuers SHOULD) | authorityInformationAccess uses only permitted methods and HTTP URIs | `X509-AIA` | WARNING | — → — (ISSUANCE_TIME) | `{"presence":"MAY","requireCaIssuers":true,"httpOnly":true}` | CertificateRulesTest#authorityInformationAccess |
| 7.1.2.11.2 / 1.6.1 | cRLDistributionPoints presence and form | `X509-CRL-DISTRIBUTION-POINTS` | ERROR | — → 2026-03-15T00:00:00Z (NOT_BEFORE) | `{"presence":"BR_SUBSCRIBER","shortLivedMaxSeconds":864000}` | CertificateRulesTest#crlDistributionPoints |
| 7.1.2.11.2 / 1.6.1 | cRLDistributionPoints presence and form | `X509-CRL-DISTRIBUTION-POINTS` | ERROR | 2026-03-15T00:00:00Z → — (NOT_BEFORE) | `{"presence":"BR_SUBSCRIBER","shortLivedMaxSeconds":604800}` | CertificateRulesTest#crlDistributionPoints |
| 7.1.2.7.6 | nameConstraints presence and form | `X509-NAME-CONSTRAINTS` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST_NOT"}` | CertificateRulesTest#nameConstraints |
| 7.1.2.9 / RFC 6962 3.1 | Precertificate poison is critical with an ASN.1 NULL value | `CT-PRECERT-POISON` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#precertPoison |
| 7.1.2.4 | Precertificate is not issued by a Precertificate Signing CA (prohibited from 2026-03-15) | `BR-NO-PRECERT-SIGNING-CA` | ERROR | 2026-03-15T00:00:00Z → — (ISSUANCE_TIME) | `{}` | CtRulesTest#precertSigningCaProhibited |
| 7.1.2.7.9 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1"]}` | CertificateRulesTest#certificatePolicies |

## Overlay `chrome-ct-policy` — Chrome CT policy: verified embedded SCTs and precertificate linkage

Source: Chrome Certificate Transparency Policy chromium/ct-policy@72e28560 §Embedded SCTs [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| Embedded SCTs (structure) | Final certificate embeds a well-formed SCT list with enough SCTs | `CT-EMBEDDED-SCTS` | ERROR | — → — (ISSUANCE_TIME) | `{"required":true,"minSctsShortLived":2,"minSctsLongLived":3,"shortLivedMaxDays":180}` | CertificateRulesTest#embeddedScts |
| Embedded SCTs (signatures, log states, operator diversity) | Embedded SCTs verify against the pinned CT log list and satisfy the CT policy | `CT-SCT-VERIFIED` | ERROR | — → — (ISSUANCE_TIME) | `{"minSctsShortLived":2,"minSctsLongLived":3,"shortLivedMaxDays":180,"minOperators":2,"countableStates":["qualified","usable","readonly","retired"],"currentSt…` | CtRulesTest#validSctsSatisfyPolicy<br>CtRulesTest#forgedSctFails<br>CtRulesTest#unknownLogsDoNotCount<br>CtRulesTest#operatorDiversity<br>CtRulesTest#sctAfterPrecertSigningCa |
| RFC 6962 3.1 | Final certificate TBS equals the precertificate TBS minus poison plus SCT list | `LINK-PRECERT-FINAL-MATCH` | ERROR | — → — (ISSUANCE_TIME) | `{"required":true,"allowPrecertSigningCert":true}` | LinkingRulesTest#precertMatches<br>LinkingRulesTest#precertMismatch<br>LinkingRulesTest#precertMissingIndeterminate<br>LinkingRulesTest#precertSigningCertificate |

## Overlay `platform-linking-certificate` — Certificate-to-issuer linking against the approved immutable bundle

Source: Leaf Checker platform controls 1.0 §docs/SOFTWARE_DOCUMENTATION.md [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_SSL, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
|  | Signer is an authorised CA in the approved immutable issuer bundle | `LINK-ISSUER-AUTHORIZED` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#unknownIssuerFails<br>LinkingRulesTest#ambiguousIssuerIndeterminate<br>LinkingRulesTest#rolloverWindow<br>LinkingRulesTest#declaredSignerMismatch |
| RFC 5280 7.1 / BR 7.1.4.1 | issuer is byte-for-byte identical to the issuing CA subject | `LINK-ISSUER-NAME-BYTES` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#issuerNameBytes |
| RFC 5280 4.2.1.1 | authorityKeyIdentifier equals the issuing CA subjectKeyIdentifier | `LINK-AKI-EQUALS-ISSUER-SKI` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#akiMismatch |
| RFC 5280 6.1.3 | Signature verifies under the issuing CA public key | `LINK-SIGNATURE-VALID` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#signatureVerifies<br>LinkingRulesTest#signatureWrongKey<br>LinkingRulesTest#rsaPssSignature |
| BR 7.1.3.2 | Signature algorithm is consistent with the issuer key type and curve | `LINK-SIGALG-MATCHES-ISSUER-KEY` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#sigAlgKeyMismatch |
| RFC 5280 4.2.1.9/6.1.4 | Issuer is a CA permitted to sign this artifact (BC, KU, pathLen, EKU chaining) | `LINK-ISSUER-CAN-SIGN` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#issuerNotCa<br>LinkingRulesTest#ekuChaining<br>LinkingRulesTest#pscOnlySignsPrecerts |
| RFC 5280 4.2.1.10 | Subject and SAN names satisfy name constraints of every CA on the path | `LINK-NAME-CONSTRAINTS` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#nameConstraintsViolation |
| RFC 5280 6.1 | PKIX path to an approved trust anchor validates at the trusted time | `LINK-PKIX-PATH` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#pathValid<br>LinkingRulesTest#pathExpiredIssuer |
| RFC 5280 6.1.3 | Certificate validity lies within the issuing CA validity | `LINK-VALIDITY-WITHIN-ISSUER` | WARNING | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#validityBeyondIssuer |
|  | Signed artifact is exactly what the pre-sign approval authorised | `LINK-APPROVAL-BINDING` | ERROR | — → — (ISSUANCE_TIME) | `{"required":true}` | LinkingRulesTest#approvalBinding<br>LinkingRulesTest#approvalTbsMismatch |

## Overlay `platform-linking-crl` — CRL-to-authorized-signer linking

Source: Leaf Checker platform controls 1.0 §docs/SOFTWARE_DOCUMENTATION.md [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_SSL, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
|  | Signer is an authorised CA in the approved immutable issuer bundle | `LINK-ISSUER-AUTHORIZED` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#unknownIssuerFails<br>LinkingRulesTest#ambiguousIssuerIndeterminate<br>LinkingRulesTest#rolloverWindow<br>LinkingRulesTest#declaredSignerMismatch |
| BR 7.2 issuer | issuer is byte-for-byte identical to the issuing CA subject | `LINK-ISSUER-NAME-BYTES` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#issuerNameBytes |
| RFC 5280 5.2.1 | authorityKeyIdentifier equals the issuing CA subjectKeyIdentifier | `LINK-AKI-EQUALS-ISSUER-SKI` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#akiMismatch |
| RFC 5280 5.1.1.3 | Signature verifies under the issuing CA public key | `LINK-SIGNATURE-VALID` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#signatureVerifies<br>LinkingRulesTest#signatureWrongKey<br>LinkingRulesTest#rsaPssSignature |
| BR 7.1.3.2 | Signature algorithm is consistent with the issuer key type and curve | `LINK-SIGALG-MATCHES-ISSUER-KEY` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#sigAlgKeyMismatch |
| RFC 5280 4.2.1.3 cRLSign | Issuer is a CA permitted to sign this artifact (BC, KU, pathLen, EKU chaining) | `LINK-ISSUER-CAN-SIGN` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#issuerNotCa<br>LinkingRulesTest#ekuChaining<br>LinkingRulesTest#pscOnlySignsPrecerts |
| RFC 5280 6.1 | PKIX path to an approved trust anchor validates at the trusted time | `LINK-PKIX-PATH` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#pathValid<br>LinkingRulesTest#pathExpiredIssuer |
|  | Signed artifact is exactly what the pre-sign approval authorised | `LINK-APPROVAL-BINDING` | ERROR | — → — (ISSUANCE_TIME) | `{"required":true}` | LinkingRulesTest#approvalBinding<br>LinkingRulesTest#approvalTbsMismatch |

## Overlay `platform-linking-ocsp` — OCSP-to-certificate/issuer/responder linking

Source: Leaf Checker platform controls 1.0 §docs/SOFTWARE_DOCUMENTATION.md [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_SSL, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
|  | Signer is an authorised CA in the approved immutable issuer bundle | `LINK-ISSUER-AUTHORIZED` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#unknownIssuerFails<br>LinkingRulesTest#ambiguousIssuerIndeterminate<br>LinkingRulesTest#rolloverWindow<br>LinkingRulesTest#declaredSignerMismatch |
| RFC 6960 4.2.2.2 / BR 7.1.2.8 | OCSP response is signed by the issuing CA or its authorised delegated responder | `LINK-OCSP-RESPONDER-AUTHORIZED` | ERROR | — → — (ISSUANCE_TIME) | `{"requireNoCheck":true}` | LinkingRulesTest#ocspSignedByCa<br>LinkingRulesTest#ocspDelegatedResponder<br>LinkingRulesTest#ocspUnauthorizedResponder |
| RFC 6960 4.1.1 | CertID identifies the target certificate and its issuing CA | `LINK-OCSP-CERTID-MATCH` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#ocspCertIdMatch<br>LinkingRulesTest#ocspCertIdWrongSerial<br>LinkingRulesTest#ocspMissingTargetIndeterminate |
|  | Signed artifact is exactly what the pre-sign approval authorised | `LINK-APPROVAL-BINDING` | ERROR | — → — (ISSUANCE_TIME) | `{"required":true}` | LinkingRulesTest#approvalBinding<br>LinkingRulesTest#approvalTbsMismatch |

## Overlay `platform-linking-self-signed` — Self-signed root checks

Source: Leaf Checker platform controls 1.0 §docs/SOFTWARE_DOCUMENTATION.md [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_SSL, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
|  | Signer is an authorised CA in the approved immutable issuer bundle | `LINK-ISSUER-AUTHORIZED` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#unknownIssuerFails<br>LinkingRulesTest#ambiguousIssuerIndeterminate<br>LinkingRulesTest#rolloverWindow<br>LinkingRulesTest#declaredSignerMismatch |
| RFC 5280 6.1 | Signature verifies under the issuing CA public key | `LINK-SIGNATURE-VALID` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#signatureVerifies<br>LinkingRulesTest#signatureWrongKey<br>LinkingRulesTest#rsaPssSignature |
| BR 7.1.3.2 | Signature algorithm is consistent with the issuer key type and curve | `LINK-SIGALG-MATCHES-ISSUER-KEY` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#sigAlgKeyMismatch |

## Overlay `platform-tls-client` — TLS client authentication EKU (no CA/B BR exists for client-only certificates)

Source: Leaf Checker platform controls 1.0 §docs/SOFTWARE_DOCUMENTATION.md [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_SSL, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| RFC 5280 4.2.1.12 | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","required":["1.3.6.1.5.5.7.3.2"],"permitted":[],"forbidden":["1.3.6.1.5.5.7.3.1","2.5.29.37.0"],"allowOthers":false}` | CertificateRulesTest#extendedKeyUsage |
|  | basicConstraints matches the profile | `X509-BASIC-CONSTRAINTS` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MAY","ca":false,"pathLen":"absent"}` | CertificateRulesTest#basicConstraints |

## Overlay `rfc3161-tsa` — RFC 3161 TSA certificate EKU requirement

Source: RFC 3161 August 2001 §2.3 [UNVERIFIED]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_SSL, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 2.3 | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","critical":true,"required":["1.3.6.1.5.5.7.3.8"],"permitted":[],"allowOthers":false}` | CertificateRulesTest#extendedKeyUsage |

## Overlay `rfc5280-ca-certificate` — RFC 5280 CA certificate requirements

Source: RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_SSL, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 4.2.1.9 | basicConstraints matches the profile | `X509-BASIC-CONSTRAINTS` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","ca":true,"critical":true,"pathLen":"any"}` | CertificateRulesTest#basicConstraints |
| 4.2.1.3 | keyUsage presence, criticality, encoding and bits match the profile | `X509-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","critical":true,"rsaPermitted":["digitalSignature","nonRepudiation","keyCertSign","cRLSign"],"rsaRequired":["keyCertSign"],"ecPermitted":[…` | CertificateRulesTest#keyUsage<br>CertificateRulesTest#keyUsageEcEncipherment |
| 4.2.1.2 | subjectKeyIdentifier presence and value | `X509-SUBJECT-KEY-ID` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST"}` | CertificateRulesTest#subjectKeyIdentifier |
| BR 6.1.5 (platform baseline) | Public key algorithm, parameters and size are permitted and well-formed | `ALG-SPKI-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d0101010500","301306072a8648ce3d020106082a8648ce3d030107","301006072a8648ce3d020106052b81040022","301006072a8648ce3d020…` | CertificateRulesTest#publicKeyRsaSize<br>CertificateRulesTest#publicKeyEcParams |

## Overlay `rfc5280-certificate` — RFC 5280 certificate profile (all hierarchies)

Source: RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_SSL, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 4.1.2.1 | Certificate version is v3 | `X509-VERSION-V3` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#versionV3 |
| 4.2 | No extension appears more than once | `X509-EXT-NO-DUPLICATES` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#duplicateExtension |
| 4.1 / X.690 | Every extnValue contains exactly one strict-DER value | `X509-EXT-VALUE-DER` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#extensionValueNotDer |
| X.690 11.5 | critical=FALSE is not explicitly encoded (DER DEFAULT) | `X509-EXT-CRITICAL-DEFAULT` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#explicitCriticalFalse |
| 4.2 | No unrecognised critical extensions | `X509-EXT-UNKNOWN-CRITICAL` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#unknownCriticalExtension |
| 4.1 | extensions field, when present, is non-empty | `X509-EXTENSIONS-NONEMPTY` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#emptyExtensions |
| 4.1.2.2 | Serial number is positive and at most 20 octets | `X509-SERIAL-RFC5280` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#serialNumber |
| 4.1.2.5 | notBefore is not after notAfter | `X509-VALIDITY-ORDER` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#validityOrder |
| 4.1.2.5 | Validity times use UTCTime through 2049 and GeneralizedTime from 2050, with seconds and Z | `X509-VALIDITY-ENCODING` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#validityEncoding |
| 4.1.2.8 | issuerUniqueID and subjectUniqueID are absent | `X509-NO-UNIQUE-IDS` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#uniqueIds |
| 4.1.1.2 | signatureAlgorithm is byte-identical to tbsCertificate.signature | `X509-SIGALG-MATCH` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#signatureAlgorithmMismatch |
| 4.1.2.4 | Subject attribute values are non-empty and correctly typed | `SUBJECT-ENCODING` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#subjectEncoding |
| 4.2.1.1 | authorityKeyIdentifier presence and form | `X509-AUTHORITY-KEY-ID` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","allowSelfSignedAbsent":true}` | CertificateRulesTest#authorityKeyIdentifier |
| 4.2.1.6 | subjectAltName presence and criticality | `X509-SAN-PRESENCE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MAY"}` | CertificateRulesTest#sanPresence |

## Overlay `rfc5280-crl` — RFC 5280 CRL profile

Source: RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4, 5 (eff. 2008-05-01) [UNVERIFIED]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_SSL, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 5.1.2.1 | CRL is X.509 v2 | `CRL-VERSION-V2` | ERROR | — → — (ISSUANCE_TIME) | `{}` | RevocationRulesTest#crlVersion |
| 5.1.1.2 | signatureAlgorithm is byte-identical to tbsCertList.signature | `CRL-SIGALG-MATCH` | ERROR | — → — (ISSUANCE_TIME) | `{}` | RevocationRulesTest#crlSigAlgMismatch |
| 5.1.2.4-5.1.2.6 | CRL times use UTCTime through 2049 / GeneralizedTime from 2050 | `CRL-TIME-ENCODING` | ERROR | — → — (ISSUANCE_TIME) | `{}` | RevocationRulesTest#crlTimeEncoding |
| 5.2.1 | CRL authorityKeyIdentifier present with keyIdentifier only | `CRL-AUTHORITY-KEY-ID` | ERROR | — → — (ISSUANCE_TIME) | `{}` | RevocationRulesTest#crlAki |
| 5.2.3 | cRLNumber present, non-critical, in range and strictly increasing | `CRL-NUMBER` | ERROR | — → — (ISSUANCE_TIME) | `{"requirePrevious":false}` | RevocationRulesTest#crlNumber<br>RevocationRulesTest#crlNumberMonotonic |
| 5.1.2.6 | Each serial number appears at most once and is positive | `CRL-ENTRY-UNIQUE-SERIAL` | ERROR | — → — (ISSUANCE_TIME) | `{}` | RevocationRulesTest#crlDuplicateSerial |
| 5.1.2.4, 5.1.2.6 | No revocationDate is later than the CRL thisUpdate | `CRL-ENTRY-REVOCATION-DATE` | ERROR | — → — (ISSUANCE_TIME) | `{}` | RevocationRulesTest#crlRevocationAfterThisUpdate |
| 5.2 | CRL extensions are unique, DER and permitted | `CRL-EXTENSIONS` | ERROR | — → — (ISSUANCE_TIME) | `{"allowed":["2.5.29.35","2.5.29.20","2.5.29.28","2.5.29.27","2.5.29.46","2.5.29.18"]}` | RevocationRulesTest#crlExtensions |

## Overlay `rfc6960-ocsp` — RFC 6960 basic OCSP response

Source: RFC 6960 June 2013 §4.2 [UNVERIFIED]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_SSL, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 4.2.1 | OCSP response is successful, id-pkix-ocsp-basic, v1 | `OCSP-RESPONSE-STATUS` | ERROR | — → — (ISSUANCE_TIME) | `{}` | RevocationRulesTest#ocspStatus |
| 4.2.1 | SingleResponses are within count limits and carry no reasonCode extension | `OCSP-SINGLE-RESPONSES` | ERROR | — → — (ISSUANCE_TIME) | `{"maxResponses":1}` | RevocationRulesTest#ocspSingleResponses |

## Rule catalog

| Rule ID | Title | Types | Phases | Required context | Default sources |
|---|---|---|---|---|---|
| `ALG-SIGNATURE-ALLOWED` | Signature AlgorithmIdentifier is an exact permitted encoding | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.3.2 [VERIFIED_TEXT] |
| `ALG-SPKI-ALLOWED` | Public key algorithm, parameters and size are permitted and well-formed | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §6.1.5, 6.1.6, 7.1.3.1 [VERIFIED_TEXT]; RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.1.2.7 (eff. 2008-05-01) [UNVERIFIED] |
| `BR-NO-PRECERT-SIGNING-CA` | Precertificate is not issued by a Precertificate Signing CA (prohibited from 2026-03-15) | PRECERTIFICATE | PRE_SIGN, POST_SIGN | ISSUER | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.4 [VERIFIED_TEXT] |
| `BR-SERIAL-64BIT` | Serial number large enough to contain 64 bits of CSPRNG output | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 [VERIFIED_TEXT] |
| `CRL-AUTHORITY-KEY-ID` | CRL authorityKeyIdentifier present with keyIdentifier only | CRL | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §5.2.1 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.2.2, 7.1.2.11.1 [VERIFIED_TEXT] |
| `CRL-ENTRY-REASON` | CRL entry reasonCode values are permitted | CRL | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §5.3.1 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.2.2 (CRLReasons) [VERIFIED_TEXT] |
| `CRL-ENTRY-REVOCATION-DATE` | No revocationDate is later than the CRL thisUpdate | CRL | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §5.1.2.4, 5.1.2.6 (eff. 2008-05-01) [UNVERIFIED] |
| `CRL-ENTRY-UNIQUE-SERIAL` | Each serial number appears at most once and is positive | CRL | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §5.1.2.6 (eff. 2008-05-01) [UNVERIFIED] |
| `CRL-EXTENSIONS` | CRL extensions are unique, DER and permitted | CRL | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §5.2 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.2, 7.2.2 [VERIFIED_TEXT] |
| `CRL-FRESHNESS` | CRL is current at the trusted evaluation time | CRL | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §5.1.2.4, 5.1.2.5 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §4.9.7 [VERIFIED_TEXT] |
| `CRL-NEXTUPDATE-INTERVAL` | nextUpdate is present and within the maximum interval after thisUpdate | CRL | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §5.1.2.5 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §4.9.7, 7.2 [VERIFIED_TEXT] |
| `CRL-NUMBER` | cRLNumber present, non-critical, in range and strictly increasing | CRL | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §5.2.3 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.2.2 [VERIFIED_TEXT] |
| `CRL-SCOPE-IDP` | IssuingDistributionPoint matches the declared CRL scope | CRL | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §5.2.5 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.2, 7.2.2.1 [VERIFIED_TEXT] |
| `CRL-SIGALG-MATCH` | signatureAlgorithm is byte-identical to tbsCertList.signature | CRL | POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §5.1.1.2 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.2 [VERIFIED_TEXT] |
| `CRL-SIGNATURE-ALG-ALLOWED` | CRL signature AlgorithmIdentifier is an exact permitted encoding | CRL | PRE_SIGN, POST_SIGN | — | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.3.2 [VERIFIED_TEXT] |
| `CRL-TIME-ENCODING` | CRL times use UTCTime through 2049 / GeneralizedTime from 2050 | CRL | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §5.1.2.4, 5.1.2.5, 5.1.2.6 (eff. 2008-05-01) [UNVERIFIED] |
| `CRL-VERSION-V2` | CRL is X.509 v2 | CRL | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §5.1.2.1 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.2.1 [VERIFIED_TEXT] |
| `CT-EMBEDDED-SCTS` | Final certificate embeds a well-formed SCT list with enough SCTs | CERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 6962 June 2013 §3.1, 3.3 [UNVERIFIED]; Chrome Certificate Transparency Policy chromium/ct-policy@72e28560 §Embedded SCTs [VERIFIED_TEXT]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.11.3 [VERIFIED_TEXT] |
| `CT-PRECERT-POISON` | Precertificate poison is critical with an ASN.1 NULL value | PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 6962 June 2013 §3.1, 3.3 [UNVERIFIED] |
| `CT-SCT-VERIFIED` | Embedded SCTs verify against the pinned CT log list and satisfy the CT policy | CERTIFICATE | PRE_SIGN, POST_SIGN | ISSUER, CT_LOG_LIST | RFC 6962 June 2013 §3.2, 3.3 [UNVERIFIED]; Chrome Certificate Transparency Policy chromium/ct-policy@72e28560 §Embedded SCTs [VERIFIED_TEXT]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.11.3 [VERIFIED_TEXT] |
| `EV-BUSINESS-CATEGORY` | businessCategory is one of the four EV values and jurisdictionCountryName is a two-letter code | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum EV Guidelines 2.0.4 (cabforum/servercert@3574ae80) §7.1.4.2, 7.1.2.2 [VERIFIED_TEXT]; CA/B Forum Code Signing Baseline Requirements 3.11.0 (cabforum/code-signing@cbf97739) §7.1.4.2.4 [VERIFIED_TEXT] |
| `LINK-AKI-EQUALS-ISSUER-SKI` | authorityKeyIdentifier equals the issuing CA subjectKeyIdentifier | PRECERTIFICATE, CERTIFICATE, CRL | PRE_SIGN, POST_SIGN | ISSUER | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.11.1 [VERIFIED_TEXT]; RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.1.1, 5.2.1 (eff. 2008-05-01) [UNVERIFIED] |
| `LINK-APPROVAL-BINDING` | Signed artifact is exactly what the pre-sign approval authorised | OCSP_RESPONSE, CRL, CERTIFICATE, PRECERTIFICATE | POST_SIGN | ISSUER | Leaf Checker platform control 1.0 §docs/SOFTWARE_DOCUMENTATION.md#approvals [VERIFIED_TEXT] |
| `LINK-ISSUER-AUTHORIZED` | Signer is an authorised CA in the approved immutable issuer bundle | OCSP_RESPONSE, CRL, CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | ISSUER_RESOLUTION | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (issuer) [VERIFIED_TEXT]; RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §6.1 (eff. 2008-05-01) [UNVERIFIED]; Leaf Checker platform control 1.0 §docs/SOFTWARE_DOCUMENTATION.md#approvals [VERIFIED_TEXT] |
| `LINK-ISSUER-CAN-SIGN` | Issuer is a CA permitted to sign this artifact (BC, KU, pathLen, EKU chaining) | PRECERTIFICATE, CERTIFICATE, CRL | PRE_SIGN, POST_SIGN | ISSUER | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.1.3, 4.2.1.9, 6.1.4 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.10.6, 7.1.2.10.7 [VERIFIED_TEXT] |
| `LINK-ISSUER-NAME-BYTES` | issuer is byte-for-byte identical to the issuing CA subject | PRECERTIFICATE, CERTIFICATE, CRL | PRE_SIGN, POST_SIGN | ISSUER | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7, 7.2, 7.1.4.1 [VERIFIED_TEXT]; RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.1.2.4, 7.1 (eff. 2008-05-01) [UNVERIFIED] |
| `LINK-NAME-CONSTRAINTS` | Subject and SAN names satisfy name constraints of every CA on the path | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | ISSUER | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.1.10, 6.1.3(b)(c) (eff. 2008-05-01) [UNVERIFIED] |
| `LINK-OCSP-CERTID-MATCH` | CertID identifies the target certificate and its issuing CA | OCSP_RESPONSE | PRE_SIGN, POST_SIGN | ISSUER, TARGET_CERTIFICATE | RFC 6960 June 2013 §4.1.1, 4.2.2.2, 4.2.1 [UNVERIFIED] |
| `LINK-OCSP-RESPONDER-AUTHORIZED` | OCSP response is signed by the issuing CA or its authorised delegated responder | OCSP_RESPONSE | PRE_SIGN, POST_SIGN | ISSUER | RFC 6960 June 2013 §4.1.1, 4.2.2.2, 4.2.1 [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §4.9.10, 7.1.2.8 [VERIFIED_TEXT] |
| `LINK-PKIX-PATH` | PKIX path to an approved trust anchor validates at the trusted time | PRECERTIFICATE, CERTIFICATE, CRL | PRE_SIGN, POST_SIGN | ISSUER | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §6.1 (eff. 2008-05-01) [UNVERIFIED] |
| `LINK-PRECERT-FINAL-MATCH` | Final certificate TBS equals the precertificate TBS minus poison plus SCT list | CERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 6962 June 2013 §3.1 [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.9 [VERIFIED_TEXT] |
| `LINK-SIGALG-MATCHES-ISSUER-KEY` | Signature algorithm is consistent with the issuer key type and curve | PRECERTIFICATE, CERTIFICATE, CRL | PRE_SIGN, POST_SIGN | ISSUER | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.3.2.1, 7.1.3.2.2 [VERIFIED_TEXT]; RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.1.2.3 (eff. 2008-05-01) [UNVERIFIED] |
| `LINK-SIGNATURE-VALID` | Signature verifies under the issuing CA public key | PRECERTIFICATE, CERTIFICATE, CRL | POST_SIGN | ISSUER | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.1.1.3, 5.1.1.3, 6.1.3 (eff. 2008-05-01) [UNVERIFIED] |
| `LINK-VALIDITY-WITHIN-ISSUER` | Certificate validity lies within the issuing CA validity | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | ISSUER | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §6.1.3(a)(2) (eff. 2008-05-01) [UNVERIFIED] |
| `OCSP-FRESHNESS` | producedAt/thisUpdate not in the future, response not stale or expired | OCSP_RESPONSE | PRE_SIGN, POST_SIGN | — | RFC 6960 June 2013 §4.2 [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §4.9.9 [VERIFIED_TEXT] |
| `OCSP-RESPONSE-STATUS` | OCSP response is successful, id-pkix-ocsp-basic, v1 | OCSP_RESPONSE | PRE_SIGN, POST_SIGN | — | RFC 6960 June 2013 §4.2 [UNVERIFIED] |
| `OCSP-SIGNATURE-ALG-ALLOWED` | BasicOCSPResponse signatureAlgorithm is an exact permitted encoding | OCSP_RESPONSE | POST_SIGN | — | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.3.2 [VERIFIED_TEXT] |
| `OCSP-SINGLE-RESPONSES` | SingleResponses are within count limits and carry no reasonCode extension | OCSP_RESPONSE | PRE_SIGN, POST_SIGN | — | RFC 6960 June 2013 §4.2 [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.3, 7.3.2 [VERIFIED_TEXT] |
| `OCSP-VALIDITY-INTERVAL` | Each SingleResponse has nextUpdate and an interval within bounds | OCSP_RESPONSE | PRE_SIGN, POST_SIGN | — | RFC 6960 June 2013 §4.2 [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §4.9.9, 4.9.10 [VERIFIED_TEXT] |
| `POLICY-PROFILE-RETIRED` | The certificate profile is no longer permitted by the governing source | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.4 [VERIFIED_TEXT] |
| `SMIME-KEY-USAGE` | S/MIME keyUsage matches a signing, key-management or dual-use pattern for the generation | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3(e) [VERIFIED_TEXT] |
| `SMIME-MAILBOX-IDENTITIES` | S/MIME mailbox identities are well-formed (incl. internationalised addresses) | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3(h), 7.1.4.2.1 [VERIFIED_TEXT]; RFC 9598 May 2024 §3 [UNVERIFIED]; RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.1.6 (eff. 2008-05-01) [UNVERIFIED] |
| `SMIME-SUBJECT-CONSISTENCY` | S/MIME commonName, pseudonym, personal name and emailAddress are consistent with the SAN | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.4.2 [VERIFIED_TEXT] |
| `SUBJECT-BR-ENCODING-ORDER` | Subject attributes use BR 7.1.4.2 encodings, lengths and relative order | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.4.2 [VERIFIED_TEXT] |
| `SUBJECT-ENCODING` | Subject attribute values are non-empty and correctly typed | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.1.2.4, Appendix A (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.4.2 [VERIFIED_TEXT] |
| `SUBJECT-ORGANIZATION-IDENTIFIER` | organizationIdentifier follows the Registration Scheme syntax (and matches the CABF extension) | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum EV Guidelines 2.0.4 (cabforum/servercert@3574ae80) §7.1.4.2, 7.1.2.2 [VERIFIED_TEXT]; CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.4.2 [VERIFIED_TEXT] |
| `SUBJECT-PROFILE` | Subject attributes satisfy the profile's required/forbidden/permitted table | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.2-7.1.2.7.4 [VERIFIED_TEXT]; CA/B Forum EV Guidelines 2.0.4 (cabforum/servercert@3574ae80) §7.1.4.2, 7.1.2.2 [VERIFIED_TEXT]; CA/B Forum Code Signing Baseline Requirements 3.11.0 (cabforum/code-signing@cbf97739) §7.1.4.2.2-7.1.4.2.4 [VERIFIED_TEXT]; CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.4.2 [VERIFIED_TEXT] |
| `TLS-SAN-IDENTITIES` | SAN contains only valid public dNSName/iPAddress identities | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.12, 3.2.2.6 (wildcard), 7.1.4.2 [VERIFIED_TEXT]; RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.1.6 (+RFC 8399/9549 IDN) (eff. 2008-05-01) [UNVERIFIED] |
| `TLS-SUBJECT-CN-FROM-SAN` | commonName, if present, is one of the SAN values | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.2, 7.1.4.3 [VERIFIED_TEXT] |
| `VALIDITY-MAX` | Validity period does not exceed the profile maximum in effect | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §6.3.2 [VERIFIED_TEXT] |
| `VALIDITY-NOTBEFORE-SIGNING-TIME` | notBefore is close to the trusted signing time | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (notBefore within 48 hours), 7.1.2.8.1 [VERIFIED_TEXT] |
| `X509-AIA` | authorityInformationAccess uses only permitted methods and HTTP URIs | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.2.1 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.7, 7.1.2.10.3 [VERIFIED_TEXT] |
| `X509-AUTHORITY-KEY-ID` | authorityKeyIdentifier presence and form | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.1.1 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.11.1 [VERIFIED_TEXT] |
| `X509-BASIC-CONSTRAINTS` | basicConstraints matches the profile | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.1.9 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.8, 7.1.2.10.4 [VERIFIED_TEXT] |
| `X509-CERTIFICATE-POLICIES` | certificatePolicies asserts the profile's policy identifiers | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.1.4 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.9, 7.1.6.1 [VERIFIED_TEXT] |
| `X509-CRL-DISTRIBUTION-POINTS` | cRLDistributionPoints presence and form | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.1.13 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.11.2 [VERIFIED_TEXT] |
| `X509-EXT-CRITICAL-DEFAULT` | critical=FALSE is not explicitly encoded (DER DEFAULT) | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | ITU-T X.690 (DER) 02/2021 §10, 11 [UNVERIFIED]; RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.1 (eff. 2008-05-01) [UNVERIFIED] |
| `X509-EXT-FORBIDDEN` | Profile-forbidden extensions are absent | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.6, 7.1.2.8.2 [VERIFIED_TEXT] |
| `X509-EXT-KEY-USAGE` | extKeyUsage presence and key purposes match the profile | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.1.12 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.10 [VERIFIED_TEXT]; CA/B Forum S/MIME Baseline Requirements 1.0.17 (cabforum/smime@86ed93ea) §7.1.2.3(f) [VERIFIED_TEXT] |
| `X509-EXT-NO-DUPLICATES` | No extension appears more than once | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2 (eff. 2008-05-01) [UNVERIFIED] |
| `X509-EXT-REQUIRED` | Profile-required extensions are present with required criticality | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.6, 7.1.2.8.2, 7.1.2.10 [VERIFIED_TEXT] |
| `X509-EXT-UNKNOWN-CRITICAL` | No unrecognised critical extensions | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2 (eff. 2008-05-01) [UNVERIFIED] |
| `X509-EXT-VALUE-DER` | Every extnValue contains exactly one strict-DER value | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.1 (eff. 2008-05-01) [UNVERIFIED]; ITU-T X.690 (DER) 02/2021 §10, 11 [UNVERIFIED] |
| `X509-EXTENSIONS-NONEMPTY` | extensions field, when present, is non-empty | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.1 (eff. 2008-05-01) [UNVERIFIED] |
| `X509-KEY-USAGE` | keyUsage presence, criticality, encoding and bits match the profile | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.1.3 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.11, 7.1.2.8.7, 7.1.2.10.7 [VERIFIED_TEXT] |
| `X509-NAME-CONSTRAINTS` | nameConstraints presence and form | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.1.10 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.6, 7.1.2.10.8 [VERIFIED_TEXT] |
| `X509-NO-UNIQUE-IDS` | issuerUniqueID and subjectUniqueID are absent | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.1.2.8 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 [VERIFIED_TEXT] |
| `X509-SAN-PRESENCE` | subjectAltName presence and criticality | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.1.6 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.12 [VERIFIED_TEXT] |
| `X509-SERIAL-RFC5280` | Serial number is positive and at most 20 octets | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.1.2.2 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 [VERIFIED_TEXT] |
| `X509-SIGALG-MATCH` | signatureAlgorithm is byte-identical to tbsCertificate.signature | CERTIFICATE, PRECERTIFICATE | POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.1.1.2 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 [VERIFIED_TEXT] |
| `X509-SUBJECT-KEY-ID` | subjectKeyIdentifier presence and value | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.1.2 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.11.4, 7.1.2.10 [VERIFIED_TEXT] |
| `X509-VALIDITY-ENCODING` | Validity times use UTCTime through 2049 and GeneralizedTime from 2050, with seconds and Z | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.1.2.5.1, 4.1.2.5.2 (eff. 2008-05-01) [UNVERIFIED] |
| `X509-VALIDITY-ORDER` | notBefore is not after notAfter | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.1.2.5 (eff. 2008-05-01) [UNVERIFIED] |
| `X509-VERSION-V3` | Certificate version is v3 | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.1.2.1 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 [VERIFIED_TEXT] |

## Obligations that require evidence outside the linter

These cannot be decided from artifact bytes; the linter never reports them as satisfied.

- Organization/individual identity validation (CSBR 3.2)
- Subscriber key protection in hardware (CSBR 6.2.7.4)
- High-risk / signing service controls
- EV identity verification (CSBR 3.2.2 / EVG)
- Responder key protection
- Status correctness vs CA database; unassigned serial handling (BR 4.9.10)
- Key ceremony evidence
- CCADB disclosure
- Mailbox control validation (SBR 3.2.2)
- Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4)
- CAA for email (SBR 3.2.2.3)
- Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)
- Completeness of revoked entries vs CA database
- Publication within 24h of revocation
- Subscriber identity validation per applicable CPS
- CCA SSL issuance from a separate offline system (CCA SSL FAQ, unverified)
- Domain/IP control validation per BR 3.2.2.4/3.2.2.5 and CAA checking (BR 3.2.2.8)
- CSPRNG serial generation (BR 7.1.2.7)
- CT log submission; currency of the pinned CT log list
- Key compromise / weak-key blocklists beyond engines (BR 6.1.1.3)
- Audits (WebTrust/ETSI), CCADB disclosure, root program inclusion
- EV verification of legal existence, identity, operational existence, signer authority (EVG 3.2)
- Disclosure of Registration/Incorporating Agencies (EVG 3.2.2.1.3)
- TSA clock accuracy and audit (CSBR 6.8)
- TSA key usage period: 15 months (CSBR 6.3.2)
- Completeness of revoked CA entries
- Root key ceremony, root program inclusion
- Cross-certificate disclosure (CCADB)
- Issuer authorization for each exact profile (CCA licence / CPS approval / root program inclusion)
- CT log list (log identity, state, SCT signature verification)
- Revocation status completeness against the CA database
- Key generation, HSM custody and ceremony evidence
- Audit reports (WebTrust/ETSI/CCA compliance audit)
