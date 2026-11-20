# Requirement-to-rule matrix

Generated from policy `2026.11.20-1` by `scripts/gen-matrices.py`. Each row is one overlay binding: a requirement from one source revision bound to one stable rule ID, with its severity (ERROR/FATAL = blocking, WARNING = non-blocking), effective window and time basis. `[VERIFIED_TEXT]` = checked against the source text for this release; `[UNVERIFIED]` = cited from knowledge or a search snippet and must be re-verified.

## Overlay `cabf-csbr-code-signing` — Code Signing BR subscriber certificate

Source: CA/B Forum Code Signing Baseline Requirements 3.11.0 (cabforum/code-signing@cbf97739) §6.3.2, 7.1.2.3 [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_CODESIGNING, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 6.3.2 | Validity period does not exceed the profile maximum in effect — _Pre-2026-03-01 limit (39 months) not encoded: this platform does not lint historic issuance_ | `VALIDITY-MAX` | ERROR | 2026-03-01T00:00:00Z → — (NOT_BEFORE) | `{"maxDays":460}` | CertificateRulesTest#validityMaximum<br>CertificateRulesTest#validityMaximumEffectiveDateBoundary |
| 7.1.2.3 | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","required":["1.3.6.1.5.5.7.3.3"],"permitted":[],"forbidden":["1.3.6.1.5.5.7.3.1","2.5.29.37.0"],"allowOthers":false}` | CertificateRulesTest#extendedKeyUsage |
| 7.1.2.3 | keyUsage presence, criticality, encoding and bits match the profile | `X509-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","critical":true,"rsaPermitted":["digitalSignature"],"rsaRequired":["digitalSignature"],"ecPermitted":["digitalSignature"],"ecRequired":["d…` | CertificateRulesTest#keyUsage<br>CertificateRulesTest#keyUsageEcEncipherment |
| 6.1.5.2 | Public key algorithm, parameters and size are permitted and well-formed | `ALG-SPKI-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d0101010500","301306072a8648ce3d020106082a8648ce3d030107","301006072a8648ce3d020106052b81040022","301006072a8648ce3d020…` | CertificateRulesTest#publicKeyRsaSize<br>CertificateRulesTest#publicKeyEcParams |
| 7.1.6 (CSC-32) | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | 2026-09-15T00:00:00Z → — (NOT_BEFORE) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.4.1"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1"]}` | CertificateRulesTest#certificatePolicies |
| 7.1.2.3 | basicConstraints matches the profile | `X509-BASIC-CONSTRAINTS` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MAY","ca":false,"pathLen":"absent"}` | CertificateRulesTest#basicConstraints |
| 7.1.3.2 | Signature AlgorithmIdentifier is an exact permitted encoding | `ALG-SIGNATURE-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d01010b0500","300d06092a864886f70d01010c0500","300d06092a864886f70d01010d0500","300a06082a8648ce3d040302","300a06082a86…` | CertificateRulesTest#signatureAlgorithmEncoding |

## Overlay `cabf-sbr-mailbox-strict` — S/MIME BR Mailbox-validated Strict (signing-only key usage)

Source: CA/B Forum S/MIME Baseline Requirements 1.0.16 (cabforum/smime@466cb409) §7.1.2.3, 6.3.2 [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_SMIME, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 6.3.2 | Validity period does not exceed the profile maximum in effect | `VALIDITY-MAX` | ERROR | — → — (NOT_BEFORE) | `{"maxDays":825}` | CertificateRulesTest#validityMaximum<br>CertificateRulesTest#validityMaximumEffectiveDateBoundary |
| 7.1.2.3(f) Strict | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","required":["1.3.6.1.5.5.7.3.4"],"permitted":[],"allowOthers":false}` | CertificateRulesTest#extendedKeyUsage |
| 7.1.2.3(e) Strict, signing only | keyUsage presence, criticality, encoding and bits match the profile | `X509-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","critical":true,"rsaPermitted":["digitalSignature","nonRepudiation"],"rsaRequired":["digitalSignature"],"ecPermitted":["digitalSignature",…` | CertificateRulesTest#keyUsage<br>CertificateRulesTest#keyUsageEcEncipherment |
| 7.1.6.1 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.5.1.3"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1"]}` | CertificateRulesTest#certificatePolicies |
| 7.1.2.3(h), 7.1.4.2.1 | S/MIME mailbox identities are well-formed (incl. internationalised addresses) | `SMIME-MAILBOX-IDENTITIES` | ERROR | — → — (ISSUANCE_TIME) | `{"requireMailbox":true}` | CertificateRulesTest#smimeMailbox |
| 7.1.2.3(h) | subjectAltName presence and criticality | `X509-SAN-PRESENCE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST"}` | CertificateRulesTest#sanPresence |
| 7.1.2.3(b) | cRLDistributionPoints presence and form | `X509-CRL-DISTRIBUTION-POINTS` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST"}` | CertificateRulesTest#crlDistributionPoints |
| 7.1.2.3(c) | authorityInformationAccess uses only permitted methods and HTTP URIs | `X509-AIA` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MAY","httpOnly":true}` | CertificateRulesTest#authorityInformationAccess |
| 7.1.2.3(d) | basicConstraints matches the profile | `X509-BASIC-CONSTRAINTS` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MAY","ca":false,"pathLen":"absent"}` | CertificateRulesTest#basicConstraints |
| 7.1.3.2 | Signature AlgorithmIdentifier is an exact permitted encoding | `ALG-SIGNATURE-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d01010b0500","300d06092a864886f70d01010c0500","300d06092a864886f70d01010d0500","300a06082a8648ce3d040302","300a06082a86…` | CertificateRulesTest#signatureAlgorithmEncoding |
| 6.1.5 | Public key algorithm, parameters and size are permitted and well-formed | `ALG-SPKI-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d0101010500","301306072a8648ce3d020106082a8648ce3d030107","301006072a8648ce3d020106052b81040022","301006072a8648ce3d020…` | CertificateRulesTest#publicKeyRsaSize<br>CertificateRulesTest#publicKeyEcParams |
| 7.1.2.3(g) | authorityKeyIdentifier presence and form | `X509-AUTHORITY-KEY-ID` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST"}` | CertificateRulesTest#authorityKeyIdentifier |

## Overlay `cabf-tls-br-crl-ca` — TLS BR CRL profile for CRLs covering CA certificates

Source: CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §4.9.7, 7.2 (eff. 2026-10-04) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.2 (at most 12 months; 366 days used) | nextUpdate is present and within the maximum interval after thisUpdate | `CRL-NEXTUPDATE-INTERVAL` | ERROR | — → — (THIS_UPDATE) | `{"maxIntervalSeconds":31622400}` | RevocationRulesTest#crlNextUpdateInterval |
| 4.9.7 | CRL is current at the trusted evaluation time | `CRL-FRESHNESS` | ERROR | — → — (ISSUANCE_TIME) | `{"maxFutureSkewSeconds":300,"maxAgeSeconds":31622400}` | RevocationRulesTest#crlFreshness |
| 7.1.3.2 | CRL signature AlgorithmIdentifier is an exact permitted encoding | `CRL-SIGNATURE-ALG-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d01010b0500","300d06092a864886f70d01010c0500","300d06092a864886f70d01010d0500","300a06082a8648ce3d040302","300a06082a86…` | RevocationRulesTest#crlSigAlgAllowed |
| 7.2.2 | CRL extensions are unique, DER and permitted | `CRL-EXTENSIONS` | ERROR | — → — (ISSUANCE_TIME) | `{"allowed":["2.5.29.35","2.5.29.20","2.5.29.28"]}` | RevocationRulesTest#crlExtensions |
| 7.2.2 CRLReasons | CRL entry reasonCode values are permitted | `CRL-ENTRY-REASON` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedReasons":["1","3","4","5","9"]}` | RevocationRulesTest#crlEntryReason |
| 7.2.2.1 | IssuingDistributionPoint matches the declared CRL scope | `CRL-SCOPE-IDP` | ERROR | — → — (ISSUANCE_TIME) | `{"scope":"FULL"}` | RevocationRulesTest#crlScope |

## Overlay `cabf-tls-br-crl-subscriber` — TLS BR CRL profile for CRLs covering subscriber certificates

Source: CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §4.9.7, 7.2 (eff. 2026-10-04) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.2 (nextUpdate at most 10 days) | nextUpdate is present and within the maximum interval after thisUpdate | `CRL-NEXTUPDATE-INTERVAL` | ERROR | — → — (THIS_UPDATE) | `{"maxIntervalSeconds":864000}` | RevocationRulesTest#crlNextUpdateInterval |
| 4.9.7 (update at least every 7 days) | CRL is current at the trusted evaluation time | `CRL-FRESHNESS` | ERROR | — → — (ISSUANCE_TIME) | `{"maxFutureSkewSeconds":300,"maxAgeSeconds":604800}` | RevocationRulesTest#crlFreshness |
| 7.1.3.2 | CRL signature AlgorithmIdentifier is an exact permitted encoding | `CRL-SIGNATURE-ALG-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d01010b0500","300d06092a864886f70d01010c0500","300d06092a864886f70d01010d0500","300a06082a8648ce3d040302","300a06082a86…` | RevocationRulesTest#crlSigAlgAllowed |
| 7.2.2 | CRL extensions are unique, DER and permitted | `CRL-EXTENSIONS` | ERROR | — → — (ISSUANCE_TIME) | `{"allowed":["2.5.29.35","2.5.29.20","2.5.29.28"]}` | RevocationRulesTest#crlExtensions |
| 7.2.2 CRLReasons | CRL entry reasonCode values are permitted | `CRL-ENTRY-REASON` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedReasons":["1","3","4","5","9"]}` | RevocationRulesTest#crlEntryReason |
| 7.2, 7.2.2.1 | IssuingDistributionPoint matches the declared CRL scope | `CRL-SCOPE-IDP` | ERROR | — → — (ISSUANCE_TIME) | `{"scope":"FULL"}` | RevocationRulesTest#crlScope |
| 7.2.2 (strictly increasing) | cRLNumber present, non-critical, in range and strictly increasing | `CRL-NUMBER` | ERROR | — → — (ISSUANCE_TIME) | `{"requirePrevious":true}` | RevocationRulesTest#crlNumber<br>RevocationRulesTest#crlNumberMonotonic |

## Overlay `cabf-tls-br-dv` — TLS BR Domain Validated subject and policy

Source: CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.2 (eff. 2026-10-04) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 7.1.2.7.2, 7.1.6.1 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","requiredOneOf":["2.23.140.1.2.1"],"forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1"]}` | CertificateRulesTest#certificatePolicies |
| 7.1.2.7.2 (DV subject table) | Subject contains only profile-permitted attributes | `SUBJECT-ATTRIBUTES` | ERROR | — → — (ISSUANCE_TIME) | `{"allowed":["2.5.4.6","2.5.4.3"],"atMostOnce":["2.5.4.6","2.5.4.3"]}` | CertificateRulesTest#subjectAttributes |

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
| 7.1.3.2 | Signature AlgorithmIdentifier is an exact permitted encoding | `ALG-SIGNATURE-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d01010b0500","300d06092a864886f70d01010c0500","300d06092a864886f70d01010d0500","300a06082a8648ce3d040302","300a06082a86…` | CertificateRulesTest#signatureAlgorithmEncoding |
| 7.1.3.1 | Public key algorithm, parameters and size are permitted and well-formed | `ALG-SPKI-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d0101010500","301306072a8648ce3d020106082a8648ce3d030107","301006072a8648ce3d020106052b81040022","301006072a8648ce3d020…` | CertificateRulesTest#publicKeyRsaSize<br>CertificateRulesTest#publicKeyEcParams |

## Overlay `cabf-tls-br-ocsp` — TLS BR OCSP response requirements

Source: CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §4.9.9, 4.9.10, 7.3 (eff. 2026-10-04) [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 4.9.10 | Each SingleResponse has nextUpdate and an interval within bounds | `OCSP-VALIDITY-INTERVAL` | ERROR | — → — (PRODUCED_AT) | `{"minSeconds":28800,"maxSeconds":864000}` | RevocationRulesTest#ocspValidityInterval |
| 4.9.9 (no later than four days after thisUpdate) | producedAt/thisUpdate not in the future, response not stale or expired | `OCSP-FRESHNESS` | ERROR | — → — (ISSUANCE_TIME) | `{"maxFutureSkewSeconds":300,"maxAgeSeconds":345600}` | RevocationRulesTest#ocspFreshness |
| 7.1.3.2 | BasicOCSPResponse signatureAlgorithm is an exact permitted encoding | `OCSP-SIGNATURE-ALG-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d01010b0500","300d06092a864886f70d01010c0500","300d06092a864886f70d01010d0500","300a06082a8648ce3d040302","300a06082a86…` | RevocationRulesTest#ocspSigAlg |
| 7.3.2 | SingleResponses are within count limits and carry no reasonCode extension | `OCSP-SINGLE-RESPONSES` | ERROR | — → — (ISSUANCE_TIME) | `{"maxResponses":1}` | RevocationRulesTest#ocspSingleResponses |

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
| 7.1.3.2 | Signature AlgorithmIdentifier is an exact permitted encoding — _RSASSA-PSS encodings are permitted by BR but not enabled in this release_ | `ALG-SIGNATURE-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d01010b0500","300d06092a864886f70d01010c0500","300d06092a864886f70d01010d0500","300a06082a8648ce3d040302","300a06082a86…` | CertificateRulesTest#signatureAlgorithmEncoding |
| 6.1.5, 6.1.6, 7.1.3.1 | Public key algorithm, parameters and size are permitted and well-formed | `ALG-SPKI-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d0101010500","301306072a8648ce3d020106082a8648ce3d030107","301006072a8648ce3d020106052b81040022","301006072a8648ce3d020…` | CertificateRulesTest#publicKeyRsaSize<br>CertificateRulesTest#publicKeyEcParams |
| 7.1.2.7.11 | keyUsage presence, criticality, encoding and bits match the profile | `X509-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MAY","critical":true,"rsaPermitted":["digitalSignature","keyEncipherment","dataEncipherment"],"rsaRequireOneOf":["digitalSignature","keyEncipher…` | CertificateRulesTest#keyUsage<br>CertificateRulesTest#keyUsageEcEncipherment |
| 7.1.2.7.11 (SHOULD / NOT RECOMMENDED) | keyUsage presence, criticality, encoding and bits match the profile | `X509-KEY-USAGE` | WARNING | — → — (ISSUANCE_TIME) | `{"presence":"MUST","critical":true,"rsaPermitted":["digitalSignature","keyEncipherment"],"rsaRequired":["digitalSignature"],"ecPermitted":["digitalSignature"…` | CertificateRulesTest#keyUsage<br>CertificateRulesTest#keyUsageEcEncipherment |
| 7.1.2.7.10 | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","critical":false,"required":["1.3.6.1.5.5.7.3.1"],"permitted":["1.3.6.1.5.5.7.3.2"],"forbidden":["1.3.6.1.5.5.7.3.3","1.3.6.1.5.5.7.3.4","…` | CertificateRulesTest#extendedKeyUsage |
| 7.1.2.7.10 (any other value NOT RECOMMENDED) | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | WARNING | — → — (ISSUANCE_TIME) | `{"presence":"MUST","required":["1.3.6.1.5.5.7.3.1"],"permitted":["1.3.6.1.5.5.7.3.2"],"allowOthers":false}` | CertificateRulesTest#extendedKeyUsage |
| 7.1.2.7.8 | basicConstraints matches the profile | `X509-BASIC-CONSTRAINTS` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MAY","ca":false,"critical":true,"pathLen":"absent"}` | CertificateRulesTest#basicConstraints |
| 7.1.2.7.6 (NOT RECOMMENDED) | subjectKeyIdentifier presence and value | `X509-SUBJECT-KEY-ID` | WARNING | — → — (ISSUANCE_TIME) | `{"presence":"MUST_NOT"}` | CertificateRulesTest#subjectKeyIdentifier |
| 7.1.2.11.1 | authorityKeyIdentifier presence and form | `X509-AUTHORITY-KEY-ID` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST"}` | CertificateRulesTest#authorityKeyIdentifier |
| 7.1.2.7.12 | subjectAltName presence and criticality | `X509-SAN-PRESENCE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST"}` | CertificateRulesTest#sanPresence |
| 7.1.2.7.12, 3.2.2.6 | SAN contains only valid public dNSName/iPAddress identities | `TLS-SAN-IDENTITIES` | ERROR | — → — (ISSUANCE_TIME) | `{"allowWildcard":true,"allowIp":true}` | CertificateRulesTest#tlsSanIdentities<br>CertificateRulesTest#tlsSanWildcardAndIdn<br>CertificateRulesTest#tlsSanReservedIp |
| 7.1.4.3 | commonName, if present, is one of the SAN values | `TLS-SUBJECT-CN-FROM-SAN` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#commonNameNotInSan |
| 7.1.2.7.7 | authorityInformationAccess uses only permitted methods and HTTP URIs | `X509-AIA` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MAY","httpOnly":true}` | CertificateRulesTest#authorityInformationAccess |
| 7.1.2.7.7 (caIssuers SHOULD) | authorityInformationAccess uses only permitted methods and HTTP URIs | `X509-AIA` | WARNING | — → — (ISSUANCE_TIME) | `{"presence":"MAY","requireCaIssuers":true,"httpOnly":true}` | CertificateRulesTest#authorityInformationAccess |
| 7.1.2.11.2 / 1.6.1 Short-lived | cRLDistributionPoints presence and form | `X509-CRL-DISTRIBUTION-POINTS` | ERROR | — → 2026-03-15T00:00:00Z (NOT_BEFORE) | `{"presence":"BR_SUBSCRIBER","shortLivedMaxSeconds":864000}` | CertificateRulesTest#crlDistributionPoints |
| 7.1.2.11.2 / 1.6.1 Short-lived | cRLDistributionPoints presence and form | `X509-CRL-DISTRIBUTION-POINTS` | ERROR | 2026-03-15T00:00:00Z → — (NOT_BEFORE) | `{"presence":"BR_SUBSCRIBER","shortLivedMaxSeconds":604800}` | CertificateRulesTest#crlDistributionPoints |
| 7.1.2.7.6 | nameConstraints presence and form | `X509-NAME-CONSTRAINTS` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST_NOT"}` | CertificateRulesTest#nameConstraints |
| 7.1.2.9 / RFC 6962 3.1 | Precertificate poison is critical with an ASN.1 NULL value | `CT-PRECERT-POISON` | ERROR | — → — (ISSUANCE_TIME) | `{}` | CertificateRulesTest#precertPoison |
| 7.1.2.7.9 | certificatePolicies asserts the profile's policy identifiers | `X509-CERTIFICATE-POLICIES` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","forbidAnyPolicy":true,"allowedOther":["*"],"allowedQualifiers":["1.3.6.1.5.5.7.2.1"]}` | CertificateRulesTest#certificatePolicies |

## Overlay `cca-esign-candidate-unverified` — CANDIDATE eSign certificate lifetime from CCA search snippet - NOT VERIFIED against the full CCA text

Source: CCA e-authentication guidelines for eSign (CCA-EAUTH) 1.7 (27.01.2021) - per search snippet only §eSign certificate validity (eff. 2021-01-27) [UNVERIFIED]. Applies to trust programs: CCA_INDIA_PKI.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| eSign certificate validity (30 minutes) | Validity period does not exceed the profile maximum in effect — _Source text could not be retrieved (cca.gov.in unreachable). Keep profile UNAVAILABLE until verified._ | `VALIDITY-MAX` | ERROR | — → — (NOT_BEFORE) | `{"maxSeconds":1800}` | CertificateRulesTest#validityMaximum<br>CertificateRulesTest#validityMaximumEffectiveDateBoundary |

## Overlay `chrome-ct-policy` — Chrome CT policy: embedded SCTs and precertificate linkage

Source: Chrome Certificate Transparency Policy chromium/ct-policy@72e28560 §Embedded SCTs [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| Embedded SCTs | Final certificate embeds a well-formed SCT list with enough SCTs — _Log identity/state and SCT signatures require the trusted CT log list: external evidence, not implemented_ | `CT-EMBEDDED-SCTS` | ERROR | — → — (ISSUANCE_TIME) | `{"required":true,"minSctsShortLived":2,"minSctsLongLived":3,"shortLivedMaxDays":180}` | CertificateRulesTest#embeddedScts |
| RFC 6962 3.1 | Final certificate TBS equals the precertificate TBS minus poison plus SCT list | `LINK-PRECERT-FINAL-MATCH` | ERROR | — → — (ISSUANCE_TIME) | `{"required":true,"allowPrecertSigningCert":false}` | LinkingRulesTest#precertMatches<br>LinkingRulesTest#precertMismatch<br>LinkingRulesTest#precertMissingIndeterminate |

## Overlay `platform-linking-certificate` — Certificate-to-issuer linking against the approved immutable bundle

Source: Leaf Checker platform controls 1.0 §docs/SOFTWARE_DOCUMENTATION.md [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_PKI, CCA_INDIA_SSL, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
|  | Signer is an authorised CA in the approved immutable issuer bundle | `LINK-ISSUER-AUTHORIZED` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#unknownIssuerFails<br>LinkingRulesTest#ambiguousIssuerIndeterminate<br>LinkingRulesTest#rolloverWindow<br>LinkingRulesTest#declaredSignerMismatch |
| RFC 5280 7.1 / BR 7.1.4.1 | issuer is byte-for-byte identical to the issuing CA subject | `LINK-ISSUER-NAME-BYTES` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#issuerNameBytes |
| RFC 5280 4.2.1.1 | authorityKeyIdentifier equals the issuing CA subjectKeyIdentifier | `LINK-AKI-EQUALS-ISSUER-SKI` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#akiMismatch |
| RFC 5280 6.1.3 | Signature verifies under the issuing CA public key | `LINK-SIGNATURE-VALID` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#signatureVerifies<br>LinkingRulesTest#signatureWrongKey |
| BR 7.1.3.2 | Signature algorithm is consistent with the issuer key type and curve | `LINK-SIGALG-MATCHES-ISSUER-KEY` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#sigAlgKeyMismatch |
| RFC 5280 4.2.1.9/6.1.4 | Issuer is a CA permitted to sign this artifact (BC, KU, pathLen, EKU chaining) | `LINK-ISSUER-CAN-SIGN` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#issuerNotCa<br>LinkingRulesTest#ekuChaining |
| RFC 5280 4.2.1.10 | Subject and SAN names satisfy name constraints of every CA on the path | `LINK-NAME-CONSTRAINTS` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#nameConstraintsViolation |
| RFC 5280 6.1 | PKIX path to an approved trust anchor validates at the trusted time | `LINK-PKIX-PATH` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#pathValid<br>LinkingRulesTest#pathExpiredIssuer |
| RFC 5280 6.1.3 | Certificate validity lies within the issuing CA validity | `LINK-VALIDITY-WITHIN-ISSUER` | WARNING | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#validityBeyondIssuer |
|  | Signed artifact is exactly what the pre-sign approval authorised | `LINK-APPROVAL-BINDING` | ERROR | — → — (ISSUANCE_TIME) | `{"required":true}` | LinkingRulesTest#approvalBinding<br>LinkingRulesTest#approvalTbsMismatch |

## Overlay `platform-linking-crl` — CRL-to-authorized-signer linking

Source: Leaf Checker platform controls 1.0 §docs/SOFTWARE_DOCUMENTATION.md [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_PKI, CCA_INDIA_SSL, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
|  | Signer is an authorised CA in the approved immutable issuer bundle | `LINK-ISSUER-AUTHORIZED` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#unknownIssuerFails<br>LinkingRulesTest#ambiguousIssuerIndeterminate<br>LinkingRulesTest#rolloverWindow<br>LinkingRulesTest#declaredSignerMismatch |
| BR 7.2 issuer | issuer is byte-for-byte identical to the issuing CA subject | `LINK-ISSUER-NAME-BYTES` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#issuerNameBytes |
| RFC 5280 5.2.1 | authorityKeyIdentifier equals the issuing CA subjectKeyIdentifier | `LINK-AKI-EQUALS-ISSUER-SKI` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#akiMismatch |
| RFC 5280 5.1.1.3 | Signature verifies under the issuing CA public key | `LINK-SIGNATURE-VALID` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#signatureVerifies<br>LinkingRulesTest#signatureWrongKey |
| BR 7.1.3.2 | Signature algorithm is consistent with the issuer key type and curve | `LINK-SIGALG-MATCHES-ISSUER-KEY` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#sigAlgKeyMismatch |
| RFC 5280 4.2.1.3 cRLSign | Issuer is a CA permitted to sign this artifact (BC, KU, pathLen, EKU chaining) | `LINK-ISSUER-CAN-SIGN` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#issuerNotCa<br>LinkingRulesTest#ekuChaining |
| RFC 5280 6.1 | PKIX path to an approved trust anchor validates at the trusted time | `LINK-PKIX-PATH` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#pathValid<br>LinkingRulesTest#pathExpiredIssuer |
|  | Signed artifact is exactly what the pre-sign approval authorised | `LINK-APPROVAL-BINDING` | ERROR | — → — (ISSUANCE_TIME) | `{"required":true}` | LinkingRulesTest#approvalBinding<br>LinkingRulesTest#approvalTbsMismatch |

## Overlay `platform-linking-ocsp` — OCSP-to-certificate/issuer/responder linking

Source: Leaf Checker platform controls 1.0 §docs/SOFTWARE_DOCUMENTATION.md [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_PKI, CCA_INDIA_SSL, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
|  | Signer is an authorised CA in the approved immutable issuer bundle | `LINK-ISSUER-AUTHORIZED` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#unknownIssuerFails<br>LinkingRulesTest#ambiguousIssuerIndeterminate<br>LinkingRulesTest#rolloverWindow<br>LinkingRulesTest#declaredSignerMismatch |
| RFC 6960 4.2.2.2 / BR 7.1.2.8 | OCSP response is signed by the issuing CA or its authorised delegated responder | `LINK-OCSP-RESPONDER-AUTHORIZED` | ERROR | — → — (ISSUANCE_TIME) | `{"requireNoCheck":true}` | LinkingRulesTest#ocspSignedByCa<br>LinkingRulesTest#ocspDelegatedResponder<br>LinkingRulesTest#ocspUnauthorizedResponder |
| RFC 6960 4.1.1 | CertID identifies the target certificate and its issuing CA | `LINK-OCSP-CERTID-MATCH` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#ocspCertIdMatch<br>LinkingRulesTest#ocspCertIdWrongSerial<br>LinkingRulesTest#ocspMissingTargetIndeterminate |
|  | Signed artifact is exactly what the pre-sign approval authorised | `LINK-APPROVAL-BINDING` | ERROR | — → — (ISSUANCE_TIME) | `{"required":true}` | LinkingRulesTest#approvalBinding<br>LinkingRulesTest#approvalTbsMismatch |

## Overlay `platform-linking-self-signed` — Self-signed root checks

Source: Leaf Checker platform controls 1.0 §docs/SOFTWARE_DOCUMENTATION.md [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_PKI, CCA_INDIA_SSL, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
|  | Signer is an authorised CA in the approved immutable issuer bundle | `LINK-ISSUER-AUTHORIZED` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#unknownIssuerFails<br>LinkingRulesTest#ambiguousIssuerIndeterminate<br>LinkingRulesTest#rolloverWindow<br>LinkingRulesTest#declaredSignerMismatch |
| RFC 5280 6.1 | Signature verifies under the issuing CA public key | `LINK-SIGNATURE-VALID` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#signatureVerifies<br>LinkingRulesTest#signatureWrongKey |
| BR 7.1.3.2 | Signature algorithm is consistent with the issuer key type and curve | `LINK-SIGALG-MATCHES-ISSUER-KEY` | ERROR | — → — (ISSUANCE_TIME) | `{}` | LinkingRulesTest#sigAlgKeyMismatch |

## Overlay `platform-tls-client` — TLS client authentication EKU (no CA/B BR exists for client-only certificates)

Source: Leaf Checker platform controls 1.0 §docs/SOFTWARE_DOCUMENTATION.md [VERIFIED_TEXT]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_PKI, CCA_INDIA_SSL, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| RFC 5280 4.2.1.12 | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","required":["1.3.6.1.5.5.7.3.2"],"permitted":[],"forbidden":["1.3.6.1.5.5.7.3.1","2.5.29.37.0"],"allowOthers":false}` | CertificateRulesTest#extendedKeyUsage |
|  | basicConstraints matches the profile | `X509-BASIC-CONSTRAINTS` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MAY","ca":false,"pathLen":"absent"}` | CertificateRulesTest#basicConstraints |

## Overlay `rfc3161-tsa` — RFC 3161 TSA certificate EKU requirement

Source: RFC 3161 August 2001 §2.3 [UNVERIFIED]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_PKI, CCA_INDIA_SSL, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 2.3 | extKeyUsage presence and key purposes match the profile | `X509-EXT-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","critical":true,"required":["1.3.6.1.5.5.7.3.8"],"permitted":[],"allowOthers":false}` | CertificateRulesTest#extendedKeyUsage |
| 2.3 (platform: signing key usage) | keyUsage presence, criticality, encoding and bits match the profile | `X509-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","critical":true,"rsaPermitted":["digitalSignature","nonRepudiation"],"rsaRequired":["digitalSignature"],"ecPermitted":["digitalSignature",…` | CertificateRulesTest#keyUsage<br>CertificateRulesTest#keyUsageEcEncipherment |

## Overlay `rfc5280-ca-certificate` — RFC 5280 CA certificate requirements

Source: RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4.2.1.2, 4.2.1.3, 4.2.1.9 (eff. 2008-05-01) [UNVERIFIED]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_PKI, CCA_INDIA_SSL, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 4.2.1.9 | basicConstraints matches the profile | `X509-BASIC-CONSTRAINTS` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","ca":true,"critical":true,"pathLen":"any"}` | CertificateRulesTest#basicConstraints |
| 4.2.1.3 | keyUsage presence, criticality, encoding and bits match the profile | `X509-KEY-USAGE` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST","critical":true,"rsaPermitted":["digitalSignature","nonRepudiation","keyCertSign","cRLSign"],"rsaRequired":["keyCertSign"],"ecPermitted":[…` | CertificateRulesTest#keyUsage<br>CertificateRulesTest#keyUsageEcEncipherment |
| 4.2.1.2 | subjectKeyIdentifier presence and value | `X509-SUBJECT-KEY-ID` | ERROR | — → — (ISSUANCE_TIME) | `{"presence":"MUST"}` | CertificateRulesTest#subjectKeyIdentifier |
| BR 6.1.5 (applied as platform baseline) | Public key algorithm, parameters and size are permitted and well-formed | `ALG-SPKI-ALLOWED` | ERROR | — → — (ISSUANCE_TIME) | `{"allowedDerHex":["300d06092a864886f70d0101010500","301306072a8648ce3d020106082a8648ce3d030107","301006072a8648ce3d020106052b81040022","301006072a8648ce3d020…` | CertificateRulesTest#publicKeyRsaSize<br>CertificateRulesTest#publicKeyEcParams |

## Overlay `rfc5280-certificate` — RFC 5280 certificate profile (all hierarchies)

Source: RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §4 (eff. 2008-05-01) [UNVERIFIED]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_PKI, CCA_INDIA_SSL, SYNTHETIC_DEMO.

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

Source: RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598) May 2008 §5 (eff. 2008-05-01) [UNVERIFIED]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_PKI, CCA_INDIA_SSL, SYNTHETIC_DEMO.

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

Source: RFC 6960 June 2013 [UNVERIFIED]. Applies to trust programs: PUBLIC_WEBPKI, PUBLIC_SMIME, PUBLIC_CODESIGNING, CCA_INDIA_PKI, CCA_INDIA_SSL, SYNTHETIC_DEMO.

| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |
|---|---|---|---|---|---|---|
| 4.2.1 | OCSP response is successful, id-pkix-ocsp-basic, v1 | `OCSP-RESPONSE-STATUS` | ERROR | — → — (ISSUANCE_TIME) | `{}` | RevocationRulesTest#ocspStatus |
| 4.2.1 | SingleResponses are within count limits and carry no reasonCode extension | `OCSP-SINGLE-RESPONSES` | ERROR | — → — (ISSUANCE_TIME) | `{"maxResponses":1}` | RevocationRulesTest#ocspSingleResponses |

## Rule catalog

| Rule ID | Title | Types | Phases | Required context | Default sources |
|---|---|---|---|---|---|
| `ALG-SIGNATURE-ALLOWED` | Signature AlgorithmIdentifier is an exact permitted encoding | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.3.2 [VERIFIED_TEXT] |
| `ALG-SPKI-ALLOWED` | Public key algorithm, parameters and size are permitted and well-formed | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §6.1.5, 6.1.6, 7.1.3.1 [VERIFIED_TEXT]; RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.1.2.7 (eff. 2008-05-01) [UNVERIFIED] |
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
| `LINK-AKI-EQUALS-ISSUER-SKI` | authorityKeyIdentifier equals the issuing CA subjectKeyIdentifier | CRL, PRECERTIFICATE, CERTIFICATE | PRE_SIGN, POST_SIGN | ISSUER | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.11.1 [VERIFIED_TEXT]; RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.1.1, 5.2.1 (eff. 2008-05-01) [UNVERIFIED] |
| `LINK-APPROVAL-BINDING` | Signed artifact is exactly what the pre-sign approval authorised | PRECERTIFICATE, OCSP_RESPONSE, CRL, CERTIFICATE | POST_SIGN | ISSUER | Leaf Checker platform control 1.0 §docs/SOFTWARE_DOCUMENTATION.md#approvals [VERIFIED_TEXT] |
| `LINK-ISSUER-AUTHORIZED` | Signer is an authorised CA in the approved immutable issuer bundle | PRECERTIFICATE, OCSP_RESPONSE, CRL, CERTIFICATE | PRE_SIGN, POST_SIGN | ISSUER_RESOLUTION | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7 (issuer) [VERIFIED_TEXT]; RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §6.1 (eff. 2008-05-01) [UNVERIFIED]; Leaf Checker platform control 1.0 §docs/SOFTWARE_DOCUMENTATION.md#approvals [VERIFIED_TEXT] |
| `LINK-ISSUER-CAN-SIGN` | Issuer is a CA permitted to sign this artifact (BC, KU, pathLen, EKU chaining) | CRL, PRECERTIFICATE, CERTIFICATE | PRE_SIGN, POST_SIGN | ISSUER | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.1.3, 4.2.1.9, 6.1.4 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.10.6, 7.1.2.10.7 [VERIFIED_TEXT] |
| `LINK-ISSUER-NAME-BYTES` | issuer is byte-for-byte identical to the issuing CA subject | CRL, PRECERTIFICATE, CERTIFICATE | PRE_SIGN, POST_SIGN | ISSUER | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7, 7.2, 7.1.4.1 [VERIFIED_TEXT]; RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.1.2.4, 7.1 (eff. 2008-05-01) [UNVERIFIED] |
| `LINK-NAME-CONSTRAINTS` | Subject and SAN names satisfy name constraints of every CA on the path | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | ISSUER | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.1.10, 6.1.3(b)(c) (eff. 2008-05-01) [UNVERIFIED] |
| `LINK-OCSP-CERTID-MATCH` | CertID identifies the target certificate and its issuing CA | OCSP_RESPONSE | PRE_SIGN, POST_SIGN | ISSUER, TARGET_CERTIFICATE | RFC 6960 June 2013 §4.1.1, 4.2.2.2, 4.2.1 [UNVERIFIED] |
| `LINK-OCSP-RESPONDER-AUTHORIZED` | OCSP response is signed by the issuing CA or its authorised delegated responder | OCSP_RESPONSE | PRE_SIGN, POST_SIGN | ISSUER | RFC 6960 June 2013 §4.1.1, 4.2.2.2, 4.2.1 [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §4.9.10, 7.1.2.8 [VERIFIED_TEXT] |
| `LINK-PKIX-PATH` | PKIX path to an approved trust anchor validates at the trusted time | CRL, PRECERTIFICATE, CERTIFICATE | PRE_SIGN, POST_SIGN | ISSUER | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §6.1 (eff. 2008-05-01) [UNVERIFIED] |
| `LINK-PRECERT-FINAL-MATCH` | Final certificate TBS equals the precertificate TBS minus poison plus SCT list | CERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 6962 June 2013 §3.1 [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.9 [VERIFIED_TEXT] |
| `LINK-SIGALG-MATCHES-ISSUER-KEY` | Signature algorithm is consistent with the issuer key type and curve | CRL, PRECERTIFICATE, CERTIFICATE | PRE_SIGN, POST_SIGN | ISSUER | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.3.2.1, 7.1.3.2.2 [VERIFIED_TEXT]; RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.1.2.3 (eff. 2008-05-01) [UNVERIFIED] |
| `LINK-SIGNATURE-VALID` | Signature verifies under the issuing CA public key | CRL, PRECERTIFICATE, CERTIFICATE | POST_SIGN | ISSUER | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.1.1.3, 5.1.1.3, 6.1.3 (eff. 2008-05-01) [UNVERIFIED] |
| `LINK-VALIDITY-WITHIN-ISSUER` | Certificate validity lies within the issuing CA validity | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | ISSUER | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §6.1.3(a)(2) (eff. 2008-05-01) [UNVERIFIED] |
| `OCSP-FRESHNESS` | producedAt/thisUpdate not in the future, response not stale or expired | OCSP_RESPONSE | PRE_SIGN, POST_SIGN | — | RFC 6960 June 2013 §4.2 [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §4.9.9 [VERIFIED_TEXT] |
| `OCSP-RESPONSE-STATUS` | OCSP response is successful, id-pkix-ocsp-basic, v1 | OCSP_RESPONSE | PRE_SIGN, POST_SIGN | — | RFC 6960 June 2013 §4.2 [UNVERIFIED] |
| `OCSP-SIGNATURE-ALG-ALLOWED` | BasicOCSPResponse signatureAlgorithm is an exact permitted encoding | OCSP_RESPONSE | POST_SIGN | — | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.3.2 [VERIFIED_TEXT] |
| `OCSP-SINGLE-RESPONSES` | SingleResponses are within count limits and carry no reasonCode extension | OCSP_RESPONSE | PRE_SIGN, POST_SIGN | — | RFC 6960 June 2013 §4.2 [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.3, 7.3.2 [VERIFIED_TEXT] |
| `OCSP-VALIDITY-INTERVAL` | Each SingleResponse has nextUpdate and an interval within bounds | OCSP_RESPONSE | PRE_SIGN, POST_SIGN | — | RFC 6960 June 2013 §4.2 [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §4.9.9, 4.9.10 [VERIFIED_TEXT] |
| `SMIME-MAILBOX-IDENTITIES` | S/MIME mailbox identities are well-formed (incl. internationalised addresses) | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum S/MIME Baseline Requirements 1.0.16 (cabforum/smime@466cb409) §7.1.2.3(h), 7.1.4.2.1 [VERIFIED_TEXT]; RFC 9598 May 2024 §3 [UNVERIFIED]; RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.1.6 (eff. 2008-05-01) [UNVERIFIED] |
| `SUBJECT-ATTRIBUTES` | Subject contains only profile-permitted attributes | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.2-7.1.2.7.4, 7.1.2.10.2 [VERIFIED_TEXT]; CA/B Forum S/MIME Baseline Requirements 1.0.16 (cabforum/smime@466cb409) §7.1.4.2 [VERIFIED_TEXT] |
| `SUBJECT-ENCODING` | Subject attribute values are non-empty and correctly typed | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.1.2.4, Appendix A (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.4.2 [VERIFIED_TEXT] |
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
| `X509-EXT-KEY-USAGE` | extKeyUsage presence and key purposes match the profile | CERTIFICATE, PRECERTIFICATE | PRE_SIGN, POST_SIGN | — | RFC 5280 May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited) §4.2.1.12 (eff. 2008-05-01) [UNVERIFIED]; CA/B Forum TLS Baseline Requirements 2.3.1 (cabforum/servercert@3574ae80) §7.1.2.7.10 [VERIFIED_TEXT]; CA/B Forum S/MIME Baseline Requirements 1.0.16 (cabforum/smime@466cb409) §7.1.2.3(f) [VERIFIED_TEXT] |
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

- Subscriber key in hardware (CSBR 6.2.7.4)
- Identity verification per CCA Identity Verification Guidelines (IVG)
- Key generation in FIPS 140 / CC certified token (CCA guidelines, unverified)
- Aadhaar/eKYC authentication evidence
- One-time key deletion after signing (HSM evidence)
- Key ceremony
- CCADB disclosure if publicly trusted
- Status correctness vs CA database
- Mailbox control validation (SBR 3.2.2)
- CRL completeness vs CA database
- CCA SSL issuance from a separate offline system (CCA SSL FAQ, unverified)
- Domain/IP control validation per BR 3.2.2.4/3.2.2.5 and CAA checking (BR 3.2.2.8)
- CSPRNG serial generation (BR 7.1.2.7)
- CT log submission and SCT verification against the trusted log list
- Key compromise / weak-key blocklists beyond engines (BR 6.1.1.3)
- Audits (WebTrust/ETSI), CCADB disclosure, root program inclusion
- Organization identity validation (BR 3.2.2.1)
- TSA clock and audit
- Completeness of revoked CA entries
- Organization identity validation (CSBR 3.2.2)
- Subscriber key protection in HSM/hardware (CSBR 6.2.7.4)
- Responder key protection
- Status correctness vs CA database; unassigned serial handling (BR 4.9.10)
- Root key ceremony, root program inclusion
- CAA for email (SBR 3.2.2.3)
- Key ceremony evidence
- Cross-certificate disclosure (CCADB)
- Completeness of revoked entries vs CA database
- Publication within 24h of revocation
- Subscriber identity validation per applicable CPS
- TSA clock accuracy and audit (CSBR 6.8)
- Issuer authorization for each exact profile (CCA licence / CPS approval / root program inclusion)
- CT log list (log identity, state, SCT signature verification)
- Revocation status completeness against the CA database
- Key generation, HSM custody and ceremony evidence
- Audit reports (WebTrust/ETSI/CCA compliance audit)
