#!/usr/bin/env python3
"""Generates the Leaf Checker policy (overlays, profiles, manifest) under deploy/policy.

Every requirement value lives here, next to the source section it comes from, so a reviewer can audit one file.
After running it, regenerate and pin the synthetic issuer bundle:

    python3 scripts/gen-policy.py
    java -cp <testkit classpath> nixi.leafchecker.testkit.DemoPkiGenerator deploy/policy deploy/demo/keys

Sources (text read for this release):
  TLS BR 2.3.1 (cabforum/servercert@3574ae80), EV Guidelines 2.0.4 (same repository),
  S/MIME BR 1.0.17 (cabforum/smime@86ed93ea), Code Signing BR 3.11.0 (cabforum/code-signing@cbf97739),
  Chrome CT policy (chromium/ct-policy@72e28560).
"""
import json
import os
import shutil

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "deploy", "policy")
POLICY_VERSION = "2026.11.28-1"
PROFILE_REVISION = "2026.11.1"


def src(document, revision, section, effective=None, verification="VERIFIED_TEXT"):
    return {"document": document, "revision": revision, "section": section, "effective": effective, "verification": verification}


BR = lambda sec: src("CA/B Forum TLS Baseline Requirements", "2.3.1 (cabforum/servercert@3574ae80)", sec, "2026-10-04")
EVG = lambda sec: src("CA/B Forum EV Guidelines", "2.0.4 (cabforum/servercert@3574ae80)", sec)
SBR = lambda sec: src("CA/B Forum S/MIME Baseline Requirements", "1.0.17 (cabforum/smime@86ed93ea)", sec, "2026-11-20")
CSBR = lambda sec: src("CA/B Forum Code Signing Baseline Requirements", "3.11.0 (cabforum/code-signing@cbf97739)", sec)
CHROME = src("Chrome Certificate Transparency Policy", "chromium/ct-policy@72e28560", "Embedded SCTs")
RFC5280 = src("RFC 5280 (+RFC 6818, 8398, 8399, 9549, 9598)", "May 2008", "4, 5", "2008-05-01", "UNVERIFIED")
RFC6960 = src("RFC 6960", "June 2013", "4.2", None, "UNVERIFIED")
RFC3161 = src("RFC 3161", "August 2001", "2.3", None, "UNVERIFIED")
PLAT = src("Leaf Checker platform controls", "1.0", "docs/SOFTWARE_DOCUMENTATION.md", None)
NIXI_CPS = src("NIXI CA CP/CPS and profile specifications", "NOT SUPPLIED", "-", None, "UNVERIFIED")
CCA_SSL = src("CCA Guidelines for issuance of SSL certificates (CCA-SSL)", "1.4 (Aug 2020) per search snippet", "-", "2020-08-01", "UNVERIFIED")
RCAI_SSL = src("RCAI SSL Root CPS", "4.6 (21 Jan 2026) per search snippet", "-", "2026-01-21", "UNVERIFIED")

ALL_PROGRAMS = ["PUBLIC_WEBPKI", "PUBLIC_SMIME", "PUBLIC_CODESIGNING", "CCA_INDIA_SSL", "SYNTHETIC_DEMO"]
TLS = ["PUBLIC_WEBPKI", "SYNTHETIC_DEMO"]
SMIME = ["PUBLIC_SMIME", "SYNTHETIC_DEMO"]
CODE = ["PUBLIC_CODESIGNING", "SYNTHETIC_DEMO"]

# BR 7.1.3.2: exact AlgorithmIdentifier encodings (PKCS#1 v1.5, RSASSA-PSS, ECDSA)
SIG = ["300d06092a864886f70d01010b0500", "300d06092a864886f70d01010c0500", "300d06092a864886f70d01010d0500",
       "304106092a864886f70d01010a3034a00f300d06096086480165030402010500a11c301a06092a864886f70d010108300d06096086480165030402010500a203020120",
       "304106092a864886f70d01010a3034a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130",
       "304106092a864886f70d01010a3034a00f300d06096086480165030402030500a11c301a06092a864886f70d010108300d06096086480165030402030500a203020140",
       "300a06082a8648ce3d040302", "300a06082a8648ce3d040303", "300a06082a8648ce3d040304"]
# BR 7.1.3.1: rsaEncryption with NULL; P-256 / P-384 / P-521 named curves
SPKI = ["300d06092a864886f70d0101010500", "301306072a8648ce3d020106082a8648ce3d030107",
        "301006072a8648ce3d020106052b81040022", "301006072a8648ce3d020106052b81040023"]

# Attribute OIDs
C, ST, L, POSTAL, STREET, O, OU, CN = "2.5.4.6", "2.5.4.8", "2.5.4.7", "2.5.4.17", "2.5.4.9", "2.5.4.10", "2.5.4.11", "2.5.4.3"
SURNAME, GIVEN, SERIAL, TITLE, PSEUDONYM = "2.5.4.4", "2.5.4.42", "2.5.4.5", "2.5.4.12", "2.5.4.65"
EMAIL, ORGID, BCAT, DC = "1.2.840.113549.1.9.1", "2.5.4.97", "2.5.4.15", "0.9.2342.19200300.100.1.25"
JUR_L, JUR_ST, JUR_C = "1.3.6.1.4.1.311.60.2.1.1", "1.3.6.1.4.1.311.60.2.1.2", "1.3.6.1.4.1.311.60.2.1.3"
# EKUs
SERVER, CLIENT, CODESIGN, EMAILP, TIMESTAMP, OCSPSIGN, ANYEKU, PRECERT_EKU = (
    "1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2", "1.3.6.1.5.5.7.3.3", "1.3.6.1.5.5.7.3.4", "1.3.6.1.5.5.7.3.8",
    "1.3.6.1.5.5.7.3.9", "2.5.29.37.0", "1.3.6.1.4.1.11129.2.4.4")
CPS_QUALIFIER = "1.3.6.1.5.5.7.2.1"
UNOTICE_QUALIFIER = "1.3.6.1.5.5.7.2.2"


def b(rule, sev="ERROR", params=None, section=None, frm=None, until=None, basis=None, note=None):
    return {"rule": rule, "section": section, "severity": sev, "params": params or {}, "effectiveFrom": frm,
            "effectiveUntil": until, "basis": basis, "note": note}


OVERLAYS = {}


def overlay(oid, revision, title, source, applies, bindings):
    OVERLAYS[oid] = {"id": oid, "revision": revision, "title": title, "source": source, "appliesToTrustPrograms": applies, "bindings": bindings}


def cp(required_one_of, section, frm=None, basis=None, allowed_qualifiers=(CPS_QUALIFIER,)):
    return b("X509-CERTIFICATE-POLICIES", params={"presence": "MUST", "requiredOneOf": required_one_of, "forbidAnyPolicy": True,
                                                   "allowedOther": ["*"], "allowedQualifiers": list(allowed_qualifiers)},
             section=section, frm=frm, basis=basis)


# ---------------------------------------------------------------------------------------------------- common
overlay("rfc5280-certificate", "2008-05", "RFC 5280 certificate profile (all hierarchies)", RFC5280, ALL_PROGRAMS, [
    b("X509-VERSION-V3", section="4.1.2.1"), b("X509-EXT-NO-DUPLICATES", section="4.2"), b("X509-EXT-VALUE-DER", section="4.1 / X.690"),
    b("X509-EXT-CRITICAL-DEFAULT", section="X.690 11.5"), b("X509-EXT-UNKNOWN-CRITICAL", section="4.2"), b("X509-EXTENSIONS-NONEMPTY", section="4.1"),
    b("X509-SERIAL-RFC5280", section="4.1.2.2"), b("X509-VALIDITY-ORDER", section="4.1.2.5"), b("X509-VALIDITY-ENCODING", section="4.1.2.5"),
    b("X509-NO-UNIQUE-IDS", section="4.1.2.8"), b("X509-SIGALG-MATCH", section="4.1.1.2"), b("SUBJECT-ENCODING", section="4.1.2.4"),
    b("X509-AUTHORITY-KEY-ID", params={"presence": "MUST", "allowSelfSignedAbsent": True}, section="4.2.1.1"),
    b("X509-SAN-PRESENCE", params={"presence": "MAY"}, section="4.2.1.6")])

overlay("platform-linking-certificate", "1.0", "Certificate-to-issuer linking against the approved immutable bundle", PLAT, ALL_PROGRAMS, [
    b("LINK-ISSUER-AUTHORIZED"), b("LINK-ISSUER-NAME-BYTES", section="RFC 5280 7.1 / BR 7.1.4.1"), b("LINK-AKI-EQUALS-ISSUER-SKI", section="RFC 5280 4.2.1.1"),
    b("LINK-SIGNATURE-VALID", section="RFC 5280 6.1.3"), b("LINK-SIGALG-MATCHES-ISSUER-KEY", section="BR 7.1.3.2"), b("LINK-ISSUER-CAN-SIGN", section="RFC 5280 4.2.1.9/6.1.4"),
    b("LINK-NAME-CONSTRAINTS", section="RFC 5280 4.2.1.10"), b("LINK-PKIX-PATH", section="RFC 5280 6.1"),
    b("LINK-VALIDITY-WITHIN-ISSUER", "WARNING", section="RFC 5280 6.1.3"), b("LINK-APPROVAL-BINDING", params={"required": True})])
overlay("platform-linking-crl", "1.0", "CRL-to-authorized-signer linking", PLAT, ALL_PROGRAMS, [
    b("LINK-ISSUER-AUTHORIZED"), b("LINK-ISSUER-NAME-BYTES", section="BR 7.2 issuer"), b("LINK-AKI-EQUALS-ISSUER-SKI", section="RFC 5280 5.2.1"),
    b("LINK-SIGNATURE-VALID", section="RFC 5280 5.1.1.3"), b("LINK-SIGALG-MATCHES-ISSUER-KEY", section="BR 7.1.3.2"),
    b("LINK-ISSUER-CAN-SIGN", section="RFC 5280 4.2.1.3 cRLSign"), b("LINK-PKIX-PATH", section="RFC 5280 6.1"), b("LINK-APPROVAL-BINDING", params={"required": True})])
overlay("platform-linking-ocsp", "1.0", "OCSP-to-certificate/issuer/responder linking", PLAT, ALL_PROGRAMS, [
    b("LINK-ISSUER-AUTHORIZED"), b("LINK-OCSP-RESPONDER-AUTHORIZED", params={"requireNoCheck": True}, section="RFC 6960 4.2.2.2 / BR 7.1.2.8"),
    b("LINK-OCSP-CERTID-MATCH", section="RFC 6960 4.1.1"), b("LINK-APPROVAL-BINDING", params={"required": True})])
overlay("platform-linking-self-signed", "1.0", "Self-signed root checks", PLAT, ALL_PROGRAMS, [
    b("LINK-ISSUER-AUTHORIZED"), b("LINK-SIGNATURE-VALID", section="RFC 5280 6.1"), b("LINK-SIGALG-MATCHES-ISSUER-KEY", section="BR 7.1.3.2")])
overlay("rfc5280-ca-certificate", "2008-05", "RFC 5280 CA certificate requirements", RFC5280, ALL_PROGRAMS, [
    b("X509-BASIC-CONSTRAINTS", params={"presence": "MUST", "ca": True, "critical": True, "pathLen": "any"}, section="4.2.1.9"),
    b("X509-KEY-USAGE", params={"presence": "MUST", "critical": True, "rsaPermitted": ["digitalSignature", "nonRepudiation", "keyCertSign", "cRLSign"], "rsaRequired": ["keyCertSign"],
                                "ecPermitted": ["digitalSignature", "nonRepudiation", "keyCertSign", "cRLSign"], "ecRequired": ["keyCertSign"]}, section="4.2.1.3"),
    b("X509-SUBJECT-KEY-ID", params={"presence": "MUST"}, section="4.2.1.2"),
    b("ALG-SPKI-ALLOWED", params={"allowedDerHex": SPKI, "minRsaBits": 2048}, section="BR 6.1.5 (platform baseline)")])
overlay("platform-tls-client", "1.0", "TLS client authentication EKU (no CA/B BR exists for client-only certificates)", PLAT, ALL_PROGRAMS, [
    b("X509-EXT-KEY-USAGE", params={"presence": "MUST", "required": [CLIENT], "permitted": [], "forbidden": [SERVER, ANYEKU], "allowOthers": False}, section="RFC 5280 4.2.1.12"),
    b("X509-BASIC-CONSTRAINTS", params={"presence": "MAY", "ca": False, "pathLen": "absent"})])

# ---------------------------------------------------------------------------------------------------- TLS (BR + EVG)
overlay("cabf-tls-br-subscriber", "2.3.1", "TLS BR subscriber (server) certificate profile", BR("7.1.2.7"), TLS, [
    b("VALIDITY-MAX", params={"maxDays": 398}, section="6.3.2", until="2026-03-15T00:00:00Z", basis="NOT_BEFORE"),
    b("VALIDITY-MAX", params={"maxDays": 200}, section="6.3.2", frm="2026-03-15T00:00:00Z", until="2027-03-15T00:00:00Z", basis="NOT_BEFORE"),
    b("VALIDITY-MAX", params={"maxDays": 100}, section="6.3.2", frm="2027-03-15T00:00:00Z", until="2029-03-15T00:00:00Z", basis="NOT_BEFORE"),
    b("VALIDITY-MAX", params={"maxDays": 47}, section="6.3.2", frm="2029-03-15T00:00:00Z", basis="NOT_BEFORE"),
    b("VALIDITY-NOTBEFORE-SIGNING-TIME", params={"maxBackdateSeconds": 172800, "maxFutureSeconds": 172800}, section="7.1.2.7 (notBefore)"),
    b("BR-SERIAL-64BIT", section="7.1.2.7 (serialNumber)"),
    b("ALG-SIGNATURE-ALLOWED", params={"allowedDerHex": SIG}, section="7.1.3.2 (PKCS#1 v1.5, RSASSA-PSS, ECDSA)"),
    b("ALG-SPKI-ALLOWED", params={"allowedDerHex": SPKI, "minRsaBits": 2048}, section="6.1.5, 6.1.6, 7.1.3.1"),
    b("X509-KEY-USAGE", params={"presence": "MAY", "critical": True, "rsaPermitted": ["digitalSignature", "keyEncipherment", "dataEncipherment"], "rsaRequireOneOf": ["digitalSignature", "keyEncipherment"],
                                "ecPermitted": ["digitalSignature", "keyAgreement"], "ecRequired": ["digitalSignature"]}, section="7.1.2.7.11"),
    b("X509-KEY-USAGE", "WARNING", params={"presence": "MUST", "critical": True, "rsaPermitted": ["digitalSignature", "keyEncipherment"], "rsaRequired": ["digitalSignature"],
                                           "ecPermitted": ["digitalSignature"], "ecRequired": ["digitalSignature"]}, section="7.1.2.7.11 (SHOULD / NOT RECOMMENDED)"),
    b("X509-EXT-KEY-USAGE", params={"presence": "MUST", "critical": False, "required": [SERVER], "permitted": [CLIENT],
                                    "forbidden": [CODESIGN, EMAILP, TIMESTAMP, OCSPSIGN, ANYEKU, PRECERT_EKU], "allowOthers": True}, section="7.1.2.7.10"),
    b("X509-EXT-KEY-USAGE", "WARNING", params={"presence": "MUST", "required": [SERVER], "permitted": [CLIENT], "allowOthers": False}, section="7.1.2.7.10 (any other value NOT RECOMMENDED)"),
    b("X509-BASIC-CONSTRAINTS", params={"presence": "MAY", "ca": False, "critical": True, "pathLen": "absent"}, section="7.1.2.7.8"),
    b("X509-SUBJECT-KEY-ID", "WARNING", params={"presence": "MUST_NOT"}, section="7.1.2.7.6 (NOT RECOMMENDED)"),
    b("X509-AUTHORITY-KEY-ID", params={"presence": "MUST"}, section="7.1.2.11.1"),
    b("X509-SAN-PRESENCE", params={"presence": "MUST"}, section="7.1.2.7.12"),
    b("TLS-SUBJECT-CN-FROM-SAN", section="7.1.4.3"),
    b("SUBJECT-BR-ENCODING-ORDER", section="7.1.4.2"),
    b("X509-AIA", params={"presence": "MAY", "httpOnly": True}, section="7.1.2.7.7"),
    b("X509-AIA", "WARNING", params={"presence": "MAY", "requireCaIssuers": True, "httpOnly": True}, section="7.1.2.7.7 (caIssuers SHOULD)"),
    b("X509-CRL-DISTRIBUTION-POINTS", params={"presence": "BR_SUBSCRIBER", "shortLivedMaxSeconds": 864000}, section="7.1.2.11.2 / 1.6.1", until="2026-03-15T00:00:00Z", basis="NOT_BEFORE"),
    b("X509-CRL-DISTRIBUTION-POINTS", params={"presence": "BR_SUBSCRIBER", "shortLivedMaxSeconds": 604800}, section="7.1.2.11.2 / 1.6.1", frm="2026-03-15T00:00:00Z", basis="NOT_BEFORE"),
    b("X509-NAME-CONSTRAINTS", params={"presence": "MUST_NOT"}, section="7.1.2.7.6"),
    b("CT-PRECERT-POISON", section="7.1.2.9 / RFC 6962 3.1"),
    b("BR-NO-PRECERT-SIGNING-CA", section="7.1.2.4", frm="2026-03-15T00:00:00Z", basis="ISSUANCE_TIME"),
    b("X509-CERTIFICATE-POLICIES", params={"presence": "MUST", "forbidAnyPolicy": True, "allowedOther": ["*"], "allowedQualifiers": [CPS_QUALIFIER]}, section="7.1.2.7.9")])

NOT_REC = "WARNING"
overlay("cabf-tls-br-dv", "2.3.1", "TLS BR Domain Validated subject and policy", BR("7.1.2.7.2"), TLS, [
    cp(["2.23.140.1.2.1"], "7.1.2.7.2, 7.1.6.1"),
    b("TLS-SAN-IDENTITIES", params={"allowWildcard": True, "allowIp": True}, section="7.1.2.7.12, 3.2.2.6"),
    b("SUBJECT-PROFILE", params={"allowOnly": [C, CN], "atMostOnce": [C, CN]}, section="7.1.2.7.2 (DV subject table)")])
overlay("cabf-tls-br-ov", "2.3.1", "TLS BR Organization Validated subject and policy", BR("7.1.2.7.4"), TLS, [
    cp(["2.23.140.1.2.2"], "7.1.2.7.4, 7.1.6.1"),
    b("TLS-SAN-IDENTITIES", params={"allowWildcard": True, "allowIp": True}, section="7.1.2.7.12, 3.2.2.6"),
    b("SUBJECT-PROFILE", params={"required": [C, O], "requireOneOf": [ST + "|" + L], "forbidden": [SURNAME, GIVEN, OU], "atMostOnce": [C, O, CN, ST, L]}, section="7.1.2.7.4 (OV subject table)"),
    b("SUBJECT-PROFILE", NOT_REC, params={"forbidden": [POSTAL, STREET, CN], "allowOnly": [DC, C, ST, L, POSTAL, STREET, O, CN], "noMetadataOnly": False}, section="7.1.2.7.4 (NOT RECOMMENDED attributes)")])
overlay("cabf-tls-br-iv", "2.3.1", "TLS BR Individual Validated subject and policy", BR("7.1.2.7.3"), TLS, [
    cp(["2.23.140.1.2.3"], "7.1.2.7.3, 7.1.6.1"),
    b("TLS-SAN-IDENTITIES", params={"allowWildcard": True, "allowIp": True}, section="7.1.2.7.12, 3.2.2.6"),
    b("SUBJECT-PROFILE", params={"required": [C, SURNAME, GIVEN], "requireOneOf": [ST + "|" + L], "forbidden": [OU], "atMostOnce": [C, CN, ST, L]}, section="7.1.2.7.3 (IV subject table)"),
    b("SUBJECT-PROFILE", NOT_REC, params={"forbidden": [POSTAL, STREET, O, CN], "allowOnly": [C, ST, L, POSTAL, STREET, O, SURNAME, GIVEN, CN], "noMetadataOnly": False}, section="7.1.2.7.3 (NOT RECOMMENDED attributes)")])
EV_SUBJECT_ALLOWED = [C, ST, L, POSTAL, STREET, O, CN, BCAT, JUR_L, JUR_ST, JUR_C, SERIAL, ORGID]
overlay("cabf-evg-subscriber", "2.0.4", "EV Guidelines subscriber (TLS) certificate", EVG("7.1"), TLS, [
    cp(["2.23.140.1.1"], "BR 7.1.2.7.5 / EVG 7.1.6.1"),
    b("TLS-SAN-IDENTITIES", params={"allowWildcard": False, "wildcardOnionOnly": True, "allowIp": False}, section="EVG 7.1.2.1 (no wildcards except Onion; no IP addresses)"),
    b("SUBJECT-PROFILE", params={"required": [O, BCAT, JUR_C, SERIAL, C], "requireOneOf": [ST + "|" + L], "forbidden": [OU], "allowOnly": EV_SUBJECT_ALLOWED,
                                 "atMostOnce": [O, BCAT, JUR_C, JUR_ST, JUR_L, SERIAL, C, CN]}, section="EVG 7.1.4.2"),
    b("EV-BUSINESS-CATEGORY", section="EVG 7.1.4.2.3, 7.1.4.2.4"),
    b("SUBJECT-ORGANIZATION-IDENTIFIER", params={"requireCabfExtension": True}, section="EVG 7.1.2.2, 7.1.4.2.8"),
    b("X509-CRL-DISTRIBUTION-POINTS", params={"presence": "BR_SUBSCRIBER", "shortLivedMaxSeconds": 0}, section="EVG 7.1.4.3(3)")])
overlay("chrome-ct-policy", "72e28560", "Chrome CT policy: verified embedded SCTs and precertificate linkage", CHROME, TLS, [
    b("CT-EMBEDDED-SCTS", params={"required": True, "minSctsShortLived": 2, "minSctsLongLived": 3, "shortLivedMaxDays": 180}, section="Embedded SCTs (structure)"),
    b("CT-SCT-VERIFIED", params={"minSctsShortLived": 2, "minSctsLongLived": 3, "shortLivedMaxDays": 180, "minOperators": 2,
                                 "countableStates": ["qualified", "usable", "readonly", "retired"], "currentStates": ["qualified", "usable", "readonly"]},
      section="Embedded SCTs (signatures, log states, operator diversity)"),
    b("LINK-PRECERT-FINAL-MATCH", params={"required": True, "allowPrecertSigningCert": True}, section="RFC 6962 3.1")])
overlay("cabf-tls-br-ocsp-responder", "2.3.1", "TLS BR OCSP responder certificate profile", BR("7.1.2.8"), TLS, [
    b("X509-EXT-KEY-USAGE", params={"presence": "MUST", "required": [OCSPSIGN], "permitted": [], "allowOthers": False}, section="7.1.2.8.5"),
    b("X509-KEY-USAGE", params={"presence": "MUST", "critical": True, "rsaPermitted": ["digitalSignature"], "rsaRequired": ["digitalSignature"], "ecPermitted": ["digitalSignature"], "ecRequired": ["digitalSignature"]}, section="7.1.2.8.7"),
    b("X509-EXT-REQUIRED", params={"oids": ["1.3.6.1.5.5.7.48.1.5", "2.5.29.35"], "nonCriticalOids": ["1.3.6.1.5.5.7.48.1.5"]}, section="7.1.2.8.2, 7.1.2.8.6"),
    b("X509-EXT-FORBIDDEN", params={"oids": ["2.5.29.30", "2.5.29.17", "2.5.29.31"]}, section="7.1.2.8.2"),
    b("X509-BASIC-CONSTRAINTS", params={"presence": "MAY", "ca": False, "critical": True, "pathLen": "absent"}, section="7.1.2.8.4"),
    b("VALIDITY-NOTBEFORE-SIGNING-TIME", params={"maxBackdateSeconds": 86400, "maxFutureSeconds": 0}, section="7.1.2.8.1"),
    b("BR-SERIAL-64BIT", section="7.1.2.8"), b("ALG-SIGNATURE-ALLOWED", params={"allowedDerHex": SIG}, section="7.1.3.2"),
    b("ALG-SPKI-ALLOWED", params={"allowedDerHex": SPKI}, section="7.1.3.1")])
overlay("cabf-tls-br-precert-signing-ca", "2.3.1", "TLS BR Technically Constrained Precertificate Signing CA (retired 2026-03-15)", BR("7.1.2.4"), TLS, [
    b("POLICY-PROFILE-RETIRED", params={"reason": "BR 7.1.2.4: effective 2026-03-15 this Certificate Profile MUST NOT be used"}, section="7.1.2.4", frm="2026-03-15T00:00:00Z", basis="ISSUANCE_TIME"),
    b("X509-EXT-KEY-USAGE", params={"presence": "MUST", "critical": False, "required": [PRECERT_EKU], "permitted": [], "allowOthers": False}, section="7.1.2.4.2"),
    b("X509-EXT-REQUIRED", params={"oids": ["2.5.29.35", "2.5.29.19", "2.5.29.32", "2.5.29.31", "2.5.29.15", "2.5.29.14", "2.5.29.37"],
                                   "criticalOids": ["2.5.29.19", "2.5.29.15"], "nonCriticalOids": ["2.5.29.35", "2.5.29.32", "2.5.29.31", "2.5.29.14", "2.5.29.37"]}, section="7.1.2.4.1"),
    b("BR-SERIAL-64BIT", section="7.1.2.4"), b("ALG-SIGNATURE-ALLOWED", params={"allowedDerHex": SIG}, section="7.1.3.2")])

# ---------------------------------------------------------------------------------------------------- Code signing (CSBR)
overlay("cabf-csbr-subscriber", "3.11.0", "Code Signing BR subscriber (code signing and timestamp) certificate", CSBR("6.3.2, 7.1.2.3"), CODE, [
    b("ALG-SPKI-ALLOWED", params={"allowedDerHex": SPKI, "minRsaBits": 3072}, section="6.1.5.2"),
    b("ALG-SIGNATURE-ALLOWED", params={"allowedDerHex": SIG}, section="7.1.3.2 (PKCS#1 v1.5, RSASSA-PSS, ECDSA)"),
    b("X509-KEY-USAGE", params={"presence": "MUST", "critical": True, "rsaPermitted": ["digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment", "keyAgreement"],
                                "rsaRequired": ["digitalSignature"], "ecPermitted": ["digitalSignature", "nonRepudiation", "keyAgreement"], "ecRequired": ["digitalSignature"]}, section="7.1.2.3(e)"),
    b("X509-KEY-USAGE", NOT_REC, params={"presence": "MUST", "critical": True, "rsaPermitted": ["digitalSignature"], "rsaRequired": ["digitalSignature"],
                                         "ecPermitted": ["digitalSignature"], "ecRequired": ["digitalSignature"]}, section="7.1.2.3(e) (other bits SHOULD NOT)"),
    b("X509-CRL-DISTRIBUTION-POINTS", params={"presence": "MUST"}, section="7.1.2.3(b)"),
    b("X509-AIA", params={"presence": "MUST", "requireCaIssuers": True, "httpOnly": True}, section="7.1.2.3(c)"),
    b("X509-AUTHORITY-KEY-ID", params={"presence": "MUST"}, section="7.1.2.3(g)"),
    b("X509-BASIC-CONSTRAINTS", params={"presence": "MAY", "ca": False, "pathLen": "absent"}, section="7.1.2.3(d)"),
    b("SUBJECT-BR-ENCODING-ORDER", NOT_REC, section="(BR 7.1.4.2 encodings, applied as guidance)"),
    b("BR-SERIAL-64BIT", section="7.1 (serialNumber)")])
CS_EKU = {"presence": "MUST", "required": [CODESIGN], "permitted": ["1.3.6.1.4.1.311.10.3.13", EMAILP, "1.3.6.1.4.1.311.3.10.3.12"],
          "forbidden": [ANYEKU, SERVER], "allowOthers": True}
CS_COMMON_CODE = [
    b("VALIDITY-MAX", params={"maxMonths": 39}, section="6.3.2", until="2026-03-01T00:00:00Z", basis="NOT_BEFORE"),
    b("VALIDITY-MAX", params={"maxDays": 460}, section="6.3.2", frm="2026-03-01T00:00:00Z", basis="NOT_BEFORE"),
    b("X509-EXT-KEY-USAGE", params=CS_EKU, section="7.1.2.3(f)"),
    b("X509-EXT-KEY-USAGE", NOT_REC, params={**CS_EKU, "allowOthers": False}, section="7.1.2.3(f) (other values SHOULD NOT)")]
overlay("cabf-csbr-ov", "3.11.0", "Code Signing BR non-EV code signing certificate", CSBR("7.1.4.2.2, 7.1.4.2.3, 7.1.6"), CODE, CS_COMMON_CODE + [
    cp(["2.23.140.1.4.1"], "7.1.6.1, 7.1.6.4", frm="2026-09-15T00:00:00Z", basis="NOT_BEFORE"),
    b("SUBJECT-PROFILE", params={"required": [CN, O, C], "requireOneOf": [ST + "|" + L], "forbidden": [DC], "atMostOnce": [CN, O, C]}, section="7.1.4.2.2, 7.1.4.2.3")])
overlay("cabf-csbr-ev", "3.11.0", "Code Signing BR EV code signing certificate", CSBR("7.1.4.2.2, 7.1.4.2.4, 7.1.6"), CODE, CS_COMMON_CODE + [
    cp(["2.23.140.1.3"], "7.1.6.1, 7.1.6.4", frm="2026-09-15T00:00:00Z", basis="NOT_BEFORE"),
    b("SUBJECT-PROFILE", params={"required": [CN, O, BCAT, JUR_C, SERIAL, C], "requireOneOf": [ST + "|" + L], "forbidden": [DC], "atMostOnce": [CN, O, BCAT, JUR_C, SERIAL, C]}, section="7.1.4.2.2, 7.1.4.2.4"),
    b("EV-BUSINESS-CATEGORY", section="7.1.4.2.4(b,c)")])
overlay("cabf-csbr-tsa", "3.11.0", "Code Signing BR timestamp authority certificate", CSBR("6.3.2, 7.1.2.3(f)"), CODE, [
    b("VALIDITY-MAX", params={"maxMonths": 135}, section="6.3.2 (Timestamp Certificate at most 135 months)", basis="NOT_BEFORE"),
    b("X509-EXT-KEY-USAGE", params={"presence": "MUST", "critical": True, "required": [TIMESTAMP], "permitted": [], "forbidden": [ANYEKU, SERVER], "allowOthers": True}, section="7.1.2.3(f)"),
    b("X509-EXT-KEY-USAGE", NOT_REC, params={"presence": "MUST", "required": [TIMESTAMP], "permitted": [], "allowOthers": False}, section="7.1.2.3(f) (other values SHOULD NOT)"),
    cp(["2.23.140.1.4.2"], "7.1.6.1, 7.1.6.4", frm="2026-09-15T00:00:00Z", basis="NOT_BEFORE"),
    b("SUBJECT-PROFILE", params={"required": [CN], "forbidden": [DC]}, section="7.1.4.2.2")])
overlay("rfc3161-tsa", "2001-08", "RFC 3161 TSA certificate EKU requirement", RFC3161, ALL_PROGRAMS, [
    b("X509-EXT-KEY-USAGE", params={"presence": "MUST", "critical": True, "required": [TIMESTAMP], "permitted": [], "allowOthers": False}, section="2.3")])

# ---------------------------------------------------------------------------------------------------- S/MIME (SBR)
SMIME_OIDS = {("MAILBOX", "LEGACY"): "2.23.140.1.5.1.1", ("MAILBOX", "MULTIPURPOSE"): "2.23.140.1.5.1.2", ("MAILBOX", "STRICT"): "2.23.140.1.5.1.3",
              ("ORGANIZATION", "LEGACY"): "2.23.140.1.5.2.1", ("ORGANIZATION", "MULTIPURPOSE"): "2.23.140.1.5.2.2", ("ORGANIZATION", "STRICT"): "2.23.140.1.5.2.3",
              ("SPONSOR", "LEGACY"): "2.23.140.1.5.3.1", ("SPONSOR", "MULTIPURPOSE"): "2.23.140.1.5.3.2", ("SPONSOR", "STRICT"): "2.23.140.1.5.3.3",
              ("INDIVIDUAL", "LEGACY"): "2.23.140.1.5.4.1", ("INDIVIDUAL", "MULTIPURPOSE"): "2.23.140.1.5.4.2", ("INDIVIDUAL", "STRICT"): "2.23.140.1.5.4.3"}
SDA, ADOBE_TS, ADOBE_ARCH, LEI, LEI_ROLE = "2.5.29.9", "1.2.840.113583.1.1.9.1", "1.2.840.113583.1.1.9.2", "1.3.6.1.4.1.52266.1", "1.3.6.1.4.1.52266.2"

overlay("cabf-sbr-subscriber", "1.0.17", "S/MIME BR subscriber certificate (all validation types and generations)", SBR("7.1.2.3, 6.1.5"), SMIME, [
    b("ALG-SIGNATURE-ALLOWED", params={"allowedDerHex": SIG}, section="7.1.3.2"),
    b("ALG-SPKI-ALLOWED", params={"allowedDerHex": SPKI, "minRsaBits": 2048}, section="6.1.5"),
    b("X509-AUTHORITY-KEY-ID", params={"presence": "MUST"}, section="7.1.2.3(g)"),
    b("X509-BASIC-CONSTRAINTS", params={"presence": "MAY", "ca": False, "pathLen": "absent"}, section="7.1.2.3(d)"),
    b("X509-SAN-PRESENCE", params={"presence": "MUST"}, section="7.1.2.3(h)"),
    b("X509-SUBJECT-KEY-ID", NOT_REC, params={"presence": "MUST"}, section="7.1.2.3(n) (SHOULD be present)"),
    b("X509-KEY-USAGE", NOT_REC, params={"presence": "MUST", "critical": True, "rsaPermitted": ["digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment"],
                                         "ecPermitted": ["digitalSignature", "nonRepudiation", "keyAgreement", "encipherOnly", "decipherOnly"]}, section="7.1.2.3(e) (SHOULD be critical)"),
    b("BR-SERIAL-64BIT", section="7.1 (serialNumber)")])
for gen in ["STRICT", "MULTIPURPOSE", "LEGACY"]:
    g = gen.lower()
    eku = [b("X509-EXT-KEY-USAGE", params={"presence": "MUST", "required": [EMAILP], "permitted": [], "forbidden": [SERVER, CODESIGN, TIMESTAMP, ANYEKU], "allowOthers": False}, section="7.1.2.3(f) Strict")] if gen == "STRICT" else [
        b("X509-EXT-KEY-USAGE", params={"presence": "MUST", "required": [EMAILP], "permitted": [CLIENT], "forbidden": [SERVER, CODESIGN, TIMESTAMP, ANYEKU], "allowOthers": True},
          section="7.1.2.3(f) " + gen.title() + " (other values MAY before 2027-07-01)", until="2027-07-01T00:00:00Z", basis="NOT_BEFORE"),
        b("X509-EXT-KEY-USAGE", params={"presence": "MUST", "required": [EMAILP], "permitted": [CLIENT], "forbidden": [SERVER, CODESIGN, TIMESTAMP, ANYEKU], "allowOthers": False},
          section="7.1.2.3(f) " + gen.title() + " (SMC018, from 2027-07-01)", frm="2027-07-01T00:00:00Z", basis="NOT_BEFORE")]
    uri = "ONE_HTTP" if gen == "LEGACY" else "ALL_HTTP"
    forbidden = {"STRICT": [SDA, ADOBE_TS, ADOBE_ARCH], "MULTIPURPOSE": [SDA], "LEGACY": []}[gen]
    bindings = eku + [
        b("VALIDITY-MAX", params={"maxDays": 1185 if gen == "LEGACY" else 825}, section="6.3.2", basis="NOT_BEFORE"),
        b("SMIME-KEY-USAGE", params={"generation": gen, "usage": "ANY"}, section="7.1.2.3(e)"),
        b("X509-CRL-DISTRIBUTION-POINTS", params={"presence": "MUST", "uriPolicy": uri}, section="7.1.2.3(b)"),
        b("X509-AIA", params={"presence": "MAY", "uriPolicy": uri, "httpOnly": gen != "LEGACY"}, section="7.1.2.3(c)"),
        b("X509-AIA", NOT_REC, params={"presence": "MAY", "requireCaIssuers": True, "uriPolicy": uri, "httpOnly": gen != "LEGACY"}, section="7.1.2.3(c) (SHOULD; caIssuers SHOULD)"),
        b("SMIME-MAILBOX-IDENTITIES", params={"requireMailbox": True, "allowOtherNameTypes": gen != "STRICT"}, section="7.1.4.2.1")]
    if forbidden:
        bindings.append(b("X509-EXT-FORBIDDEN", params={"oids": forbidden}, section="7.1.2.3(j), (m)"))
    if gen == "LEGACY":
        bindings.insert(0, b("POLICY-PROFILE-RETIRED", params={"reason": "SBR 7.1.6.1 (SMC08): effective July 15, 2025 S/MIME Subscriber Certificates SHALL NOT be issued using the Legacy Generation profiles"},
                             section="7.1.6.1", frm="2025-07-15T00:00:00Z", basis="ISSUANCE_TIME",
                             note="Legacy profiles remain for POST_SIGN verification and replay of certificates issued before 2025-07-15"))
    overlay("cabf-sbr-gen-" + g, "1.0.17", "S/MIME BR " + gen.title() + " generation", SBR("7.1.2.3, 6.3.2"), SMIME, bindings)

COMMON_MAY = [CN, SERIAL, EMAIL]
for typ in ["MAILBOX", "ORGANIZATION", "SPONSOR", "INDIVIDUAL"]:
    for gen in ["LEGACY", "MULTIPURPOSE", "STRICT"]:
        addr = [] if gen == "STRICT" else [STREET, POSTAL]
        if typ == "MAILBOX":
            allowed, required, forbid = COMMON_MAY, [], []
        elif typ == "ORGANIZATION":
            allowed, required, forbid = [CN, O, OU, ORGID, SERIAL, EMAIL, L, ST, C] + addr, [O, ORGID], [GIVEN, SURNAME, PSEUDONYM, TITLE]
        elif typ == "SPONSOR":
            allowed, required, forbid = [CN, O, OU, ORGID, GIVEN, SURNAME, PSEUDONYM, SERIAL, EMAIL, TITLE, L, ST, C] + addr, [O, ORGID], []
        else:
            allowed, required, forbid = [CN, GIVEN, SURNAME, PSEUDONYM, SERIAL, EMAIL, TITLE, L, ST, C] + addr, [], [O, OU, ORGID]
        if gen == "STRICT" and typ != "MAILBOX":
            forbid = forbid + [STREET, POSTAL]
        subj = {"required": required, "forbidden": forbid, "atMostOnce": [CN, O, C, PSEUDONYM]}
        if typ == "MAILBOX" or gen != "LEGACY":
            subj["allowOnly"] = allowed          # "Other: SHALL NOT"
        ext_forbid = {"MAILBOX": [LEI, LEI_ROLE], "ORGANIZATION": [LEI_ROLE], "SPONSOR": [], "INDIVIDUAL": [LEI, LEI_ROLE]}[typ]
        bindings = [cp([SMIME_OIDS[(typ, gen)]], "7.1.6.1", allowed_qualifiers=(CPS_QUALIFIER, UNOTICE_QUALIFIER)),
                    b("SUBJECT-PROFILE", params=subj, section={"MAILBOX": "7.1.4.2.3", "ORGANIZATION": "7.1.4.2.4", "SPONSOR": "7.1.4.2.5", "INDIVIDUAL": "7.1.4.2.6"}[typ]),
                    b("SMIME-SUBJECT-CONSISTENCY", params={"type": typ, "requireNameOrPseudonym": typ in ("SPONSOR", "INDIVIDUAL") and gen != "LEGACY"}, section="7.1.4.2.1, 7.1.4.2.2")]
        if typ in ("ORGANIZATION", "SPONSOR"):
            bindings.append(b("SUBJECT-ORGANIZATION-IDENTIFIER", params={"allowNoReference": True}, section="7.1.4.2.2(d)"))
        if ext_forbid:
            bindings.append(b("X509-EXT-FORBIDDEN", params={"oids": ext_forbid}, section="7.1.2.3(l) Legal Entity Identifier"))
        overlay("cabf-sbr-%s-%s" % (typ.lower(), gen.lower()), "1.0.17", "S/MIME BR %s-validated %s" % (typ.title(), gen.title()), SBR("7.1.4.2, 7.1.6.1"), SMIME, bindings)

# ---------------------------------------------------------------------------------------------------- CRL / OCSP
overlay("rfc5280-crl", "2008-05", "RFC 5280 CRL profile", RFC5280, ALL_PROGRAMS, [
    b("CRL-VERSION-V2", section="5.1.2.1"), b("CRL-SIGALG-MATCH", section="5.1.1.2"), b("CRL-TIME-ENCODING", section="5.1.2.4-5.1.2.6"),
    b("CRL-AUTHORITY-KEY-ID", section="5.2.1"), b("CRL-NUMBER", params={"requirePrevious": False}, section="5.2.3"),
    b("CRL-ENTRY-UNIQUE-SERIAL", section="5.1.2.6"), b("CRL-ENTRY-REVOCATION-DATE", section="5.1.2.4, 5.1.2.6"),
    b("CRL-EXTENSIONS", params={"allowed": ["2.5.29.35", "2.5.29.20", "2.5.29.28", "2.5.29.27", "2.5.29.46", "2.5.29.18"]}, section="5.2")])
CRL_COMMON = [b("CRL-SIGNATURE-ALG-ALLOWED", params={"allowedDerHex": SIG}, section="7.1.3.2"),
              b("CRL-EXTENSIONS", params={"allowed": ["2.5.29.35", "2.5.29.20", "2.5.29.28"]}, section="7.2.2"),
              b("CRL-ENTRY-REASON", params={"allowedReasons": ["1", "3", "4", "5", "9"]}, section="7.2.2 CRLReasons")]
overlay("cabf-tls-br-crl-subscriber", "2.3.1", "TLS BR CRL profile for CRLs covering subscriber certificates", BR("4.9.7, 7.2"), TLS + ["PUBLIC_SMIME", "PUBLIC_CODESIGNING"], CRL_COMMON + [
    b("CRL-NEXTUPDATE-INTERVAL", params={"maxIntervalSeconds": 864000}, section="7.2 (nextUpdate at most 10 days)"),
    b("CRL-FRESHNESS", params={"maxFutureSkewSeconds": 300, "maxAgeSeconds": 604800}, section="4.9.7 (update at least every 7 days)"),
    b("CRL-SCOPE-IDP", params={"scope": "FULL"}, section="7.2, 7.2.2.1"),
    b("CRL-NUMBER", params={"requirePrevious": True}, section="7.2.2 (strictly increasing)")])
overlay("cabf-tls-br-crl-ca", "2.3.1", "TLS BR CRL profile for CRLs covering CA certificates", BR("4.9.7, 7.2"), TLS + ["PUBLIC_SMIME", "PUBLIC_CODESIGNING"], CRL_COMMON + [
    b("CRL-NEXTUPDATE-INTERVAL", params={"maxIntervalSeconds": 31622400}, section="7.2 (at most 12 months; 366 days used)"),
    b("CRL-FRESHNESS", params={"maxFutureSkewSeconds": 300, "maxAgeSeconds": 31622400}, section="4.9.7"),
    b("CRL-SCOPE-IDP", params={"scope": "FULL"}, section="7.2.2.1")])
overlay("rfc6960-ocsp", "2013-06", "RFC 6960 basic OCSP response", RFC6960, ALL_PROGRAMS, [
    b("OCSP-RESPONSE-STATUS", section="4.2.1"), b("OCSP-SINGLE-RESPONSES", params={"maxResponses": 1}, section="4.2.1")])
overlay("cabf-tls-br-ocsp", "2.3.1", "TLS BR OCSP response requirements", BR("4.9.9, 4.9.10, 7.3"), TLS + ["PUBLIC_SMIME", "PUBLIC_CODESIGNING"], [
    b("OCSP-VALIDITY-INTERVAL", params={"minSeconds": 28800, "maxSeconds": 864000}, section="4.9.10", basis="PRODUCED_AT"),
    b("OCSP-FRESHNESS", params={"maxFutureSkewSeconds": 300, "maxAgeSeconds": 345600}, section="4.9.9 (no later than four days after thisUpdate)"),
    b("OCSP-SIGNATURE-ALG-ALLOWED", params={"allowedDerHex": SIG}, section="7.1.3.2"),
    b("OCSP-SINGLE-RESPONSES", params={"maxResponses": 1}, section="7.3.2")])

# ---------------------------------------------------------------------------------------------------- engines
TBR_L = ["linter-a", "linter-b", "certlint", "x509lint", "ctlint", "dwklint", "rocacheck"]
LEAF_L = ["linter-a", "linter-b", "dwklint", "rocacheck"]
REV_L = ["linter-a", "linter-b"]


def eng(p, linters, pre=None):
    return [{"engine": "external-engine", "profile": p, "precertProfile": pre, "requiredLinters": linters}]


# ---------------------------------------------------------------------------------------------------- profiles
PROFILES = {}
SYN_AUTH = {"status": "SYNTHETIC_DEMO_ONLY", "evidence": ["Synthetic hierarchy generated by DemoPkiGenerator; not a real CA"], "missingEvidence": []}
MISSING = ["Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)",
           "Approved certificate profile specification for this profile (field-by-field)",
           "Issuer authorization record binding the exact issuing CA certificate (SHA-256) to this profile",
           "Approved immutable issuer bundle (root/issuing/cross certificates by SHA-256) and issuance windows",
           "Independent verification report of this profile's rule set against the approved specification"]
TLS_EXT = ["Domain/IP control validation per BR 3.2.2.4/3.2.2.5 and CAA checking (BR 3.2.2.8)", "CSPRNG serial generation (BR 7.1.2.7)",
           "CT log submission; currency of the pinned CT log list", "Key compromise / weak-key blocklists beyond engines (BR 6.1.1.3)",
           "Audits (WebTrust/ETSI), CCADB disclosure, root program inclusion"]
EV_EXT = TLS_EXT + ["EV verification of legal existence, identity, operational existence, signer authority (EVG 3.2)",
                    "Disclosure of Registration/Incorporating Agencies (EVG 3.2.2.1.3)"]
CS_EXT = ["Organization/individual identity validation (CSBR 3.2)", "Subscriber key protection in hardware (CSBR 6.2.7.4)", "High-risk / signing service controls"]
SMIME_EXT = ["Mailbox control validation (SBR 3.2.2)", "Organization / individual identity validation per validation type (SBR 3.2.3, 3.2.4)",
             "CAA for email (SBR 3.2.2.3)", "Audit log content requirements (SBR 5.4.1, SMC020 from 2027-03-15)"]


def profile(pid, title, family, types, phases, program, hierarchy, issuer, bundle, resolution, oids, oidstatus, sources, auth, impl, overlays, engines, external, waivers=()):
    PROFILES[pid] = {"id": pid, "revision": PROFILE_REVISION, "family": family, "title": title, "artifactTypes": types, "phases": phases,
                     "trustProgram": program, "trustHierarchy": hierarchy, "authorizedIssuer": issuer, "issuerBundle": bundle,
                     "issuerResolution": resolution, "policyOids": oids, "policyOidStatus": oidstatus, "governingSources": sources,
                     "authorization": auth, "implementation": impl, "overlays": overlays, "engines": engines, "externalEvidence": external,
                     "engineWaivers": list(waivers)}


BUNDLE = {"id": "synthetic-demo", "digest": "0"}
BOTH, CERT = ["PRE_SIGN", "POST_SIGN"], ["CERTIFICATE"]
HIER = "NIXI-SYNTHETIC Demo Root CA R1 > NIXI-SYNTHETIC Demo Issuing CA (G2) / RSA Issuing CA"
ISS = "NIXI-SYNTHETIC Demo Issuing CA (G1 until 2026-11-01, G2 from 2026-10-15) or RSA Issuing CA"
SIGNOFF = "PKI policy authority (placeholder - requires customer sign-off)"
WAIVER_EXPIRES = "2027-05-28T00:00:00Z"
# x509lint CheckPSSSig expects salt 40 (SHA-384) / 48 (SHA-512); BR 7.1.3.2.1 and its exact encodings require 48 / 64
# (the hash length). The native ALG-SIGNATURE-ALLOWED rule enforces the exact BR byte encodings.
PSS_WAIVERS = [{"engine": "external-engine/x509lint", "findingId": "Invalid PSS salt length",
                "justification": "Upstream x509lint defect: it requires salt 40/48 for RSASSA-PSS SHA-384/SHA-512, while BR 7.1.3.2.1 requires 48/64; exact encodings are enforced natively by ALG-SIGNATURE-ALLOWED",
                "approvedBy": SIGNOFF, "expires": WAIVER_EXPIRES}]
# zlint applies RFC 5280 4.2.1.12 KU/EKU consistency, which omits dataEncipherment for emailProtection; SBR 7.1.2.3(e)
# permits dataEncipherment for Multipurpose/Legacy RSA key management and dual use. SMIME-KEY-USAGE enforces the SBR patterns.
SMIME_KU_WAIVERS = [{"engine": "external-engine/linter-a", "findingId": "e_key_usage_and_extended_key_usage_inconsistent",
                     "justification": "SBR 7.1.2.3(e) permits dataEncipherment with keyEncipherment for Multipurpose/Legacy RSA keys; the linter applies the narrower RFC 5280 consistency list. SMIME-KEY-USAGE enforces the SBR key usage patterns natively",
                     "approvedBy": SIGNOFF, "expires": WAIVER_EXPIRES}]
RESPONDER_WAIVERS = [
    {"engine": "external-engine/x509lint", "findingId": "no authorityInformationAccess extension", "justification": "BR 2.3.1 7.1.2.8.3: AIA is NOT RECOMMENDED for OCSP responder certificates; the linter applies generic leaf checks", "approvedBy": "PKI policy authority (placeholder - requires customer sign-off)", "expires": "2027-05-20T00:00:00Z"},
    {"engine": "external-engine/x509lint", "findingId": "No policy extension", "justification": "BR 2.3.1 7.1.2.8.8: certificatePolicies SHOULD NOT be present in OCSP responder certificates", "approvedBy": "PKI policy authority (placeholder - requires customer sign-off)", "expires": "2027-05-20T00:00:00Z"},
    {"engine": "external-engine/x509lint", "findingId": "No CRL or OCSP over HTTP", "justification": "BR 2.3.1 7.1.2.8.2: cRLDistributionPoints MUST NOT and AIA NOT RECOMMENDED for OCSP responder certificates", "approvedBy": "PKI policy authority (placeholder - requires customer sign-off)", "expires": "2027-05-20T00:00:00Z"}]

LEAVES = []  # (suffix, title, family, types, oids, sources, overlays, engines, external, program, impl_notes, gaps, waivers)
TLS_BASE = ["rfc5280-certificate", "platform-linking-certificate", "cabf-tls-br-subscriber"]
for v, oid, ov, ep in [("dv", "2.23.140.1.2.1", "cabf-tls-br-dv", "tbr_leaf_tlsserver_dv"), ("ov", "2.23.140.1.2.2", "cabf-tls-br-ov", "tbr_leaf_tlsserver_ov"),
                       ("iv", "2.23.140.1.2.3", "cabf-tls-br-iv", "tbr_leaf_tlsserver_iv")]:
    LEAVES.append(("tls-server-" + v, "TLS server " + v.upper() + " certificate / precertificate", "tls-server", ["CERTIFICATE", "PRECERTIFICATE"], [oid],
                   [BR("7.1.2.7"), CHROME, RFC5280], TLS_BASE + [ov, "chrome-ct-policy"], eng(ep, TBR_L, ep + "_precertificate"), TLS_EXT, "PUBLIC_WEBPKI",
                   "Native BR rules + verified SCTs (pinned log list) + engine " + ep, [], PSS_WAIVERS))
LEAVES.append(("tls-server-ev", "TLS server EV certificate / precertificate", "tls-server", ["CERTIFICATE", "PRECERTIFICATE"], ["2.23.140.1.1"],
               [BR("7.1.2.7.5"), EVG("7.1"), CHROME, RFC5280], TLS_BASE + ["cabf-evg-subscriber", "chrome-ct-policy"],
               eng("tevg_leaf_tlsserver_ev", TBR_L, "tevg_leaf_tlsserver_ev_precertificate"), EV_EXT, "PUBLIC_WEBPKI",
               "Native BR + EVG subject/extension rules + verified SCTs + engine tevg_leaf_tlsserver_ev", ["Onion Domain Name validation (EVG Appendix B) is external evidence"], PSS_WAIVERS))
LEAVES.append(("code-signing-ov", "Code signing certificate (non-EV)", "code-signing", CERT, ["2.23.140.1.4.1"], [CSBR("7.1"), RFC5280],
               ["rfc5280-certificate", "platform-linking-certificate", "cabf-csbr-subscriber", "cabf-csbr-ov"], eng("csbr_leaf_codesigning_ov", LEAF_L), CS_EXT,
               "PUBLIC_CODESIGNING", "Native CSBR rules + engine csbr_leaf_codesigning_ov", [], []))
LEAVES.append(("code-signing-ev", "EV code signing certificate", "code-signing", CERT, ["2.23.140.1.3"], [CSBR("7.1"), RFC5280],
               ["rfc5280-certificate", "platform-linking-certificate", "cabf-csbr-subscriber", "cabf-csbr-ev"], eng("csbr_leaf_codesigning_ev", LEAF_L),
               CS_EXT + ["EV identity verification (CSBR 3.2.2 / EVG)"], "PUBLIC_CODESIGNING", "Native CSBR EV rules + engine csbr_leaf_codesigning_ev", [], []))
LEAVES.append(("tsa", "Timestamp authority certificate", "timestamping", CERT, ["2.23.140.1.4.2"], [CSBR("6.3.2, 7.1.2.3"), RFC3161, RFC5280],
               ["rfc5280-certificate", "platform-linking-certificate", "cabf-csbr-subscriber", "cabf-csbr-tsa", "rfc3161-tsa"], eng("csbr_leaf_timestamping", LEAF_L),
               ["TSA clock accuracy and audit (CSBR 6.8)", "TSA key usage period: 15 months (CSBR 6.3.2)"], "PUBLIC_CODESIGNING",
               "Native CSBR TSA rules + engine csbr_leaf_timestamping", [], []))
for typ, short in [("MAILBOX", "mv"), ("ORGANIZATION", "ov"), ("SPONSOR", "sv"), ("INDIVIDUAL", "iv")]:
    for gen in ["legacy", "multipurpose", "strict"]:
        LEAVES.append(("smime-%s-%s" % (short, gen), "S/MIME %s-validated %s" % (typ.title(), gen.title()), "smime", CERT, [SMIME_OIDS[(typ, gen.upper())]],
                       [SBR("7.1.2.3, 7.1.4.2"), RFC5280],
                       ["rfc5280-certificate", "platform-linking-certificate", "cabf-sbr-subscriber", "cabf-sbr-gen-" + gen, "cabf-sbr-%s-%s" % (typ.lower(), gen)],
                       eng("sbr_leaf_smime_%s_%s" % (short, gen), LEAF_L), SMIME_EXT, "PUBLIC_SMIME",
                       "Native SBR rules (validation type x generation, signing/key-management/dual-use key usage) + engine sbr_leaf_smime_%s_%s" % (short, gen),
                       ["Legacy Generation issuance is prohibited from 2025-07-15 (SBR 7.1.6.1); profile kept for verification of earlier certificates"] if gen == "legacy" else [],
                       [] if gen == "strict" else SMIME_KU_WAIVERS))
LEAVES.append(("tls-client", "TLS client authentication certificate", "tls-client", CERT, [], [RFC5280], ["rfc5280-certificate", "platform-linking-certificate", "platform-tls-client"],
               eng("rfc5280_leaf_tlsclient", LEAF_L), ["Subscriber identity validation per applicable CPS"], "PUBLIC_WEBPKI", "RFC 5280 rules + clientAuth EKU + engine rfc5280_leaf_tlsclient", [], []))
LEAVES.append(("ocsp-responder-cert", "Delegated OCSP responder certificate", "ocsp-responder", CERT, [], [BR("7.1.2.8"), RFC6960],
               ["rfc5280-certificate", "platform-linking-certificate", "cabf-tls-br-ocsp-responder"], eng("tbr_leaf_ocspsigning", ["linter-a", "linter-b", "certlint", "x509lint", "dwklint", "rocacheck"]),
               ["Responder key protection"], "PUBLIC_WEBPKI", "BR 7.1.2.8 rules + engine tbr_leaf_ocspsigning", [], RESPONDER_WAIVERS))
LEAVES.append(("precert-signing-ca", "Precertificate Signing CA certificate (BR 7.1.2.4; retired for public TLS from 2026-03-15)", "ca", CERT, [], [BR("7.1.2.4"), RFC5280],
               ["rfc5280-certificate", "rfc5280-ca-certificate", "platform-linking-certificate", "cabf-tls-br-precert-signing-ca"], eng("tbr_subordinate_precertsigning", TBR_L),
               ["Key ceremony evidence", "CCADB disclosure"], "PUBLIC_WEBPKI", "BR 7.1.2.4 rules; the profile is retired from 2026-03-15 (POLICY-PROFILE-RETIRED)", [], []))
LEAVES.append(("subscriber-crl", "Full CRL covering subscriber certificates", "crl", ["CRL"], [], [BR("4.9.7, 7.2"), RFC5280],
               ["rfc5280-crl", "cabf-tls-br-crl-subscriber", "platform-linking-crl"], eng("tbr_crl", REV_L), ["Completeness of revoked entries vs CA database", "Publication within 24h of revocation"],
               "PUBLIC_WEBPKI", "RFC 5280 + BR 7.2 CRL rules + engine tbr_crl", [], []))
LEAVES.append(("ocsp-response", "OCSP response for subscriber certificates", "ocsp", ["OCSP_RESPONSE"], [], [RFC6960, BR("4.9.10")],
               ["rfc6960-ocsp", "cabf-tls-br-ocsp", "platform-linking-ocsp"], eng("tbr_ocspresponse", REV_L), ["Status correctness vs CA database; unassigned serial handling (BR 4.9.10)"],
               "PUBLIC_WEBPKI", "RFC 6960 + BR 4.9.10 rules + responder/CertID linking + engine tbr_ocspresponse", [], []))

for (suffix, title, family, types, oids, sources, ovs, engines, external, program, notes, gaps, waivers) in LEAVES:
    phases = BOTH
    profile("synthetic-demo-" + suffix, "SYNTHETIC demo: " + title, family, types, phases, "SYNTHETIC_DEMO", HIER, ISS, BUNDLE, "BUNDLE", oids,
            "VERIFIED (CA/B reserved OID)" if oids else "N/A", sources, SYN_AUTH, {"status": "IMPLEMENTED_UNVERIFIED", "notes": notes, "gaps": gaps}, ovs, engines, external, waivers)
    profile("nixi-" + suffix, "NIXI candidate: " + title, family, types, phases, program, "UNKNOWN: NIXI / Bharat Trust hierarchy (not evidenced)", "UNKNOWN",
            None, "UNCONFIGURED", oids + (["NIXI CPS OID: MISSING"] if oids else []), "PARTIAL (CA/B OID verified; NIXI OID missing)" if oids else "N/A",
            sources + [NIXI_CPS], {"status": "EVIDENCE_MISSING", "evidence": [], "missingEvidence": MISSING + (
                ["Evidence of root program inclusion for this trust purpose (Mozilla, Chrome, Apple, Microsoft)", "Current WebTrust/ETSI audit reports"]
                if program.startswith("PUBLIC") else [])},
            {"status": "IMPLEMENTED_UNVERIFIED", "notes": "Same rules as synthetic-demo-" + suffix, "gaps": gaps + ["Not verified against an approved NIXI profile specification"]},
            ovs, engines, external, waivers)

# CA / root / CA CRL (synthetic only) and the CCA SSL candidate
profile("synthetic-demo-subordinate-ca", "SYNTHETIC demo: issuing / subordinate CA certificate", "ca", CERT, BOTH, "SYNTHETIC_DEMO", "Root R1 > subordinate", "NIXI-SYNTHETIC Demo Root CA R1",
        BUNDLE, "BUNDLE", [], "NOT CHECKED", [RFC5280, BR("7.1.2.10")], SYN_AUTH, {"status": "IMPLEMENTED_UNVERIFIED", "notes": "RFC 5280 CA rules + engine rfc5280_subordinate", "gaps": ["BR 7.1.2.x TLS/S-MIME specific subordinate profiles not encoded natively"]},
        ["rfc5280-certificate", "rfc5280-ca-certificate", "platform-linking-certificate"], eng("rfc5280_subordinate", LEAF_L), ["Key ceremony evidence", "Cross-certificate disclosure (CCADB)"])
profile("synthetic-demo-root-ca", "SYNTHETIC demo: self-signed root CA certificate (post-sign only)", "ca", CERT, ["POST_SIGN"], "SYNTHETIC_DEMO", "self-signed", "self",
        None, "SELF_SIGNED", [], "NOT CHECKED", [RFC5280], SYN_AUTH, {"status": "IMPLEMENTED_UNVERIFIED", "notes": "RFC 5280 CA rules + self-signature; PRE_SIGN approvals for roots are not supported (offline ceremony)", "gaps": []},
        ["rfc5280-certificate", "rfc5280-ca-certificate", "platform-linking-self-signed"], eng("rfc5280_root", LEAF_L), ["Root key ceremony, root program inclusion"])
profile("synthetic-demo-ca-crl", "SYNTHETIC demo: CRL covering CA certificates (ARL)", "crl", ["CRL"], BOTH, "SYNTHETIC_DEMO", "Root R1", "NIXI-SYNTHETIC Demo Root CA R1",
        BUNDLE, "BUNDLE", [], "N/A", [BR("4.9.7, 7.2"), RFC5280], SYN_AUTH, {"status": "IMPLEMENTED_UNVERIFIED", "notes": "RFC 5280 + BR 7.2 CA CRL rules + engine tbr_arl", "gaps": []},
        ["rfc5280-crl", "cabf-tls-br-crl-ca", "platform-linking-crl"], eng("tbr_arl", REV_L), ["Completeness of revoked CA entries"])
profile("nixi-tls-server-cca-ssl", "NIXI candidate: TLS server certificate under the CCA/RCAI SSL hierarchy", "tls-server", ["CERTIFICATE", "PRECERTIFICATE"], BOTH, "CCA_INDIA_SSL",
        "RCAI SSL Root (per RCAI SSL CPS) > NIXI SSL CA (not evidenced)", "UNKNOWN", None, "UNCONFIGURED", ["CCA India PKI SSL policy OID: MISSING"], "MISSING",
        [CCA_SSL, RCAI_SSL, RFC5280, NIXI_CPS],
        {"status": "EVIDENCE_MISSING", "evidence": [], "missingEvidence": MISSING + ["CCA approval of the NIXI SSL CPS", "CCA certification of the NIXI SSL CA certificate",
                                                                                     "Full text of CCA-SSL v1.4 and RCAI SSL CPS v4.6 (unreachable from the build environment)",
                                                                                     "Decision whether CA/B BR, EVG and CT requirements apply to the CCA SSL hierarchy"]},
        {"status": "PARTIAL", "notes": "RFC 5280 + linking rules only", "gaps": ["CCA-SSL validity, KU/EKU, subject and policy OID rules"]},
        ["rfc5280-certificate", "platform-linking-certificate"], eng("rfc5280_leaf_tlsserver", LEAF_L), ["CCA SSL issuance from a separate offline system (CCA SSL FAQ, unverified)"])


def bundle_digest():
    """SHA-256 of the committed synthetic bundle.json (DemoPkiGenerator re-pins after regenerating the hierarchy)."""
    import hashlib
    f = os.path.join(ROOT, "bundles", "synthetic-demo", "bundle.json")
    return hashlib.sha256(open(f, "rb").read()).hexdigest() if os.path.exists(f) else "0"


def write():
    digest = bundle_digest()
    for sub in ("overlays", "profiles"):
        d = os.path.join(ROOT, sub)
        if os.path.isdir(d):
            shutil.rmtree(d)
        os.makedirs(d)
    for oid, o in sorted(OVERLAYS.items()):
        with open(os.path.join(ROOT, "overlays", oid + ".json"), "w") as f:
            json.dump(o, f, indent=2)
            f.write("\n")
    for pid, p in sorted(PROFILES.items()):
        s = json.dumps(p, indent=2)
        if p["issuerBundle"] is not None:
            s = s.replace('"issuerBundle": {\n    "id": "synthetic-demo",\n    "digest": "0"\n  }', '"issuerBundle": {"id": "synthetic-demo", "digest": "%s"}' % digest)
        with open(os.path.join(ROOT, "profiles", pid + ".json"), "w") as f:
            f.write(s + "\n")
    manifest = {"policyVersion": POLICY_VERSION,
                "description": "Leaf Checker policy snapshot. Synthetic demo profiles only are activatable; NIXI candidate profiles are UNAVAILABLE pending evidence.",
                "bundles": ["bundles/synthetic-demo"], "ctLogList": "ct/synthetic-log-list.json",
                "overlays": ["overlays/%s.json" % o for o in sorted(OVERLAYS)], "profiles": ["profiles/%s.json" % p for p in sorted(PROFILES)]}
    with open(os.path.join(ROOT, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
        f.write("\n")
    print("wrote %d overlays and %d profiles" % (len(OVERLAYS), len(PROFILES)))


if __name__ == "__main__":
    write()
