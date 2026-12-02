"""Builds to-be-signed certificates the way an issuing CA does, for the onboarding acceptance test.

cryptography's CertificateBuilder can only produce a signed certificate, so the TBS is taken from a certificate signed
with a THROWAWAY key of the issuing CA's key type (the "lint certificate" technique). The TBS carries the issuer's
signature AlgorithmIdentifier but not the signature, so it is exactly what the real CA key will sign after approval.
The real CA key never signs anything Leaf Checker has not approved.
"""
from __future__ import annotations

import datetime as dt
import secrets

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

POISON = ObjectIdentifier("1.3.6.1.4.1.11129.2.4.3")


class Issuer:
    """The issuing CA as the profile sees it: certificate, URLs from the CPS, signature hash."""

    def __init__(self, cert: x509.Certificate, crl_url: str, ocsp_url: str, ca_issuers_url: str):
        self.cert, self.crl_url, self.ocsp_url, self.ca_issuers_url = cert, crl_url, ocsp_url, ca_issuers_url
        pub = cert.public_key()
        if isinstance(pub, ec.EllipticCurvePublicKey):
            self.hash = hashes.SHA384() if pub.curve.key_size >= 384 else hashes.SHA256()
            self._throwaway = ec.generate_private_key(type(pub.curve)())
        elif isinstance(pub, rsa.RSAPublicKey):
            self.hash = hashes.SHA256()
            self._throwaway = rsa.generate_private_key(65537, 2048)
        else:
            raise ValueError("issuing CA key type not supported by this example")

    def tbs(self, builder: x509.CertificateBuilder) -> bytes:
        aki = x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(
            self.cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value)
        b = builder.issuer_name(self.cert.subject).add_extension(aki, critical=False)
        return b.sign(self._throwaway, self.hash).tbs_certificate_bytes

    def _base(self, subject: x509.Name, key, days: int) -> x509.CertificateBuilder:
        nb = dt.datetime.now(dt.timezone.utc).replace(microsecond=0) - dt.timedelta(seconds=60)
        return (x509.CertificateBuilder().subject_name(subject).public_key(key)
                .serial_number(int.from_bytes(secrets.token_bytes(16), "big") >> 1 | 1 << 120)   # 121 bits, positive
                .not_valid_before(nb).not_valid_after(nb + dt.timedelta(days=days) - dt.timedelta(seconds=1))
                .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
                    [x509.UniformResourceIdentifier(self.crl_url)], None, None, None)]), critical=False))

    def _aia(self, ocsp: bool = True) -> x509.AuthorityInformationAccess:
        d = [x509.AccessDescription(x509.AuthorityInformationAccessOID.CA_ISSUERS, x509.UniformResourceIdentifier(self.ca_issuers_url))]
        if ocsp:
            d.insert(0, x509.AccessDescription(x509.AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(self.ocsp_url)))
        return x509.AuthorityInformationAccess(d)

    def tls_ov_precert(self, domain: str, org: str, state: str, locality: str, country: str, policy_oid: str | None = None) -> bytes:
        key = ec.generate_private_key(ec.SECP256R1()).public_key()
        subject = x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, country), x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, state),
                             x509.NameAttribute(NameOID.LOCALITY_NAME, locality), x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
                             x509.NameAttribute(NameOID.COMMON_NAME, domain)])
        pols = [x509.PolicyInformation(ObjectIdentifier("2.23.140.1.2.2"), None)]
        if policy_oid:
            pols.append(x509.PolicyInformation(ObjectIdentifier(policy_oid), None))
        b = (self._base(subject, key, 90)
             .add_extension(self._aia(), critical=False)
             .add_extension(x509.CertificatePolicies(pols), critical=False)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
             .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
             .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), critical=False)
             .add_extension(x509.UnrecognizedExtension(POISON, b"\x05\x00"), critical=True))
        return self.tbs(b)

    def smime_mv_strict(self, mailbox: str) -> bytes:
        key = ec.generate_private_key(ec.SECP256R1()).public_key()
        b = (self._base(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, mailbox)]), key, 365)
             .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
             .add_extension(x509.CertificatePolicies([x509.PolicyInformation(ObjectIdentifier("2.23.140.1.5.1.3"), None)]), critical=False)
             .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(mailbox)]), critical=False)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(key), critical=False)
             .add_extension(self._aia(ocsp=False), critical=False))
        return self.tbs(b)

    def code_signing_ov(self, org: str, state: str, locality: str, country: str) -> bytes:
        key = rsa.generate_private_key(65537, 3072).public_key()
        subject = x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, country), x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, state),
                             x509.NameAttribute(NameOID.LOCALITY_NAME, locality), x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
                             x509.NameAttribute(NameOID.COMMON_NAME, org)])
        b = (self._base(subject, key, 365)
             .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
             .add_extension(x509.CertificatePolicies([x509.PolicyInformation(ObjectIdentifier("2.23.140.1.4.1"), None)]), critical=False)
             .add_extension(self._aia(), critical=False))
        return self.tbs(b)
