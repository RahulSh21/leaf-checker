package nixi.leafchecker.rules;

import nixi.leafchecker.model.ParsedCertificate;

import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Set;

/**
 * The issuing CA resolved from an approved immutable issuer bundle.
 *
 * @param certificate         parsed issuer certificate
 * @param x509                JCA view of the issuer
 * @param sha256              SHA-256 fingerprint (hex) of the issuer certificate
 * @param bundleId            bundle ID@version
 * @param authorizedProfiles  profile IDs the bundle authorises this CA to issue/sign
 * @param pathToAnchor        issuer..anchor chain used for path checks (issuer first)
 * @param crossCertificates   other certificates in the bundle with the same subject and key
 * @param approvedResponders  delegated OCSP responder certificates (DER) approved in the bundle for this CA
 * @param precertSigners      Precertificate Signing CA certificates (parsed) approved in the bundle and issued by this CA
 */
public record IssuerContext(ParsedCertificate certificate, X509Certificate x509, String sha256, String bundleId,
                            Set<String> authorizedProfiles, List<X509Certificate> pathToAnchor,
                            List<X509Certificate> crossCertificates, List<byte[]> approvedResponders,
                            List<ParsedCertificate> precertSigners) {
    public IssuerContext(ParsedCertificate certificate, X509Certificate x509, String sha256, String bundleId,
                         Set<String> authorizedProfiles, List<X509Certificate> pathToAnchor, List<X509Certificate> crossCertificates) {
        this(certificate, x509, sha256, bundleId, authorizedProfiles, pathToAnchor, crossCertificates, List.of(), List.of());
    }

    public static final String PRECERT_SIGNING_EKU = "1.3.6.1.4.1.11129.2.4.4";
}
