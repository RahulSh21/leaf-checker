package nixi.leafchecker.linking;

import nixi.leafchecker.model.ParsedCertificate;

import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

/**
 * Approved, immutable issuer bundle. {@code digest} is the SHA-256 of the bundle manifest; each certificate file is
 * pinned by SHA-256 in the manifest, so the digest identifies the exact bundle content.
 */
public record IssuerBundle(String id, String version, String digest, boolean synthetic, List<Entry> entries) {
    /** PRECERT_SIGNING: Precertificate Signing CA (RFC 6962 3.1, BR 7.1.2.4); may only sign precertificates. */
    public enum Role { ROOT, INTERMEDIATE, CROSS, OCSP_RESPONDER, PRECERT_SIGNING }

    /**
     * @param issuanceNotBefore start of the window in which this CA may sign for its authorised profiles (rollover)
     * @param issuanceNotAfter  end of that window (exclusive); null = open
     */
    public record Entry(String name, String sha256, Role role, X509Certificate x509, ParsedCertificate parsed,
                        Set<String> authorizedProfiles, Instant issuanceNotBefore, Instant issuanceNotAfter) {
        public boolean windowContains(Instant t) {
            return (issuanceNotBefore == null || !t.isBefore(issuanceNotBefore)) && (issuanceNotAfter == null || t.isBefore(issuanceNotAfter));
        }

        public boolean isCaRole() {
            return role != Role.OCSP_RESPONDER;
        }

        public boolean sameKey(Entry o) {
            return Arrays.equals(x509.getPublicKey().getEncoded(), o.x509.getPublicKey().getEncoded());
        }
    }

    public IssuerBundle {
        entries = List.copyOf(entries);
    }

    public String ref() {
        return id + "@" + version;
    }

    public List<X509Certificate> anchors() {
        return entries.stream().filter(e -> e.role() == Role.ROOT).map(Entry::x509).toList();
    }
}
