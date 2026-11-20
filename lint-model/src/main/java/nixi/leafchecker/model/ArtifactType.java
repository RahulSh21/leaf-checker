package nixi.leafchecker.model;

/** Kind of PKI artifact submitted for linting. */
public enum ArtifactType {
    CERTIFICATE,
    PRECERTIFICATE,
    CRL,
    OCSP_RESPONSE;

    public boolean isCertificateLike() {
        return this == CERTIFICATE || this == PRECERTIFICATE;
    }
}
