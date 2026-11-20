package nixi.leafchecker.model;

import org.bouncycastle.asn1.ocsp.ResponseData;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Certificate;

import java.util.List;

/**
 * OCSP response. For {@link Form#SIGNED} this is a full OCSPResponse; for {@link Form#TBS} only ResponseData is
 * present and {@code responseStatus} is 0 (successful) by construction.
 */
public record ParsedOcspResponse(
        Form form,
        byte[] originalBytes,
        byte[] der,
        byte[] tbsDer,
        int responseStatus,
        String responseType,
        ResponseData responseData,
        AlgorithmIdentifier signatureAlgorithm,
        byte[] signatureValue,
        List<Certificate> certs) implements ParsedArtifact {

    public static final String OID_BASIC = "1.3.6.1.5.5.7.48.1.1";

    @Override
    public ArtifactType type() {
        return ArtifactType.OCSP_RESPONSE;
    }

    @Override
    public byte[] originalBytes() {
        return originalBytes.clone();
    }

    @Override
    public byte[] der() {
        return der.clone();
    }

    @Override
    public byte[] tbsDer() {
        return tbsDer.clone();
    }
}
