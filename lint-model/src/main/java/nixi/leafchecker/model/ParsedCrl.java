package nixi.leafchecker.model;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;

import java.math.BigInteger;
import java.util.List;
import java.util.Optional;

/** CRL (TBSCertList or CertificateList) with raw extensions. */
public record ParsedCrl(
        Form form,
        byte[] originalBytes,
        byte[] der,
        byte[] tbsDer,
        Integer version,
        AlgorithmIdentifier tbsSignatureAlgorithm,
        byte[] tbsSignatureAlgorithmDer,
        AlgorithmIdentifier outerSignatureAlgorithm,
        byte[] outerSignatureAlgorithmDer,
        byte[] signatureValue,
        X500Name issuer,
        byte[] issuerDer,
        X509Time thisUpdate,
        X509Time nextUpdate,
        List<Entry> entries,
        List<RawExtension> extensions) implements ParsedArtifact {

    public record Entry(BigInteger serial, byte[] serialContent, X509Time revocationDate, List<RawExtension> extensions) {}

    @Override
    public ArtifactType type() {
        return ArtifactType.CRL;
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

    public Optional<RawExtension> extension(String oid) {
        return extensions.stream().filter(e -> e.oid().equals(oid)).findFirst();
    }
}
