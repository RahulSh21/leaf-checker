package nixi.leafchecker.model;

import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

import java.math.BigInteger;
import java.util.List;
import java.util.Optional;

/**
 * Certificate or precertificate (TBS or signed). Extensions are kept raw so that duplicates and ordering are
 * observable by rules; nothing here throws on semantically invalid content.
 */
public record ParsedCertificate(
        ArtifactType type,
        Form form,
        byte[] originalBytes,
        byte[] der,
        byte[] tbsDer,
        int version,
        BigInteger serial,
        byte[] serialContent,
        AlgorithmIdentifier tbsSignatureAlgorithm,
        byte[] tbsSignatureAlgorithmDer,
        AlgorithmIdentifier outerSignatureAlgorithm,
        byte[] outerSignatureAlgorithmDer,
        byte[] signatureValue,
        X500Name issuer,
        byte[] issuerDer,
        X509Time notBefore,
        X509Time notAfter,
        X500Name subject,
        byte[] subjectDer,
        SubjectPublicKeyInfo publicKeyInfo,
        boolean hasIssuerUniqueId,
        boolean hasSubjectUniqueId,
        boolean extensionsFieldPresent,
        List<RawExtension> extensions) implements ParsedArtifact {

    public static final String OID_CT_POISON = "1.3.6.1.4.1.11129.2.4.3";
    public static final String OID_CT_SCT_LIST = "1.3.6.1.4.1.11129.2.4.2";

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

    public boolean isPrecertificate() {
        return extension(OID_CT_POISON).isPresent();
    }

    public Optional<RawExtension> extension(String oid) {
        return extensions.stream().filter(e -> e.oid().equals(oid)).findFirst();
    }

    public long extensionCount(String oid) {
        return extensions.stream().filter(e -> e.oid().equals(oid)).count();
    }

    /** Parses the extnValue of the first occurrence of {@code oid}; empty if absent; throws IllegalArgumentException if malformed. */
    public Optional<ASN1Primitive> extensionValue(String oid) {
        return extension(oid).map(e -> {
            try {
                return ASN1Primitive.fromByteArray(e.value());
            } catch (java.io.IOException ex) {
                throw new IllegalArgumentException("malformed extension value " + oid, ex);
            }
        });
    }

    public boolean subjectIsEmpty() {
        return subject.getRDNs().length == 0;
    }
}
