package nixi.leafchecker.rules.x509;

import nixi.leafchecker.model.ParsedCertificate;
import nixi.leafchecker.model.RawExtension;
import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;

import java.io.IOException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

/** Typed accessors over raw extensions. All methods throw IllegalArgumentException on malformed values. */
public final class CertUtil {
    public static final String KU = "2.5.29.15", EKU = "2.5.29.37", BC = "2.5.29.19", SKI = "2.5.29.14", AKI = "2.5.29.35",
            SAN = "2.5.29.17", CP = "2.5.29.32", AIA = "1.3.6.1.5.5.7.1.1", CDP = "2.5.29.31", NC = "2.5.29.30",
            ANY_POLICY = "2.5.29.32.0", ANY_EKU = "2.5.29.37.0", OCSP_NOCHECK = "1.3.6.1.5.5.7.48.1.5",
            SMTP_UTF8_MAILBOX = "1.3.6.1.5.5.7.8.9";

    private static final String[] KU_NAMES = {"digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment",
            "keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"};

    private CertUtil() {}

    /** Parses an extension value; empty, truncated or trailing-data values are malformed (IllegalArgumentException). */
    /**
     * Decodes an extension value with an ASN.1 type's {@code getInstance}. The bytes come from the artifact being
     * linted, so any failure of the ASN.1 library (it throws IllegalArgumentException, IllegalStateException,
     * ClassCastException or, for too-short sequences, IndexOutOfBoundsException) means malformed content: reported as
     * IllegalArgumentException, which the engine turns into a FAIL of the rule.
     */
    public static <T> T decode(byte[] value, java.util.function.Function<Object, T> getInstance) {
        ASN1Primitive p = parse(value);
        try {
            return getInstance.apply(p);
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("malformed extension value (" + e.getClass().getSimpleName() + ")", e);
        }
    }

    public static ASN1Primitive parse(byte[] value) {
        if (value == null || value.length == 0) {
            throw new IllegalArgumentException("empty extension value");
        }
        try {
            ASN1Primitive p = ASN1Primitive.fromByteArray(value);
            if (p == null) {
                throw new IllegalArgumentException("malformed extension value");
            }
            return p;
        } catch (IOException e) {
            throw new IllegalArgumentException("malformed extension value", e);
        }
    }

    /** otherName ::= SEQUENCE { type-id OBJECT IDENTIFIER, value [0] EXPLICIT ANY } (RFC 5280 4.2.1.6). */
    public record OtherName(String typeId, ASN1Primitive value) {}

    /** Validates and splits an otherName GeneralName; malformed structures throw IllegalArgumentException. */
    public static OtherName otherName(org.bouncycastle.asn1.x509.GeneralName gn) {
        if (!(gn.getName() instanceof org.bouncycastle.asn1.ASN1Sequence seq) || seq.size() != 2
                || !(seq.getObjectAt(0) instanceof ASN1ObjectIdentifier type)
                || !(seq.getObjectAt(1) instanceof org.bouncycastle.asn1.ASN1TaggedObject tagged)
                || tagged.getTagNo() != 0 || !tagged.isExplicit()) {
            throw new IllegalArgumentException("malformed otherName (expected SEQUENCE { OID, [0] EXPLICIT value })");
        }
        return new OtherName(type.getId(), tagged.getExplicitBaseObject().toASN1Primitive());
    }

    public static Optional<ASN1Primitive> value(ParsedCertificate c, String oid) {
        return c.extension(oid).map(e -> parse(e.value()));
    }

    /** Names of KU bits set, or empty if the extension is absent. */
    public static Optional<List<String>> keyUsage(ParsedCertificate c) {
        return c.extension(KU).map(e -> keyUsageNames(decode(e.value(), ASN1BitString::getInstance)));
    }

    public static List<String> keyUsageNames(ASN1BitString bits) {
        byte[] b = bits.getBytes();
        List<String> out = new ArrayList<>();
        for (int i = 0; i < KU_NAMES.length; i++) {
            int byteIdx = i / 8;
            if (byteIdx < b.length && (b[byteIdx] & (0x80 >> (i % 8))) != 0) {
                out.add(KU_NAMES[i]);
            }
        }
        return out;
    }

    /** DER named BIT STRING: no trailing zero bits (X.690 11.2.2). */
    public static boolean namedBitStringMinimal(ASN1BitString bits) {
        byte[] b = bits.getBytes();
        int pad = bits.getPadBits();
        if (b.length == 0) {
            return pad == 0;
        }
        int last = b[b.length - 1] & 0xff;
        return last != 0 && (last & (1 << pad)) != 0;
    }

    public static Optional<List<String>> eku(ParsedCertificate c) {
        return c.extension(EKU).map(e -> Arrays.stream(decode(e.value(), ExtendedKeyUsage::getInstance).getUsages())
                .map(KeyPurposeId::getId).toList());
    }

    public static Optional<BasicConstraints> basicConstraints(ParsedCertificate c) {
        return c.extension(BC).map(e -> decode(e.value(), BasicConstraints::getInstance));
    }

    public static Optional<byte[]> ski(ParsedCertificate c) {
        return c.extension(SKI).map(e -> decode(e.value(), ASN1OctetString::getInstance).getOctets());
    }

    public static Optional<AuthorityKeyIdentifier> aki(ParsedCertificate c) {
        return c.extension(AKI).map(e -> decode(e.value(), AuthorityKeyIdentifier::getInstance));
    }

    public static Optional<GeneralName[]> san(ParsedCertificate c) {
        return c.extension(SAN).map(e -> decode(e.value(), GeneralNames::getInstance).getNames());
    }

    public static Optional<CertificatePolicies> policies(ParsedCertificate c) {
        return c.extension(CP).map(e -> decode(e.value(), CertificatePolicies::getInstance));
    }

    public static Optional<AuthorityInformationAccess> aia(ParsedCertificate c) {
        return c.extension(AIA).map(e -> decode(e.value(), AuthorityInformationAccess::getInstance));
    }

    public static Optional<CRLDistPoint> cdp(ParsedCertificate c) {
        return c.extension(CDP).map(e -> decode(e.value(), CRLDistPoint::getInstance));
    }

    public static boolean isSelfIssued(ParsedCertificate c) {
        return Arrays.equals(c.issuerDer(), c.subjectDer());
    }

    /** RFC 5280 4.2.1.2 method (1) key identifier. */
    public static byte[] keyIdMethod1(ParsedCertificate c) {
        try {
            return MessageDigest.getInstance("SHA-1").digest(c.publicKeyInfo().getPublicKeyData().getBytes());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public static String keyAlgorithm(ParsedCertificate c) {
        String oid = c.publicKeyInfo().getAlgorithm().getAlgorithm().getId();
        return switch (oid) {
            case "1.2.840.113549.1.1.1" -> "RSA";
            case "1.2.840.10045.2.1" -> "EC";
            case "1.3.101.112" -> "Ed25519";
            default -> oid;
        };
    }

    public static boolean hasOcspAia(ParsedCertificate c) {
        return aia(c).map(a -> Arrays.stream(a.getAccessDescriptions())
                .anyMatch(d -> d.getAccessMethod().getId().equals("1.3.6.1.5.5.7.48.1"))).orElse(false);
    }

    public static List<String> extensionOids(ParsedCertificate c) {
        return c.extensions().stream().map(RawExtension::oid).toList();
    }

    public static String oid(ASN1Encodable e) {
        return ASN1ObjectIdentifier.getInstance(e).getId();
    }

    public static ASN1Sequence seq(ASN1Encodable e) {
        return ASN1Sequence.getInstance(e);
    }
}
