package nixi.leafchecker.engine.approval;

import nixi.leafchecker.model.Hashes;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Approval keys. The approval key authenticates lint decisions; it is NOT a CA key and cannot sign certificates, CRLs
 * or OCSP responses. Supported algorithms (fixed per key type, never chosen by a token):
 * <ul>
 *   <li>{@code Ed25519}: Ed25519 key (file-based default);</li>
 *   <li>{@code ES256}: ECDSA P-256 with SHA-256 (typical HSM key);</li>
 *   <li>{@code RS256}: RSA (2048 bits or more) PKCS#1 v1.5 with SHA-256 (any HSM).</li>
 * </ul>
 */
public final class ApprovalKeys {
    private ApprovalKeys() {}

    public static KeyPair generate() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String keyId(PublicKey k) {
        return Hashes.sha256Hex(k.getEncoded()).substring(0, 16);
    }

    /** The approval algorithm bound to this public key; throws for unsupported keys. */
    public static String algorithm(PublicKey k) {
        return switch (k) {
            case ECPublicKey ec -> {
                if (ec.getParams().getCurve().getField().getFieldSize() != 256) {
                    throw new IllegalArgumentException("ECDSA approval keys must be P-256");
                }
                yield "ES256";
            }
            case RSAPublicKey rsa -> {
                if (rsa.getModulus().bitLength() < 2048) {
                    throw new IllegalArgumentException("RSA approval keys must be at least 2048 bits");
                }
                yield "RS256";
            }
            default -> {
                if ("Ed25519".equals(k.getAlgorithm()) || "EdDSA".equals(k.getAlgorithm())) {
                    yield "Ed25519";
                }
                throw new IllegalArgumentException("unsupported approval key algorithm " + k.getAlgorithm());
            }
        };
    }

    /** JCA signature algorithm for an approval algorithm. */
    public static String jcaSignature(String alg) {
        return switch (alg) {
            case "Ed25519" -> "Ed25519";
            case "ES256" -> "SHA256withECDSA";
            case "RS256" -> "SHA256withRSA";
            default -> throw new IllegalArgumentException("unsupported approval algorithm " + alg);
        };
    }

    /** Reads a PKCS#8 private key PEM (Ed25519, EC P-256 or RSA). */
    public static PrivateKey readPrivatePem(Path p) throws java.io.IOException, java.security.GeneralSecurityException {
        byte[] der = pem(Files.readString(p), "PRIVATE KEY");
        java.security.GeneralSecurityException last = null;
        for (String alg : new String[]{"Ed25519", "EC", "RSA"}) {
            try {
                return KeyFactory.getInstance(alg).generatePrivate(new PKCS8EncodedKeySpec(der));
            } catch (java.security.GeneralSecurityException e) {
                last = e;
            }
        }
        throw new java.security.spec.InvalidKeySpecException("unsupported approval private key (Ed25519, EC P-256 or RSA PKCS#8 expected)", last);
    }

    /** Reads an X.509 SubjectPublicKeyInfo PEM (Ed25519, EC or RSA). */
    public static PublicKey readPublicPem(String pem) throws java.security.GeneralSecurityException {
        byte[] der = pem(pem, "PUBLIC KEY");
        java.security.GeneralSecurityException last = null;
        for (String alg : new String[]{"Ed25519", "EC", "RSA"}) {
            try {
                return KeyFactory.getInstance(alg).generatePublic(new X509EncodedKeySpec(der));
            } catch (java.security.GeneralSecurityException e) {
                last = e;
            }
        }
        throw new java.security.spec.InvalidKeySpecException("unsupported approval public key", last);
    }

    /** Derives the public key of a software private key (Ed25519, EC or RSA-CRT). */
    public static PublicKey publicFromPrivate(PrivateKey k) throws java.security.GeneralSecurityException, java.io.IOException {
        if (k instanceof RSAPrivateCrtKey rsa) {
            return KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(rsa.getModulus(), rsa.getPublicExponent()));
        }
        if (k instanceof java.security.interfaces.ECPrivateKey ec) {
            org.bouncycastle.asn1.x9.X9ECParameters x9 = org.bouncycastle.asn1.x9.ECNamedCurveTable.getByName("P-256");
            if (ec.getParams().getCurve().getField().getFieldSize() != 256 || x9 == null) {
                throw new java.security.spec.InvalidKeySpecException("ECDSA approval keys must be P-256");
            }
            org.bouncycastle.math.ec.ECPoint q = x9.getG().multiply(ec.getS()).normalize();
            java.security.spec.ECPoint w = new java.security.spec.ECPoint(q.getAffineXCoord().toBigInteger(), q.getAffineYCoord().toBigInteger());
            return KeyFactory.getInstance("EC").generatePublic(new java.security.spec.ECPublicKeySpec(w, ec.getParams()));
        }
        // Ed25519: PKCS#8 v2 may embed the public key; derive via BC to be independent of that.
        org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters bc = new org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters(
                org.bouncycastle.asn1.ASN1OctetString.getInstance(
                        org.bouncycastle.asn1.pkcs.PrivateKeyInfo.getInstance(k.getEncoded()).parsePrivateKey()).getOctets(), 0);
        byte[] pub = bc.generatePublicKey().getEncoded();
        org.bouncycastle.asn1.x509.SubjectPublicKeyInfo spki = new org.bouncycastle.asn1.x509.SubjectPublicKeyInfo(
                new org.bouncycastle.asn1.x509.AlgorithmIdentifier(org.bouncycastle.asn1.edec.EdECObjectIdentifiers.id_Ed25519), pub);
        return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki.getEncoded()));
    }

    public static String toPem(byte[] der, String label) {
        return "-----BEGIN " + label + "-----\n" + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der) + "\n-----END " + label + "-----\n";
    }

    static byte[] pem(String s, String label) {
        String begin = "-----BEGIN " + label + "-----";
        String end = "-----END " + label + "-----";
        int a = s.indexOf(begin);
        int b = s.indexOf(end);
        if (a < 0 || b < a) {
            throw new IllegalArgumentException("no " + label + " PEM block");
        }
        return Base64.getDecoder().decode(s.substring(a + begin.length(), b).replaceAll("\\s+", ""));
    }
}
