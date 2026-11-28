package nixi.leafchecker.testkit;

import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

/** SYNTHETIC key material for tests and demos only. Never use for a real CA. */
public final class Keys {
    private Keys() {}

    public static KeyPair ec(String curve) {
        try {
            KeyPairGenerator g;
            try {
                g = KeyPairGenerator.getInstance("EC");
                g.initialize(new ECGenParameterSpec(curve));
            } catch (java.security.InvalidAlgorithmParameterException unsupported) {
                // curves outside SunEC (e.g. secp256k1) for negative tests
                g = KeyPairGenerator.getInstance("EC", new org.bouncycastle.jce.provider.BouncyCastleProvider());
                g.initialize(new ECGenParameterSpec(curve));
            }
            return g.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static KeyPair p256() {
        return ec("secp256r1");
    }

    public static KeyPair rsa(int bits) {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
            g.initialize(bits);
            return g.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** BR 7.1.3.2.2: P-256 -> ECDSA-SHA256, P-384 -> ECDSA-SHA384, P-521 -> ECDSA-SHA512. */
    static int ecBits(PrivateKey key) {
        return ((java.security.interfaces.ECKey) key).getParams().getCurve().getField().getFieldSize();
    }

    public static AlgorithmIdentifier sigAlgFor(PrivateKey key) {
        return switch (key.getAlgorithm()) {
            case "EC" -> new AlgorithmIdentifier(switch (ecBits(key)) {
                case 384 -> X9ObjectIdentifiers.ecdsa_with_SHA384;
                case 521 -> X9ObjectIdentifiers.ecdsa_with_SHA512;
                default -> X9ObjectIdentifiers.ecdsa_with_SHA256;
            });
            case "RSA" -> new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE);
            default -> throw new IllegalArgumentException(key.getAlgorithm());
        };
    }

    /** RSASSA-PSS AlgorithmIdentifier exactly as BR 7.1.3.2.1 encodes it (hash = MGF1 hash, salt = hash length, trailer 1). */
    public static AlgorithmIdentifier pss(int hashBits) {
        org.bouncycastle.asn1.ASN1ObjectIdentifier h = switch (hashBits) {
            case 384 -> org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha384;
            case 512 -> org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha512;
            default -> org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha256;
        };
        AlgorithmIdentifier hashAlg = new AlgorithmIdentifier(h, DERNull.INSTANCE);
        AlgorithmIdentifier mgf = new AlgorithmIdentifier(PKCSObjectIdentifiers.id_mgf1, hashAlg);
        return new AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSASSA_PSS,
                new org.bouncycastle.asn1.pkcs.RSASSAPSSparams(hashAlg, mgf, new org.bouncycastle.asn1.ASN1Integer(hashBits / 8),
                        org.bouncycastle.asn1.pkcs.RSASSAPSSparams.DEFAULT_TRAILER_FIELD));
    }

    /** Signs with RSASSA-PSS using the given hash size (SYNTHETIC fixtures). */
    public static byte[] signPss(PrivateKey key, int hashBits, byte[] data) {
        try {
            Signature s = Signature.getInstance("RSASSA-PSS");
            String hash = "SHA-" + hashBits;
            s.setParameter(new java.security.spec.PSSParameterSpec(hash, "MGF1", new java.security.spec.MGF1ParameterSpec(hash), hashBits / 8, 1));
            s.initSign(key);
            s.update(data);
            return s.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static byte[] sign(PrivateKey key, byte[] data) {
        try {
            String alg = !key.getAlgorithm().equals("EC") ? "SHA256withRSA"
                    : switch (ecBits(key)) { case 384 -> "SHA384withECDSA"; case 521 -> "SHA512withECDSA"; default -> "SHA256withECDSA"; };
            Signature s = Signature.getInstance(alg);
            s.initSign(key);
            s.update(data);
            return s.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
