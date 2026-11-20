package nixi.leafchecker.engine.approval;

import nixi.leafchecker.model.Hashes;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Ed25519 approval keys. The approval key authenticates linter decisions; it is NOT a CA key and cannot sign
 * certificates, CRLs or OCSP responses.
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

    public static PrivateKey readPrivatePem(Path p) throws java.io.IOException, java.security.GeneralSecurityException {
        return KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(pem(Files.readString(p), "PRIVATE KEY")));
    }

    public static PublicKey readPublicPem(String pem) throws java.security.GeneralSecurityException {
        return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(pem(pem, "PUBLIC KEY")));
    }

    public static PublicKey publicFromPrivate(PrivateKey k) throws java.security.GeneralSecurityException, java.io.IOException {
        // Ed25519 private keys in PKCS#8 v2 may embed the public key; otherwise derive via BC.
        org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters bc = new org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters(
                org.bouncycastle.asn1.ASN1OctetString.getInstance(
                        org.bouncycastle.asn1.pkcs.PrivateKeyInfo.getInstance(k.getEncoded()).parsePrivateKey()).getOctets(), 0);
        byte[] pub = bc.generatePublicKey().getEncoded();
        org.bouncycastle.asn1.x509.SubjectPublicKeyInfo spki = new org.bouncycastle.asn1.x509.SubjectPublicKeyInfo(
                new org.bouncycastle.asn1.x509.AlgorithmIdentifier(org.bouncycastle.asn1.edec.EdECObjectIdentifiers.id_Ed25519), pub);
        try {
            return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki.getEncoded()));
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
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
