package nixi.leafchecker.engine;

import nixi.leafchecker.engine.approval.ApprovalClaims;
import nixi.leafchecker.engine.approval.ApprovalException;
import nixi.leafchecker.engine.approval.ApprovalKeys;
import nixi.leafchecker.engine.approval.ApprovalSigner;
import nixi.leafchecker.engine.approval.ApprovalVerifier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.TreeMap;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Approval algorithms (Ed25519, ES256, RS256): the algorithm is bound to the trusted key, never chosen by a token. */
class ApprovalCryptoTest {
    static final Instant NOW = Instant.parse("2026-12-01T10:00:00Z");

    static KeyPair ec(String curve) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec(curve));
        return g.generateKeyPair();
    }

    static KeyPair rsa(int bits) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(bits);
        return g.generateKeyPair();
    }

    static ApprovalClaims claims() {
        return new ApprovalClaims(Map.of("iat", NOW.getEpochSecond(), "nbf", NOW.getEpochSecond(), "exp", NOW.getEpochSecond() + 300,
                "tbsSha256", "ab".repeat(32), "jti", "j-1"));
    }

    @Test
    void everySupportedAlgorithmSignsAndVerifies() throws Exception {
        for (KeyPair k : new KeyPair[]{ApprovalKeys.generate(), ec("secp256r1"), rsa(2048), rsa(3072)}) {
            ApprovalSigner s = new ApprovalSigner(k.getPrivate(), k.getPublic());
            String token = s.sign(claims());
            ApprovalClaims c = ApprovalVerifier.of(k.getPublic()).verify(token, NOW, 0);
            assertThat(c.str("alg")).isEqualTo(s.algorithm());
            assertThat(c.str("tbsSha256")).isEqualTo("ab".repeat(32));
        }
        assertThat(new ApprovalSigner(ec("secp256r1").getPrivate(), ec("secp256r1").getPublic()).algorithm()).isEqualTo("ES256");
        assertThat(new ApprovalSigner(rsa(2048).getPrivate(), rsa(2048).getPublic()).algorithm()).isEqualTo("RS256");
    }

    @Test
    void weakOrUnsupportedKeysAreRejected() throws Exception {
        KeyPair p384 = ec("secp384r1");
        assertThatThrownBy(() -> new ApprovalSigner(p384.getPrivate(), p384.getPublic())).hasMessageContaining("P-256");
        KeyPair r1024 = rsa(1024);
        assertThatThrownBy(() -> new ApprovalSigner(r1024.getPrivate(), r1024.getPublic())).hasMessageContaining("2048");
    }

    /** Builds a token with an arbitrary payload, signed with the given JCA algorithm and key. */
    static String forge(Map<String, Object> payload, String jca, java.security.PrivateKey key) throws Exception {
        byte[] p = tools.jackson.databind.json.JsonMapper.builder().build().writeValueAsBytes(new TreeMap<>(payload));
        Signature s = Signature.getInstance(jca);
        s.initSign(key);
        s.update(p);
        Base64.Encoder e = Base64.getUrlEncoder().withoutPadding();
        return e.encodeToString(p) + "." + e.encodeToString(s.sign());
    }

    @Test
    void algorithmConfusionIsRejected() throws Exception {
        KeyPair es = ec("secp256r1");
        ApprovalVerifier v = ApprovalVerifier.of(es.getPublic());
        Map<String, Object> m = new TreeMap<>(Map.of("iat", NOW.getEpochSecond(), "nbf", NOW.getEpochSecond(), "exp", NOW.getEpochSecond() + 300,
                "kid", ApprovalKeys.keyId(es.getPublic()), "v", ApprovalClaims.VERSION));
        // claims a different algorithm than the trusted key's
        m.put("alg", "RS256");
        String claimsRs = forge(m, "SHA256withECDSA", es.getPrivate());
        assertThatThrownBy(() -> v.verify(claimsRs, NOW, 0)).isInstanceOf(ApprovalException.class).hasMessageContaining("does not match");
        // no alg claim is only accepted for Ed25519 keys (tokens issued before the claim existed)
        m.remove("alg");
        String noAlg = forge(m, "SHA256withECDSA", es.getPrivate());
        assertThatThrownBy(() -> v.verify(noAlg, NOW, 0)).isInstanceOf(ApprovalException.class);
        // "none" and garbage signatures
        m.put("alg", "none");
        String none = forge(m, "SHA256withECDSA", es.getPrivate());
        assertThatThrownBy(() -> v.verify(none.substring(0, none.indexOf('.') + 1), NOW, 0)).isInstanceOf(ApprovalException.class);
        // a correctly formed ES256 token signed by another key with the trusted kid
        m.put("alg", "ES256");
        String otherKey = forge(m, "SHA256withECDSA", ec("secp256r1").getPrivate());
        assertThatThrownBy(() -> v.verify(otherKey, NOW, 0)).hasMessageContaining("signature invalid");
        // and the genuine one verifies
        assertThat(v.verify(forge(m, "SHA256withECDSA", es.getPrivate()), NOW, 0).str("alg")).isEqualTo("ES256");
    }

    @Test
    void legacyEd25519TokensWithoutAlgStillVerify() throws Exception {
        KeyPair ed = ApprovalKeys.generate();
        Map<String, Object> m = new TreeMap<>(Map.of("iat", NOW.getEpochSecond(), "nbf", NOW.getEpochSecond(), "exp", NOW.getEpochSecond() + 300,
                "kid", ApprovalKeys.keyId(ed.getPublic()), "v", ApprovalClaims.VERSION));
        assertThat(ApprovalVerifier.of(ed.getPublic()).verify(forge(m, "Ed25519", ed.getPrivate()), NOW, 0)).isNotNull();
    }

    @Test
    void pemKeysOfEveryTypeRoundTrip(@TempDir Path dir) throws Exception {
        for (KeyPair k : new KeyPair[]{ApprovalKeys.generate(), ec("secp256r1"), rsa(2048)}) {
            Path f = dir.resolve(k.getPublic().getAlgorithm() + ".pem");
            Files.writeString(f, ApprovalKeys.toPem(k.getPrivate().getEncoded(), "PRIVATE KEY"));
            var priv = ApprovalKeys.readPrivatePem(f);
            var pub = ApprovalKeys.publicFromPrivate(priv);
            assertThat(pub.getEncoded()).as(k.getPublic().getAlgorithm()).isEqualTo(k.getPublic().getEncoded());
            assertThat(ApprovalKeys.readPublicPem(ApprovalKeys.toPem(pub.getEncoded(), "PUBLIC KEY")).getEncoded()).isEqualTo(pub.getEncoded());
        }
    }
}
