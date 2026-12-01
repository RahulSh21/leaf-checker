package nixi.leafchecker.client;

import nixi.leafchecker.engine.approval.ApprovalClaims;
import nixi.leafchecker.engine.approval.ApprovalKeys;
import nixi.leafchecker.engine.approval.ApprovalSigner;
import nixi.leafchecker.engine.approval.ApprovalVerifier;
import nixi.leafchecker.model.Hashes;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SigningGuardTest {
    static final KeyPair K = ApprovalKeys.generate();
    static final Instant NOW = Instant.parse("2026-11-20T10:00:00Z");
    static final byte[] TBS = {0x30, 0x03, 0x02, 0x01, 0x05};
    static final String SIGNER = "ab".repeat(32);

    static String token(KeyPair k, Map<String, Object> overrides) {
        Map<String, Object> c = new TreeMap<>(Map.of("iat", NOW.getEpochSecond(), "nbf", NOW.getEpochSecond(), "exp", NOW.getEpochSecond() + 300,
                "tbsSha256", Hashes.sha256Hex(TBS), "artifactType", "CERTIFICATE", "signerCertSha256", SIGNER, "phase", "PRE_SIGN",
                "profileId", "p1", "activation", "PRODUCTION"));
        c.put("jti", java.util.UUID.randomUUID().toString());
        c.putAll(overrides);
        return new ApprovalSigner(k.getPrivate(), k.getPublic()).sign(new ApprovalClaims(c));
    }

    static SigningGuard guard(Instant at) {
        return new SigningGuard(ApprovalVerifier.of(K.getPublic()), Clock.fixed(at, ZoneOffset.UTC), List.of("PRODUCTION"));
    }

    @Test
    void validApprovalPermitsExactlyThatSigning() throws Exception {
        byte[] sig = guard(NOW).sign(token(K, Map.of()), TBS, "CERTIFICATE", SIGNER, "p1", null, (key, tbs) -> new byte[]{1});
        assertThat(sig).containsExactly(1);
    }

    @Test
    void everyMismatchRefuses() {
        SigningGuard g = guard(NOW);
        String t = token(K, Map.of());
        assertThatThrownBy(() -> g.check(t, new byte[]{0x30, 0x00}, "CERTIFICATE", SIGNER, "p1")).hasMessageContaining("TBS");
        assertThatThrownBy(() -> g.check(t, TBS, "CRL", SIGNER, "p1")).hasMessageContaining("type");
        assertThatThrownBy(() -> g.check(t, TBS, "CERTIFICATE", "cd".repeat(32), "p1")).hasMessageContaining("signer");
        assertThatThrownBy(() -> g.check(t, TBS, "CERTIFICATE", SIGNER, "p2")).hasMessageContaining("profile");
        assertThatThrownBy(() -> g.check(token(K, Map.of("phase", "POST_SIGN")), TBS, "CERTIFICATE", SIGNER, "p1")).hasMessageContaining("PRE_SIGN");
        assertThatThrownBy(() -> g.check(token(K, Map.of("activation", "SYNTHETIC_DEMO")), TBS, "CERTIFICATE", SIGNER, "p1")).hasMessageContaining("activation");
        assertThatThrownBy(() -> g.check(token(ApprovalKeys.generate(), Map.of()), TBS, "CERTIFICATE", SIGNER, "p1")).hasMessageContaining("untrusted");
        assertThatThrownBy(() -> guard(NOW.plusSeconds(301)).check(t, TBS, "CERTIFICATE", SIGNER, "p1")).hasMessageContaining("expired");
        assertThatThrownBy(() -> guard(NOW.minusSeconds(5)).check(t, TBS, "CERTIFICATE", SIGNER, "p1")).hasMessageContaining("not yet valid");
        // Always alter the signature: change its first base64url character to a different one.
        String sig = t.substring(t.indexOf('.') + 1);
        String forged = t.substring(0, t.indexOf('.')) + "." + (sig.charAt(0) == 'A' ? 'B' : 'A') + sig.substring(1);
        assertThatThrownBy(() -> g.check(forged, TBS, "CERTIFICATE", SIGNER, "p1")).isInstanceOf(SigningGuard.Refused.class);
        assertThatThrownBy(() -> g.check("garbage", TBS, "CERTIFICATE", SIGNER, "p1")).isInstanceOf(SigningGuard.Refused.class);
    }

    @Test
    void approvalSignsAtMostOnce() throws Exception {
        SigningGuard g = guard(NOW);
        String t = token(K, Map.of());
        assertThat(g.sign(t, TBS, "CERTIFICATE", SIGNER, "p1", null, (key, tbs) -> new byte[]{1})).containsExactly(1);
        assertThatThrownBy(() -> g.sign(t, TBS, "CERTIFICATE", SIGNER, "p1", null, (key, tbs) -> new byte[]{1})).hasMessageContaining("already used");
        // a token without jti is refused
        Map<String, Object> noJti = new java.util.HashMap<>();
        noJti.put("jti", "");
        assertThatThrownBy(() -> g.check(token(K, noJti), TBS, "CERTIFICATE", SIGNER, "p1")).hasMessageContaining("jti");
    }

    @Test
    void concurrentReuseSignsOnce() throws Exception {
        SigningGuard g = guard(NOW);
        String t = token(K, Map.of());
        java.util.concurrent.atomic.AtomicInteger signed = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.CountDownLatch go = new java.util.concurrent.CountDownLatch(1);
        try (var ex = java.util.concurrent.Executors.newFixedThreadPool(16)) {
            List<java.util.concurrent.Future<?>> f = new java.util.ArrayList<>();
            for (int i = 0; i < 32; i++) {
                f.add(ex.submit(() -> {
                    go.await();
                    try {
                        g.sign(t, TBS, "CERTIFICATE", SIGNER, "p1", null, (key, tbs) -> { signed.incrementAndGet(); return new byte[]{1}; });
                    } catch (SigningGuard.Refused e) {
                        // expected for all but one
                    }
                    return null;
                }));
            }
            go.countDown();
            for (var x : f) {
                x.get();
            }
        }
        assertThat(signed.get()).isEqualTo(1);
    }
}
