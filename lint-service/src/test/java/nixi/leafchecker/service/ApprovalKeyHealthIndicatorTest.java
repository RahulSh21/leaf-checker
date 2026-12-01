package nixi.leafchecker.service;

import nixi.leafchecker.engine.approval.ApprovalKeys;
import org.junit.jupiter.api.Test;
import org.springframework.boot.health.contributor.Status;

import java.security.KeyPair;

import static org.assertj.core.api.Assertions.assertThat;

/** Readiness component "approvalKey": UP while the key signs and matches its published public key, DOWN otherwise. */
class ApprovalKeyHealthIndicatorTest {
    @Test
    void upWhileTheKeySigns() {
        KeyPair k = ApprovalKeys.generate();
        var h = new ApprovalKeyHealthIndicator(new EngineConfig.ApprovalKeyPair(k.getPrivate(), k.getPublic()));
        assertThat(h.health().getStatus()).isEqualTo(Status.UP);
        assertThat(h.health().getDetails()).containsEntry("alg", "Ed25519").containsEntry("source", "software");
    }

    @Test
    void downWhenTheKeyNoLongerMatchesOrCannotSign() {
        KeyPair published = ApprovalKeys.generate();
        KeyPair other = ApprovalKeys.generate();
        // e.g. the HSM now serves a different key than the published certificate
        var h = new ApprovalKeyHealthIndicator(new EngineConfig.ApprovalKeyPair(other.getPrivate(), published.getPublic()));
        assertThat(h.health().getStatus()).isEqualTo(Status.DOWN);
        // a provider that cannot sign at all (lost HSM session): a private key of the wrong type for the algorithm
        var broken = new ApprovalKeyHealthIndicator(new EngineConfig.ApprovalKeyPair(
                new java.security.PrivateKey() {
                    @Override public String getAlgorithm() { return "Ed25519"; }
                    @Override public String getFormat() { return null; }
                    @Override public byte[] getEncoded() { return null; }
                }, published.getPublic()));
        assertThat(broken.health().getStatus()).isEqualTo(Status.DOWN);
        assertThat(broken.health().getDetails()).containsKey("error");
    }
}
