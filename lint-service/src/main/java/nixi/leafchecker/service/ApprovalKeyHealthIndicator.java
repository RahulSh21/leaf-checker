package nixi.leafchecker.service;

import nixi.leafchecker.engine.approval.ApprovalKeys;
import nixi.leafchecker.engine.approval.Pkcs11ApprovalKey;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;

/**
 * Readiness component "approvalKey": the approval key can sign right now. For an HSM key this detects a lost HSM
 * session, a locked token or a removed key; while DOWN, the instance receives no traffic (and any approval attempt
 * fails closed as INDETERMINATE). The probe signature is cached for 30 seconds.
 */
@Component("approvalKey")
public class ApprovalKeyHealthIndicator implements HealthIndicator {
    private static final Logger LOG = LoggerFactory.getLogger(ApprovalKeyHealthIndicator.class);
    private final EngineConfig.ApprovalKeyPair key;
    private volatile Instant checkedAt = Instant.EPOCH;
    private volatile String problem;

    public ApprovalKeyHealthIndicator(EngineConfig.ApprovalKeyPair key) {
        this.key = key;
    }

    synchronized void probe() {
        try {
            Pkcs11ApprovalKey.selfTest(key.priv(), key.pub(), key.provider(), key.algorithm());
            if (problem != null) {
                LOG.info("approval key usable again");
            }
            problem = null;
        } catch (java.security.GeneralSecurityException | RuntimeException e) {
            if (problem == null) {
                LOG.error("approval key cannot sign: {}", e.getClass().getSimpleName());
            }
            problem = e.getClass().getSimpleName();
        }
        checkedAt = Instant.now();
    }

    @Override
    public Health health() {
        if (Duration.between(checkedAt, Instant.now()).toSeconds() >= 30) {
            probe();
        }
        Health.Builder b = problem == null ? Health.up() : Health.down().withDetail("error", problem);
        return b.withDetail("source", key.provider() == null ? "software" : "hsm")
                .withDetail("alg", key.algorithm()).withDetail("kid", ApprovalKeys.keyId(key.pub())).build();
    }
}
