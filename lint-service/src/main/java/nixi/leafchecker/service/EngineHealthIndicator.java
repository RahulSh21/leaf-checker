package nixi.leafchecker.service;

import nixi.leafchecker.engine.policy.PolicyStore;
import nixi.leafchecker.engine.policy.Profile;
import nixi.leafchecker.upstream.EngineHealth;
import nixi.leafchecker.upstream.LintEngine;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Verifies that the pinned lint engine serves every configured engine profile with every required linter.
 * Exposed as the "lintEngine" health component (readiness group). Per-request completion is still proven per decision.
 */
@Component("lintEngine")
public class EngineHealthIndicator implements HealthIndicator {
    private final LintEngine engine;
    private final PolicyStore policies;
    private volatile EngineHealth last;
    private volatile Instant checkedAt = Instant.EPOCH;

    public EngineHealthIndicator(LintEngine engine, PolicyStore policies) {
        this.engine = engine;
        this.policies = policies;
    }

    public synchronized EngineHealth refresh() {
        Map<String, Set<String>> need = new HashMap<>();
        for (Profile p : policies.current().profiles().values()) {
            for (Profile.EngineBinding b : p.engines()) {
                need.computeIfAbsent(b.profile(), k -> new HashSet<>()).addAll(b.requiredLinters());
                if (b.precertProfile() != null) {
                    need.computeIfAbsent(b.precertProfile(), k -> new HashSet<>()).addAll(b.requiredLinters());
                }
            }
        }
        last = engine.verify(need, Duration.ofSeconds(3));
        checkedAt = Instant.now();
        return last;
    }

    public EngineHealth current() {
        if (last == null || Duration.between(checkedAt, Instant.now()).toSeconds() >= 5) {
            return refresh();
        }
        return last;
    }

    @Override
    public Health health() {
        EngineHealth h = current();
        long bad = h.profileProblems().values().stream().filter(l -> !l.isEmpty()).count();
        Health.Builder b = h.reachable() && bad == 0 ? Health.up() : Health.down();
        return b.withDetail("reachable", h.reachable()).withDetail("linters", h.linterVersions())
                .withDetail("profilesWithProblems", bad).withDetail("error", String.valueOf(h.error())).build();
    }
}
