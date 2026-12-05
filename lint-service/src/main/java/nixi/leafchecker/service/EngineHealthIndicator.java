package nixi.leafchecker.service;

import nixi.leafchecker.engine.policy.PolicyStore;
import nixi.leafchecker.engine.policy.Profile;
import nixi.leafchecker.upstream.EngineHealth;
import nixi.leafchecker.upstream.EngineRequest;
import nixi.leafchecker.upstream.LintEngine;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Verifies that the pinned lint engine serves every configured engine profile with every required linter, and that
 * its linter worker pools are warm: after a (re)start, readiness stays DOWN until a burst of canary lints (one per
 * engine profile family, {@link #WARMUP_PARALLEL} in parallel so every pooled worker initialises) completes with
 * proof of completion. Exposed as the "lintEngine" health component (readiness group). Per-request completion is
 * still proven per decision.
 */
@Component("lintEngine")
public class EngineHealthIndicator implements HealthIndicator {
    private final LintEngine engine;
    private final PolicyStore policies;
    private volatile EngineHealth last;
    private volatile Instant checkedAt = Instant.EPOCH;
    private volatile boolean warm;
    private volatile String warmupProblem = "not started";
    static final int WARMUP_PARALLEL = 8;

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

    /** One canary lint per distinct engine profile family (tbr/tevg, sbr, csbr, rfc5280), all in parallel. */
    synchronized boolean warmUp() {
        if (warm) {
            return true;
        }
        byte[] canary;
        try (var in = getClass().getResourceAsStream("/canary/canary-leaf.der")) {
            if (in == null) {
                warmupProblem = "canary resource missing from the build";
                return false;
            }
            canary = in.readAllBytes();
        } catch (java.io.IOException e) {
            warmupProblem = "canary unreadable: " + e.getClass().getSimpleName();
            return false;
        }
        Map<String, Set<String>> families = new java.util.TreeMap<>();
        for (Profile p : policies.current().profiles().values()) {
            for (Profile.EngineBinding b : p.engines()) {
                if (p.artifactTypes().contains(nixi.leafchecker.model.ArtifactType.CERTIFICATE)) {
                    families.putIfAbsent(b.profile().replaceAll("_.*", ""), Set.copyOf(b.requiredLinters()));
                }
            }
        }
        Map<String, String> profileByFamily = new java.util.TreeMap<>();
        for (Profile p : policies.current().profiles().values()) {
            for (Profile.EngineBinding b : p.engines()) {
                if (p.artifactTypes().contains(nixi.leafchecker.model.ArtifactType.CERTIFICATE)) {
                    profileByFamily.putIfAbsent(b.profile().replaceAll("_.*", ""), b.profile());
                }
            }
        }
        List<java.util.concurrent.CompletableFuture<Boolean>> calls = new java.util.ArrayList<>();
        try (var pool = java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor()) {
            for (var f : profileByFamily.entrySet()) {
                for (int i = 0; i < WARMUP_PARALLEL; i++) {
                    EngineRequest r = new EngineRequest(nixi.leafchecker.model.ArtifactType.CERTIFICATE, nixi.leafchecker.model.Form.SIGNED, canary,
                            f.getValue(), families.get(f.getKey()));
                    calls.add(java.util.concurrent.CompletableFuture.supplyAsync(() -> engine.lint(r, Duration.ofSeconds(60)).completed(), pool));
                }
            }
            long done = calls.stream().filter(c -> {
                try {
                    return c.get(90, java.util.concurrent.TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return false;
                } catch (java.util.concurrent.ExecutionException | java.util.concurrent.TimeoutException e) {
                    return false;
                }
            }).count();
            warm = done == calls.size();
            warmupProblem = warm ? null : (calls.size() - done) + " of " + calls.size() + " canary lints did not complete";
        }
        return warm;
    }

    public boolean isWarm() {
        return warm;
    }

    @Override
    public Health health() {
        EngineHealth h = current();
        long bad = h.profileProblems().values().stream().filter(l -> !l.isEmpty()).count();
        boolean structural = h.reachable() && bad == 0;
        if (structural && !warm) {
            warmUp();
        }
        if (!h.reachable()) {
            warm = false; // engine restarted or unreachable: warm up again before reporting ready
        }
        Health.Builder b = structural && warm ? Health.up() : Health.down();
        return b.withDetail("reachable", h.reachable()).withDetail("linters", h.linterVersions())
                .withDetail("profilesWithProblems", bad).withDetail("warm", warm)
                .withDetail("warmupProblem", String.valueOf(warmupProblem)).withDetail("error", String.valueOf(h.error())).build();
    }
}
