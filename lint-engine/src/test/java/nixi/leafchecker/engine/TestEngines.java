package nixi.leafchecker.engine;

import nixi.leafchecker.engine.approval.ApprovalKeys;
import nixi.leafchecker.engine.approval.ApprovalSigner;
import nixi.leafchecker.engine.approval.ApprovalVerifier;
import nixi.leafchecker.engine.audit.AuditSink;
import nixi.leafchecker.engine.policy.PolicyLoader;
import nixi.leafchecker.engine.policy.PolicyStore;
import nixi.leafchecker.engine.policy.Profile;
import nixi.leafchecker.linking.LinkingRules;
import nixi.leafchecker.model.ArtifactInput;
import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Encoding;
import nixi.leafchecker.model.Form;
import nixi.leafchecker.model.Phase;
import nixi.leafchecker.rules.NativeRules;
import nixi.leafchecker.rules.Rule;
import nixi.leafchecker.rules.RuleRegistry;
import nixi.leafchecker.testkit.DemoFixtures;
import nixi.leafchecker.upstream.EngineHealth;
import nixi.leafchecker.upstream.EngineRequest;
import nixi.leafchecker.upstream.EngineResult;
import nixi.leafchecker.upstream.LintEngine;
import nixi.leafchecker.upstream.ExternalEngineClient;

import java.net.URI;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;

/** Test wiring for the decision engine over the committed policy (deploy/policy). */
public final class TestEngines {
    public static final Caller CA = new Caller("test-ca", Set.of(Caller.LINT, Caller.APPROVE));
    public static final Caller REPLAYER = new Caller("auditor", Set.of(Caller.LINT, Caller.REPLAY));
    public static final KeyPair APPROVAL = ApprovalKeys.generate();

    private TestEngines() {}

    public static RuleRegistry registry() {
        List<Rule> all = new ArrayList<>(NativeRules.all());
        all.addAll(LinkingRules.all());
        return new RuleRegistry(all);
    }

    public static PolicyStore policy(Path dir, Clock clock) {
        try {
            return new PolicyStore(new PolicyLoader(registry(), clock), dir);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public static EngineSettings demoSettings() {
        return new EngineSettings(Set.of(Profile.Activation.PRODUCTION, Profile.Activation.SYNTHETIC_DEMO), Duration.ofMinutes(5),
                Duration.ofMinutes(5), Duration.ofSeconds(20), Duration.ofSeconds(15), 64 * 1024, Duration.ofMinutes(10), "test-lint");
    }

    public static DecisionEngine engine(LintEngine upstream, Clock clock) {
        return engine(upstream, clock, demoSettings(), DemoFixtures.locatePolicy());
    }

    public static DecisionEngine engine(LintEngine upstream, Clock clock, EngineSettings s, Path policyDir) {
        return new DecisionEngine(policy(policyDir, clock), Map.of(upstream.name(), upstream), s, clock,
                new ApprovalSigner(APPROVAL.getPrivate(), APPROVAL.getPublic()), ApprovalVerifier.of(APPROVAL.getPublic()), AuditSink.NONE);
    }

    /** Real lint engine when -Dengine.url is set, else null. */
    public static LintEngine realEngineOrNull() {
        String u = System.getProperty("engine.url", "");
        return u.isBlank() ? null : new ExternalEngineClient(URI.create(u), Duration.ofSeconds(3), 4 * 1024 * 1024);
    }

    /** Stub engine: reports completion of all required linters with the given findings. */
    public static final class StubEngine implements LintEngine {
        public volatile Function<EngineRequest, EngineResult> behaviour = StubEngine::clean;
        public final List<EngineRequest> calls = java.util.Collections.synchronizedList(new ArrayList<>());

        @Override public String name() { return "external-engine"; }

        @Override public EngineResult lint(EngineRequest req, Duration timeout) {
            calls.add(req);
            return behaviour.apply(req);
        }

        @Override public EngineHealth verify(Map<String, Set<String>> p, Duration t) {
            return new EngineHealth("external-engine", true, "stub", Map.of(), Map.of(), null);
        }

        public static EngineResult clean(EngineRequest req) {
            Map<String, EngineResult.LinterStatus> l = new TreeMap<>();
            req.requiredLinters().forEach(n -> l.put(n, new EngineResult.LinterStatus(n, "stub-1", true, true, true, null)));
            return new EngineResult("external-engine", "stub", req.engineProfile(), req.engineProfile(), true, List.of(), l, List.of(), 1);
        }
    }

    public static ArtifactInput der(ArtifactType t, Form f, byte[] der) {
        return new ArtifactInput(t, f, Encoding.DER, der);
    }

    public static LintRequest preSign(String profile, ArtifactType t, byte[] tbs) {
        return new LintRequest(der(t, Form.TBS, tbs), Phase.PRE_SIGN, profile, null, null, null, null, null, null, null, true);
    }
}
