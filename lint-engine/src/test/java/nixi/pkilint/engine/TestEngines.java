package nixi.pkilint.engine;

import nixi.pkilint.engine.approval.ApprovalKeys;
import nixi.pkilint.engine.approval.ApprovalSigner;
import nixi.pkilint.engine.approval.ApprovalVerifier;
import nixi.pkilint.engine.audit.AuditSink;
import nixi.pkilint.engine.policy.PolicyLoader;
import nixi.pkilint.engine.policy.PolicyStore;
import nixi.pkilint.engine.policy.Profile;
import nixi.pkilint.linking.LinkingRules;
import nixi.pkilint.model.ArtifactInput;
import nixi.pkilint.model.ArtifactType;
import nixi.pkilint.model.Encoding;
import nixi.pkilint.model.Form;
import nixi.pkilint.model.Phase;
import nixi.pkilint.rules.NativeRules;
import nixi.pkilint.rules.Rule;
import nixi.pkilint.rules.RuleRegistry;
import nixi.pkilint.testkit.DemoFixtures;
import nixi.pkilint.upstream.EngineHealth;
import nixi.pkilint.upstream.EngineRequest;
import nixi.pkilint.upstream.EngineResult;
import nixi.pkilint.upstream.LintEngine;
import nixi.pkilint.upstream.PkimetalClient;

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

    /** Real pkimetal when -Dpkimetal.url is set, else null. */
    public static LintEngine realPkimetalOrNull() {
        String u = System.getProperty("pkimetal.url", "");
        return u.isBlank() ? null : new PkimetalClient(URI.create(u), Duration.ofSeconds(3), 4 * 1024 * 1024);
    }

    /** Stub engine: reports completion of all required linters with the given findings. */
    public static final class StubEngine implements LintEngine {
        public volatile Function<EngineRequest, EngineResult> behaviour = StubEngine::clean;
        public final List<EngineRequest> calls = java.util.Collections.synchronizedList(new ArrayList<>());

        @Override public String name() { return "pkimetal"; }

        @Override public EngineResult lint(EngineRequest req, Duration timeout) {
            calls.add(req);
            return behaviour.apply(req);
        }

        @Override public EngineHealth verify(Map<String, Set<String>> p, Duration t) {
            return new EngineHealth("pkimetal", true, "stub", Map.of(), Map.of(), null);
        }

        public static EngineResult clean(EngineRequest req) {
            Map<String, EngineResult.LinterStatus> l = new TreeMap<>();
            req.requiredLinters().forEach(n -> l.put(n, new EngineResult.LinterStatus(n, "stub-1", true, true, true, null)));
            return new EngineResult("pkimetal", "stub", req.engineProfile(), req.engineProfile(), true, List.of(), l, List.of(), 1);
        }
    }

    public static ArtifactInput der(ArtifactType t, Form f, byte[] der) {
        return new ArtifactInput(t, f, Encoding.DER, der);
    }

    public static LintRequest preSign(String profile, ArtifactType t, byte[] tbs) {
        return new LintRequest(der(t, Form.TBS, tbs), Phase.PRE_SIGN, profile, null, null, null, null, null, null, null, true);
    }
}
