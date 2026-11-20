package nixi.leafchecker.rules;

import nixi.leafchecker.model.ParsedArtifact;
import nixi.leafchecker.model.Phase;

import java.time.Instant;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.Map;

/** Rule test helper: evaluates a rule with explicit params. */
final class R {
    private R() {}

    static RuleResult eval(Rule rule, ParsedArtifact a, Object... kv) {
        return eval(rule, a, Phase.PRE_SIGN, Instant.now(), Map.of(), kv);
    }

    static RuleResult evalAt(Rule rule, ParsedArtifact a, Phase phase, Instant t, Object... kv) {
        return eval(rule, a, phase, t, Map.of(), kv);
    }

    static RuleResult eval(Rule rule, ParsedArtifact a, Phase phase, Instant t, Map<ContextKey, Object> ctx, Object... kv) {
        Map<String, Object> p = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            p.put((String) kv[i], kv[i + 1]);
        }
        return rule.evaluate(new RuleContext(a, phase, t, new RuleParams(p), "test-profile", ctx.isEmpty() ? new EnumMap<>(ContextKey.class) : ctx));
    }
}
