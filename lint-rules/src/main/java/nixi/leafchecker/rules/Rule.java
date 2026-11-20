package nixi.leafchecker.rules;

/** Stable Java-native rule interface. Implementations must be stateless and thread-safe. */
public interface Rule {
    RuleDescriptor descriptor();

    /**
     * Evaluates the rule. Implementations return INDETERMINATE (never PASS) when they cannot complete; an exception is
     * converted to INDETERMINATE by the engine.
     */
    RuleResult evaluate(RuleContext ctx);

    default String id() {
        return descriptor().id();
    }
}
