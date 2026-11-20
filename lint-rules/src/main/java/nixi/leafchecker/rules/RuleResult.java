package nixi.leafchecker.rules;

import java.util.List;

/** Outcome of one rule. {@code messages} describe violations (FAIL) or why the rule could not complete (INDETERMINATE). */
public record RuleResult(RuleStatus status, List<String> messages) {
    public RuleResult {
        messages = List.copyOf(messages);
    }

    public static RuleResult pass() {
        return new RuleResult(RuleStatus.PASS, List.of());
    }

    public static RuleResult notApplicable(String why) {
        return new RuleResult(RuleStatus.NOT_APPLICABLE, List.of(why));
    }

    public static RuleResult fail(String... messages) {
        return new RuleResult(RuleStatus.FAIL, List.of(messages));
    }

    public static RuleResult fail(List<String> messages) {
        return new RuleResult(RuleStatus.FAIL, messages);
    }

    public static RuleResult indeterminate(String why) {
        return new RuleResult(RuleStatus.INDETERMINATE, List.of(why));
    }

    /** PASS when {@code violations} is empty, FAIL otherwise. */
    public static RuleResult of(List<String> violations) {
        return violations.isEmpty() ? pass() : fail(violations);
    }
}
