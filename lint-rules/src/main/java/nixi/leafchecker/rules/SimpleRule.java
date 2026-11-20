package nixi.leafchecker.rules;

import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Phase;
import nixi.leafchecker.model.Severity;

import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.function.Function;

/** A rule defined by a descriptor and a pure function. */
public final class SimpleRule implements Rule {
    private final RuleDescriptor descriptor;
    private final Function<RuleContext, RuleResult> fn;

    public SimpleRule(RuleDescriptor descriptor, Function<RuleContext, RuleResult> fn) {
        this.descriptor = descriptor;
        this.fn = fn;
    }

    @Override
    public RuleDescriptor descriptor() {
        return descriptor;
    }

    @Override
    public RuleResult evaluate(RuleContext ctx) {
        return fn.apply(ctx);
    }

    /** Fluent descriptor builder. */
    public static Builder rule(String id, String title) {
        return new Builder(id, title);
    }

    public static final class Builder {
        private final String id;
        private final String title;
        private List<SourceRef> sources = List.of();
        private EffectiveDateBasis basis = EffectiveDateBasis.ISSUANCE_TIME;
        private Set<ArtifactType> types = EnumSet.of(ArtifactType.CERTIFICATE, ArtifactType.PRECERTIFICATE);
        private Set<Phase> phases = EnumSet.allOf(Phase.class);
        private Set<ContextKey> required = Set.of();
        private Set<ContextKey> optional = Set.of();
        private Severity severity = Severity.ERROR;
        private Set<String> scope = Set.of("*");
        private List<String> tests = List.of();

        private Builder(String id, String title) {
            this.id = id;
            this.title = title;
        }

        public Builder sources(SourceRef... s) { sources = List.of(s); return this; }
        public Builder basis(EffectiveDateBasis b) { basis = b; return this; }
        public Builder types(ArtifactType first, ArtifactType... rest) { types = EnumSet.of(first, rest); return this; }
        public Builder phases(Phase first, Phase... rest) { phases = EnumSet.of(first, rest); return this; }
        public Builder requires(ContextKey... k) { required = Set.of(k); return this; }
        public Builder optionally(ContextKey... k) { optional = Set.of(k); return this; }
        public Builder severity(Severity s) { severity = s; return this; }
        public Builder scope(String... s) { scope = Set.of(s); return this; }
        public Builder tests(String... t) { tests = List.of(t); return this; }

        public SimpleRule check(Function<RuleContext, RuleResult> fn) {
            return new SimpleRule(new RuleDescriptor(id, title, sources, basis, types, phases, required, optional, severity, scope, tests), fn);
        }
    }
}
