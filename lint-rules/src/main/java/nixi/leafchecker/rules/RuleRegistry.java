package nixi.leafchecker.rules;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/** Immutable registry of rule implementations keyed by stable ID. */
public final class RuleRegistry {
    private final Map<String, Rule> rules;

    public RuleRegistry(Collection<? extends Rule> all) {
        Map<String, Rule> m = new LinkedHashMap<>();
        for (Rule r : all) {
            if (m.putIfAbsent(r.id(), r) != null) {
                throw new IllegalArgumentException("duplicate rule id " + r.id());
            }
        }
        this.rules = Map.copyOf(m);
    }

    public Optional<Rule> get(String id) {
        return Optional.ofNullable(rules.get(id));
    }

    public Collection<Rule> all() {
        return rules.values().stream().sorted(java.util.Comparator.comparing(Rule::id)).toList();
    }
}
