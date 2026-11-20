package nixi.leafchecker.rules;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Immutable binding parameters (from the policy snapshot). Missing required parameters raise IllegalStateException. */
public record RuleParams(Map<String, Object> values) {
    public static final RuleParams EMPTY = new RuleParams(Map.of());

    public RuleParams {
        values = Map.copyOf(values);
    }

    public boolean has(String key) {
        return values.containsKey(key);
    }

    public long getLong(String key) {
        Object v = require(key);
        if (v instanceof Number n) {
            return n.longValue();
        }
        throw new IllegalStateException("parameter " + key + " must be a number");
    }

    public Optional<Long> optLong(String key) {
        return has(key) ? Optional.of(getLong(key)) : Optional.empty();
    }

    public boolean getBool(String key, boolean dflt) {
        Object v = values.get(key);
        return v == null ? dflt : (Boolean) v;
    }

    public String getString(String key, String dflt) {
        Object v = values.get(key);
        return v == null ? dflt : v.toString();
    }

    @SuppressWarnings("unchecked")
    public List<String> getList(String key) {
        Object v = values.get(key);
        if (v == null) {
            return List.of();
        }
        if (v instanceof List<?> l) {
            return l.stream().map(Object::toString).toList();
        }
        throw new IllegalStateException("parameter " + key + " must be a list");
    }

    private Object require(String key) {
        Object v = values.get(key);
        if (v == null) {
            throw new IllegalStateException("missing required parameter '" + key + "'");
        }
        return v;
    }
}
