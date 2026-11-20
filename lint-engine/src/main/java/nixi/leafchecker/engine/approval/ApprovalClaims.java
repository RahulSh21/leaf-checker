package nixi.leafchecker.engine.approval;

import java.util.Map;
import java.util.TreeMap;

/**
 * Claims bound into an approval. All values are strings or numbers so the canonical form is unambiguous.
 */
public record ApprovalClaims(Map<String, Object> values) {
    public static final String VERSION = "nixi-lint-approval/1";

    public ApprovalClaims {
        values = java.util.Collections.unmodifiableMap(new TreeMap<>(values));
    }

    public String str(String k) {
        Object v = values.get(k);
        return v == null ? null : v.toString();
    }

    public long num(String k) {
        return ((Number) values.get(k)).longValue();
    }
}
