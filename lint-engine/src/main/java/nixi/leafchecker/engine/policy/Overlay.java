package nixi.leafchecker.engine.policy;

import nixi.leafchecker.rules.EffectiveDateBasis;
import nixi.leafchecker.rules.SourceRef;
import nixi.leafchecker.model.Severity;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * A versioned set of rule bindings derived from one governing source, applicable only to the listed trust programs.
 */
public record Overlay(String id, String revision, String title, SourceRef source, Set<String> appliesToTrustPrograms,
                      List<Binding> bindings) {

    /**
     * @param effectiveFrom  inclusive start (null = always), compared against {@code basis}
     * @param effectiveUntil exclusive end (null = open)
     * @param basis          time basis defined by the source (null = rule default)
     */
    public record Binding(String rule, String section, Severity severity, Map<String, Object> params,
                          Instant effectiveFrom, Instant effectiveUntil, EffectiveDateBasis basis, String note) {
        public boolean activeAt(Instant t) {
            return (effectiveFrom == null || !t.isBefore(effectiveFrom)) && (effectiveUntil == null || t.isBefore(effectiveUntil));
        }
    }
}
