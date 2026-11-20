package nixi.leafchecker.model;

import java.util.Objects;

/**
 * A single finding. For upstream engines {@code engineFindingId}, {@code engine} and {@code engineVersion}
 * preserve the original identifiers unchanged.
 *
 * @param ruleId          stable platform rule ID (e.g. {@code TLS-BR-VALIDITY-MAX}) or {@code ENGINE:<engine>/<linter>}
 * @param engine          {@code native} for Java rules, otherwise the upstream engine (e.g. {@code external-engine/linter-a})
 * @param engineVersion   engine version string as reported by the engine
 * @param engineFindingId original finding code from the engine (may be null for native)
 * @param severity        normalised severity
 * @param blocking        true when this finding is a confirmed blocking violation
 * @param message         human readable text (never contains raw artifact bytes or key material)
 * @param field           optional field path
 */
public record Finding(String ruleId, String engine, String engineVersion, String engineFindingId,
                      Severity severity, boolean blocking, String message, String field) {
    public Finding {
        Objects.requireNonNull(ruleId, "ruleId");
        Objects.requireNonNull(engine, "engine");
        Objects.requireNonNull(severity, "severity");
        Objects.requireNonNull(message, "message");
    }

    public static Finding nativeFinding(String ruleId, Severity severity, boolean blocking, String message) {
        return new Finding(ruleId, "native", null, null, severity, blocking, message, null);
    }
}
