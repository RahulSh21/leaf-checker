package nixi.pkilint.engine.audit;

import nixi.pkilint.engine.Caller;
import nixi.pkilint.engine.LintDecision;

/** Receives every decision. Implementations must not log artifact bytes, subject data or tokens. */
public interface AuditSink {
    void record(Caller caller, LintDecision decision);

    AuditSink NONE = (c, d) -> { };
}
