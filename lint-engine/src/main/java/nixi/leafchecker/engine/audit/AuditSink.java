package nixi.leafchecker.engine.audit;

import nixi.leafchecker.engine.Caller;
import nixi.leafchecker.engine.LintDecision;

/** Receives every decision. Implementations must not log artifact bytes, subject data or tokens. */
public interface AuditSink {
    void record(Caller caller, LintDecision decision);

    AuditSink NONE = (c, d) -> { };
}
