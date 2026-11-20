package nixi.leafchecker.engine.audit;

import nixi.leafchecker.engine.Caller;
import nixi.leafchecker.engine.LintDecision;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;

/** Builds the minimal, privacy-preserving audit record (hashes and identifiers only). */
public final class AuditRecords {
    private AuditRecords() {}

    public static Map<String, Object> of(Caller caller, LintDecision d) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("decisionId", d.decisionId());
        m.put("caller", caller.id());
        m.put("verdict", d.verdict().name());
        m.put("signingPermitted", d.signingPermitted());
        m.put("holdReasons", d.holdReasons());
        m.put("profile", d.profile().id() + "@" + d.profile().revision());
        m.put("activation", d.profile().activation());
        m.put("policyVersion", d.policy().version());
        m.put("policySha256", d.policy().sha256());
        m.put("resolvedTime", d.time().resolvedTime());
        m.put("timeSource", d.time().source());
        m.put("artifactType", d.artifact().type());
        m.put("phase", d.artifact().phase());
        m.put("artifactSha256", d.artifact().sha256());
        m.put("tbsSha256", d.artifact().tbsSha256());
        m.put("signerCertSha256", d.signer() == null ? null : d.signer().certSha256());
        Map<String, Object> engines = new TreeMap<>();
        d.engines().forEach(e -> engines.put(e.engine(), Map.of("version", String.valueOf(e.version()), "completed", e.completed(),
                "linters", e.linterVersions())));
        m.put("engines", engines);
        m.put("failedChecks", d.checks().stream().filter(c -> c.status().equals("FAIL")).map(c -> c.ruleId()).distinct().toList());
        m.put("indeterminate", d.indeterminateReasons().size());
        m.put("findingIds", d.findings().stream().filter(f -> f.blocking()).map(f -> f.ruleId() + (f.engineFindingId() == null ? "" : "#" + f.engineFindingId())).distinct().toList());
        m.put("approvalIssued", d.approval() != null);
        m.put("elapsedMillis", d.elapsedMillis());
        return m;
    }
}
