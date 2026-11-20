package nixi.leafchecker.engine;

import nixi.leafchecker.model.Finding;

import java.util.List;
import java.util.Map;

/** Complete, replayable decision record. Contains hashes, never artifact bytes. */
public record LintDecision(
        String decisionId,
        Verdict verdict,
        boolean signingPermitted,
        List<String> holdReasons,
        ProfileInfo profile,
        PolicyInfo policy,
        TimeInfo time,
        ArtifactInfo artifact,
        SignerInfo signer,
        List<CheckOutcome> checks,
        List<Finding> findings,
        List<EngineSummary> engines,
        List<String> indeterminateReasons,
        Approval approval,
        long elapsedMillis) {

    public record ProfileInfo(String id, String revision, String activation, String authorizationStatus, String implementationStatus) {}

    public record PolicyInfo(String version, String sha256) {}

    /** @param source TRUSTED_CLOCK, WORKFLOW_ASSERTED or REPLAY */
    public record TimeInfo(String resolvedTime, String source, String serverTime) {}

    public record ArtifactInfo(String type, String form, String phase, String sha256, String tbsSha256, String originalSha256, int derLength) {}

    public record SignerInfo(String resolution, String certSha256, String bundle, String message) {}

    public record CheckOutcome(String ruleId, String overlay, String source, String section, String severity, boolean blocking,
                               String status, List<String> messages, String effectiveBasis, String basisTime) {}

    public record EngineSummary(String engine, String version, String profile, boolean required, boolean completed,
                                List<String> problems, Map<String, String> linterVersions, long elapsedMillis) {}

    public record Approval(String token, String keyId, String expiresAt) {}
}
