package nixi.leafchecker.engine;

import nixi.leafchecker.engine.policy.Profile;

import java.time.Duration;
import java.util.Set;

/**
 * @param allowedActivations activations for which approvals may be issued in this deployment (production: PRODUCTION only)
 * @param maxClockSkew       accepted difference between a workflow-asserted time and the server clock
 * @param approvalTtl        approval lifetime
 * @param requestDeadline    overall per-request deadline
 * @param engineTimeout      per upstream engine call
 * @param maxArtifactBytes   maximum decoded DER size of a certificate, precertificate or OCSP response
 * @param maxCrlBytes        maximum decoded DER size of a CRL
 * @param postSignGrace      accepted approval age at post-sign check beyond its expiry
 * @param serviceId          issuer identity placed in approvals
 */
public record EngineSettings(Set<Profile.Activation> allowedActivations, Duration maxClockSkew, Duration approvalTtl,
                             Duration requestDeadline, Duration engineTimeout, int maxArtifactBytes, Duration postSignGrace,
                             String serviceId, int maxCrlBytes) {
    public EngineSettings {
        allowedActivations = Set.copyOf(allowedActivations);
        if (maxArtifactBytes <= 0 || maxCrlBytes <= 0) {
            throw new IllegalArgumentException("size limits must be positive");
        }
    }

    /** CRL limit equal to the artifact limit. */
    public EngineSettings(Set<Profile.Activation> allowedActivations, Duration maxClockSkew, Duration approvalTtl, Duration requestDeadline,
                          Duration engineTimeout, int maxArtifactBytes, Duration postSignGrace, String serviceId) {
        this(allowedActivations, maxClockSkew, approvalTtl, requestDeadline, engineTimeout, maxArtifactBytes, postSignGrace, serviceId, maxArtifactBytes);
    }

    public static EngineSettings productionDefaults(String serviceId) {
        return new EngineSettings(Set.of(Profile.Activation.PRODUCTION), Duration.ofMinutes(5), Duration.ofMinutes(5),
                Duration.ofSeconds(20), Duration.ofSeconds(15), 64 * 1024, Duration.ofMinutes(10), serviceId, 8 * 1024 * 1024);
    }
}
