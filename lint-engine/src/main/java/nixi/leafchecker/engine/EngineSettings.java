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
 * @param maxArtifactBytes   maximum decoded DER size
 * @param postSignGrace      accepted approval age at post-sign check beyond its expiry
 * @param serviceId          issuer identity placed in approvals
 */
public record EngineSettings(Set<Profile.Activation> allowedActivations, Duration maxClockSkew, Duration approvalTtl,
                             Duration requestDeadline, Duration engineTimeout, int maxArtifactBytes, Duration postSignGrace,
                             String serviceId) {
    public EngineSettings {
        allowedActivations = Set.copyOf(allowedActivations);
    }

    public static EngineSettings productionDefaults(String serviceId) {
        return new EngineSettings(Set.of(Profile.Activation.PRODUCTION), Duration.ofMinutes(5), Duration.ofMinutes(5),
                Duration.ofSeconds(20), Duration.ofSeconds(15), 64 * 1024, Duration.ofMinutes(10), serviceId);
    }
}
