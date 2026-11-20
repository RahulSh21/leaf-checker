package nixi.leafchecker.engine.policy;

import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Phase;
import nixi.leafchecker.rules.SourceRef;

import java.util.List;
import java.util.Set;

/**
 * Versioned certificate/CRL/OCSP profile. Authorization and implementation status are independent: production
 * activation requires both {@code authorization.status == AUTHORIZED} and {@code implementation.status == VERIFIED}.
 */
public record Profile(
        String id,
        String revision,
        String family,
        String title,
        Set<ArtifactType> artifactTypes,
        Set<Phase> phases,
        String trustProgram,
        String trustHierarchy,
        String authorizedIssuer,
        BundleRef issuerBundle,
        String issuerResolution,
        List<String> policyOids,
        String policyOidStatus,
        List<SourceRef> governingSources,
        Authorization authorization,
        Implementation implementation,
        List<String> overlays,
        List<EngineBinding> engines,
        List<String> externalEvidence,
        List<EngineWaiver> engineWaivers) {

    public enum AuthorizationStatus { AUTHORIZED, EVIDENCE_MISSING, NOT_AUTHORIZED, SYNTHETIC_DEMO_ONLY }

    public enum ImplementationStatus { VERIFIED, IMPLEMENTED_UNVERIFIED, PARTIAL, NOT_IMPLEMENTED }

    public enum Activation { PRODUCTION, SYNTHETIC_DEMO, UNAVAILABLE }

    public record BundleRef(String id, String digest) {}

    public record Authorization(AuthorizationStatus status, List<String> evidence, List<String> missingEvidence) {}

    public record Implementation(ImplementationStatus status, String notes, List<String> gaps) {}

    /**
     * @param engine          upstream engine name ("external-engine")
     * @param profile         engine profile for final certificates / CRLs / OCSP
     * @param precertProfile  engine profile for precertificates (null = same)
     * @param requiredLinters linters whose completion is required for a PASS
     */
    public record EngineBinding(String engine, String profile, String precertProfile, Set<String> requiredLinters) {
        public String profileFor(ArtifactType t) {
            return t == ArtifactType.PRECERTIFICATE && precertProfile != null ? precertProfile : profile;
        }
    }

    /** A reviewed waiver that makes one upstream finding non-blocking until {@code expires}. */
    public record EngineWaiver(String engine, String findingId, String justification, String approvedBy, String expires) {}

    public Activation activation() {
        if (authorization.status() == AuthorizationStatus.SYNTHETIC_DEMO_ONLY) {
            return Activation.SYNTHETIC_DEMO;
        }
        if (authorization.status() == AuthorizationStatus.AUTHORIZED && implementation.status() == ImplementationStatus.VERIFIED) {
            return Activation.PRODUCTION;
        }
        return Activation.UNAVAILABLE;
    }
}
