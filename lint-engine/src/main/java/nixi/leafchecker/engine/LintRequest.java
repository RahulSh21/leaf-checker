package nixi.leafchecker.engine;

import nixi.leafchecker.model.ArtifactInput;
import nixi.leafchecker.model.Phase;

import java.math.BigInteger;
import java.time.Instant;

/**
 * @param signerCertSha256  the CA certificate the workflow intends to sign with (recommended; required to disambiguate rollover)
 * @param precertificate    signed precertificate, for final-certificate linking under RFC 6962
 * @param targetCertificate certificate whose status an OCSP response asserts
 * @param approvalToken     pre-sign approval, for post-sign binding checks
 * @param evaluationTime    workflow-asserted time; accepted within the configured skew, or with REPLAY role
 */
public record LintRequest(ArtifactInput artifact, Phase phase, String profileId, String profileRevision,
                          String signerCertSha256, ArtifactInput precertificate, ArtifactInput targetCertificate,
                          BigInteger previousCrlNumber, String approvalToken, Instant evaluationTime, boolean requestApproval) {
}
