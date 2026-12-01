package nixi.leafchecker.client;

import nixi.leafchecker.engine.approval.ApprovalClaims;
import nixi.leafchecker.engine.approval.ApprovalException;
import nixi.leafchecker.engine.approval.ApprovalVerifier;
import nixi.leafchecker.model.Hashes;

import java.security.PrivateKey;
import java.time.Clock;
import java.util.List;

/**
 * Reference CA-side gate. The CA key never leaves the CA; the lint service only returns an approval. At signing time
 * this guard verifies the approval signature and expiry and that it is bound to exactly these TBS bytes, this artifact
 * type, this signer certificate, the PRE_SIGN phase, the expected profile and an allowed activation, and that the
 * approval has not been used before (single use, by {@code jti}). Anything else refuses to sign.
 */
public final class SigningGuard {
    public static final class Refused extends Exception {
        public Refused(String m) {
            super(m);
        }
    }

    private final ApprovalVerifier verifier;
    private final Clock clock;
    private final List<String> allowedActivations;
    private final ApprovalReplayStore replay;

    public SigningGuard(ApprovalVerifier verifier, Clock clock, List<String> allowedActivations) {
        this(verifier, clock, allowedActivations, ApprovalReplayStore.inMemory());
    }

    public SigningGuard(ApprovalVerifier verifier, Clock clock, List<String> allowedActivations, ApprovalReplayStore replay) {
        this.verifier = verifier;
        this.clock = clock;
        this.allowedActivations = List.copyOf(allowedActivations);
        this.replay = replay;
    }

    public ApprovalClaims check(String token, byte[] tbs, String artifactType, String signerCertSha256, String profileId) throws Refused {
        ApprovalClaims c;
        try {
            c = verifier.verify(token, clock.instant(), 0);
        } catch (ApprovalException e) {
            throw new Refused("approval rejected: " + e.getMessage());
        }
        require(Hashes.sha256Hex(tbs).equals(c.str("tbsSha256")), "TBS bytes differ from the approved TBS");
        require(artifactType.equals(c.str("artifactType")), "artifact type differs from approval");
        require(signerCertSha256.equalsIgnoreCase(c.str("signerCertSha256")), "signer differs from approval");
        require("PRE_SIGN".equals(c.str("phase")), "approval is not a PRE_SIGN approval");
        require(profileId.equals(c.str("profileId")), "profile differs from approval");
        require(allowedActivations.contains(c.str("activation")), "profile activation " + c.str("activation") + " not accepted by this CA");
        require(c.str("jti") != null && !c.str("jti").isBlank(), "approval has no jti (single-use id)");
        return c;
    }

    /** Signs only after {@link #check} succeeds and the approval's jti is consumed (an approval signs at most once). */
    public byte[] sign(String token, byte[] tbs, String artifactType, String signerCertSha256, String profileId, PrivateKey caKey,
                       java.util.function.BiFunction<PrivateKey, byte[], byte[]> signer) throws Refused {
        ApprovalClaims c = check(token, tbs, artifactType, signerCertSha256, profileId);
        java.time.Instant now = clock.instant();
        boolean first;
        try {
            first = replay.consume(c.str("jti"), java.time.Instant.ofEpochSecond(c.num("exp")), now);
        } catch (RuntimeException e) {
            // fail closed: if single use cannot be proven, do not sign
            throw new Refused("approval replay store unavailable; refusing to sign (" + e.getClass().getSimpleName() + ")");
        }
        require(first, "approval " + c.str("jti") + " was already used to sign");
        return signer.apply(caKey, tbs);
    }

    static void require(boolean ok, String why) throws Refused {
        if (!ok) {
            throw new Refused(why);
        }
    }
}
