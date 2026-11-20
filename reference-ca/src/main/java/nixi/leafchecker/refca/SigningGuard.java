package nixi.leafchecker.refca;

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
 * type, this signer certificate, the PRE_SIGN phase, the expected profile and an allowed activation. Anything else
 * refuses to sign.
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

    public SigningGuard(ApprovalVerifier verifier, Clock clock, List<String> allowedActivations) {
        this.verifier = verifier;
        this.clock = clock;
        this.allowedActivations = List.copyOf(allowedActivations);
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
        return c;
    }

    /** Signs only after {@link #check} succeeds. */
    public byte[] sign(String token, byte[] tbs, String artifactType, String signerCertSha256, String profileId, PrivateKey caKey,
                       java.util.function.BiFunction<PrivateKey, byte[], byte[]> signer) throws Refused {
        check(token, tbs, artifactType, signerCertSha256, profileId);
        return signer.apply(caKey, tbs);
    }

    static void require(boolean ok, String why) throws Refused {
        if (!ok) {
            throw new Refused(why);
        }
    }
}
