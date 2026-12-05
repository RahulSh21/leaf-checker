package nixi.leafchecker.engine.approval;

import java.security.PublicKey;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;

/**
 * Verifies approval tokens. Used by the linter for post-sign binding checks and by the CA integration at signing
 * time. A token is valid only if the signature verifies under a trusted approval key, the version matches and the
 * time is within [nbf, exp + graceSeconds].
 */
public final class ApprovalVerifier {
    private final Map<String, PublicKey> trusted;

    public ApprovalVerifier(Map<String, PublicKey> trustedByKeyId) {
        this.trusted = Map.copyOf(trustedByKeyId);
    }

    public static ApprovalVerifier of(PublicKey k) {
        return new ApprovalVerifier(Map.of(ApprovalKeys.keyId(k), k));
    }

    /** Trusts several approval keys, e.g. the current and the previous key during rotation. */
    public static ApprovalVerifier of(java.util.Collection<? extends PublicKey> keys) {
        Map<String, PublicKey> m = new java.util.LinkedHashMap<>();
        for (PublicKey k : keys) {
            m.put(ApprovalKeys.keyId(k), k);
        }
        if (m.isEmpty()) {
            throw new IllegalArgumentException("no approval keys");
        }
        return new ApprovalVerifier(m);
    }

    @SuppressWarnings("unchecked")
    public ApprovalClaims verify(String token, Instant now, long graceSeconds) throws ApprovalException {
        if (token == null || token.length() > 8192) {
            throw new ApprovalException("missing or oversized approval token");
        }
        String[] parts = token.split("\\.", -1);
        if (parts.length != 2) {
            throw new ApprovalException("malformed approval token");
        }
        byte[] payload;
        byte[] sig;
        try {
            Base64.Decoder d = Base64.getUrlDecoder();
            payload = d.decode(parts[0]);
            sig = d.decode(parts[1]);
        } catch (IllegalArgumentException e) {
            throw new ApprovalException("approval token is not base64url");
        }
        Map<String, Object> m;
        try {
            m = ApprovalSigner.JSON.readValue(payload, Map.class);
        } catch (RuntimeException e) {
            throw new ApprovalException("approval payload is not JSON");
        }
        Object kid = m.get("kid");
        PublicKey k = kid == null ? null : trusted.get(kid.toString());
        if (k == null) {
            throw new ApprovalException("approval signed by an untrusted key id " + kid);
        }
        // The algorithm comes from the trusted key, never from the token (no algorithm confusion). A token that claims a
        // different algorithm is rejected; tokens from before the alg claim existed are Ed25519.
        String alg;
        try {
            alg = ApprovalKeys.algorithm(k);
        } catch (IllegalArgumentException e) {
            throw new ApprovalException("trusted approval key has an unsupported algorithm");
        }
        Object claimed = m.get("alg");
        if (claimed != null ? !alg.equals(claimed.toString()) : !"Ed25519".equals(alg)) {
            throw new ApprovalException("approval algorithm " + claimed + " does not match the trusted key (" + alg + ")");
        }
        try {
            Signature s = Signature.getInstance(ApprovalKeys.jcaSignature(alg));
            s.initVerify(k);
            s.update(payload);
            if (!s.verify(sig)) {
                throw new ApprovalException("approval signature invalid");
            }
        } catch (java.security.GeneralSecurityException e) {
            throw new ApprovalException("approval signature invalid");
        }
        if (!ApprovalClaims.VERSION.equals(m.get("v"))) {
            throw new ApprovalException("unsupported approval version");
        }
        ApprovalClaims c = new ApprovalClaims(m);
        long t = now.getEpochSecond();
        if (t < c.num("nbf")) {
            throw new ApprovalException("approval not yet valid");
        }
        if (t > c.num("exp") + graceSeconds) {
            throw new ApprovalException("approval expired");
        }
        return c;
    }
}
