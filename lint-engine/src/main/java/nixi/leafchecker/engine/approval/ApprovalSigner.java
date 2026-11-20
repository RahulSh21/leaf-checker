package nixi.leafchecker.engine.approval;

import tools.jackson.databind.json.JsonMapper;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;

/** Issues compact approval tokens: base64url(canonical-claims-json) "." base64url(Ed25519 signature). */
public final class ApprovalSigner {
    static final JsonMapper JSON = JsonMapper.builder().build();
    private final PrivateKey key;
    private final String keyId;

    public ApprovalSigner(PrivateKey key, PublicKey pub) {
        this.key = key;
        this.keyId = ApprovalKeys.keyId(pub);
    }

    public String keyId() {
        return keyId;
    }

    public String sign(ApprovalClaims claims) {
        java.util.Map<String, Object> m = new java.util.TreeMap<>(claims.values());
        m.put("kid", keyId);
        m.put("v", ApprovalClaims.VERSION);
        byte[] payload = JSON.writeValueAsBytes(m);
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(key);
            s.update(payload);
            Base64.Encoder enc = Base64.getUrlEncoder().withoutPadding();
            return enc.encodeToString(payload) + "." + enc.encodeToString(s.sign());
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }
}
