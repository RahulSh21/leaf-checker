package nixi.leafchecker.engine.approval;

import tools.jackson.databind.json.JsonMapper;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;

/**
 * Issues compact approval tokens: base64url(canonical-claims-json) "." base64url(signature). The algorithm (Ed25519,
 * ES256 or RS256) is fixed by the key type and recorded in the signed {@code alg} claim. The private key may be a
 * software key or a non-extractable HSM key (PKCS#11); pass the HSM's provider in that case.
 */
public final class ApprovalSigner {
    static final JsonMapper JSON = JsonMapper.builder().build();
    private final PrivateKey key;
    private final String keyId;
    private final String alg;
    private final java.security.Provider provider;

    public ApprovalSigner(PrivateKey key, PublicKey pub) {
        this(key, pub, null);
    }

    /** @param provider JCA provider holding {@code key} (e.g. SunPKCS11 for an HSM key); null = default selection */
    public ApprovalSigner(PrivateKey key, PublicKey pub, java.security.Provider provider) {
        this.key = key;
        this.keyId = ApprovalKeys.keyId(pub);
        this.alg = ApprovalKeys.algorithm(pub);
        this.provider = provider;
    }

    public String algorithm() {
        return alg;
    }

    public String keyId() {
        return keyId;
    }

    public String sign(ApprovalClaims claims) {
        java.util.Map<String, Object> m = new java.util.TreeMap<>(claims.values());
        m.put("kid", keyId);
        m.put("alg", alg);
        m.put("v", ApprovalClaims.VERSION);
        byte[] payload = JSON.writeValueAsBytes(m);
        try {
            String jca = ApprovalKeys.jcaSignature(alg);
            Signature s = provider == null ? Signature.getInstance(jca) : Signature.getInstance(jca, provider);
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
