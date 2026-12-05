package nixi.leafchecker.engine.approval;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Loads the approval signing key from a hardware security module through PKCS#11 (Java's SunPKCS11 provider), so the
 * private key never leaves the HSM. Works with any PKCS#11 token: network HSMs (Thales Luna, Entrust nShield,
 * Utimaco, AWS CloudHSM), USB HSMs (YubiHSM 2), cloud KMS PKCS#11 libraries, and SoftHSM2 for testing.
 *
 * <p>The key is addressed by its key-store alias. SunPKCS11 lists a private key under an alias only when a certificate
 * object with the same CKA_ID exists, which is what {@code keytool -genkeypair -storetype PKCS11} creates; see
 * docs/HSM.md. Supported key types: EC P-256 (ES256), RSA 2048+ (RS256).</p>
 */
public final class Pkcs11ApprovalKey {
    /** A loaded HSM approval key. {@code description} is safe to log (no secrets). */
    public record Loaded(PrivateKey privateKey, PublicKey publicKey, Provider provider, String alias, String algorithm, String description) {}

    private Pkcs11ApprovalKey() {}

    /**
     * @param config          SunPKCS11 configuration file (library, slot, attribute templates)
     * @param pin             user PIN of the token
     * @param alias           key-store alias of the approval key; null = the token's only private key
     * @param allowUnprotected accept a key the HSM reports as extractable or not sensitive (testing only)
     */
    public static Loaded load(Path config, char[] pin, String alias, boolean allowUnprotected) throws GeneralSecurityException, IOException {
        if (!Files.isRegularFile(config)) {
            throw new IOException("PKCS#11 configuration file not found: " + config);
        }
        Provider base = Security.getProvider("SunPKCS11");
        if (base == null) {
            throw new GeneralSecurityException("the SunPKCS11 provider is not available in this Java runtime (module jdk.crypto.cryptoki)");
        }
        Provider p;
        try {
            p = base.configure(config.toString());
        } catch (java.security.InvalidParameterException e) {
            Throwable c = e.getCause() != null ? e.getCause() : e;
            throw new GeneralSecurityException("cannot initialise the PKCS#11 library from " + config + ": " + c.getMessage(), e);
        }
        if (Security.getProvider(p.getName()) == null) {
            Security.addProvider(p);
        }
        KeyStore ks = KeyStore.getInstance("PKCS11", p);
        try {
            ks.load(null, pin);
        } catch (IOException e) {
            throw new GeneralSecurityException("cannot log in to the PKCS#11 token (wrong PIN, locked token or wrong slot): " + e.getMessage(), e);
        }
        List<String> keyAliases = new ArrayList<>();
        for (String a : Collections.list(ks.aliases())) {
            if (ks.isKeyEntry(a)) {
                keyAliases.add(a);
            }
        }
        String chosen = alias;
        if (chosen == null || chosen.isBlank()) {
            if (keyAliases.size() != 1) {
                throw new GeneralSecurityException("set the approval key alias: the token holds " + keyAliases.size() + " private keys " + keyAliases);
            }
            chosen = keyAliases.get(0);
        }
        Key k = ks.getKey(chosen, null);
        if (!(k instanceof PrivateKey priv)) {
            throw new GeneralSecurityException("no private key with alias '" + chosen + "' in the token (keys with certificates: " + keyAliases + ")");
        }
        Certificate cert = ks.getCertificate(chosen);
        if (cert == null) {
            throw new GeneralSecurityException("private key '" + chosen + "' has no certificate object; SunPKCS11 needs one to expose the public key");
        }
        PublicKey pub = cert.getPublicKey();
        String alg;
        try {
            alg = ApprovalKeys.algorithm(pub);
        } catch (IllegalArgumentException e) {
            throw new GeneralSecurityException("HSM key '" + chosen + "': " + e.getMessage());
        }
        List<String> problems = protectionProblems(priv);
        if (!problems.isEmpty() && !allowUnprotected) {
            throw new GeneralSecurityException("HSM key '" + chosen + "' is not protected: " + String.join("; ", problems)
                    + ". Generate it with CKA_SENSITIVE=true and CKA_EXTRACTABLE=false (docs/HSM.md)");
        }
        selfTest(priv, pub, p, alg);
        String desc = "PKCS#11 " + p.getName() + " alias=" + chosen + " alg=" + alg + " kid=" + ApprovalKeys.keyId(pub)
                + (problems.isEmpty() ? "" : " UNPROTECTED(" + String.join(", ", problems) + ")");
        return new Loaded(priv, pub, p, chosen, alg, desc);
    }

    /** Reads a PIN from a file (first line, trimmed). */
    public static char[] readPin(Path pinFile) throws IOException {
        String s = Files.readString(pinFile).lines().findFirst().orElse("").trim();
        if (s.isEmpty()) {
            throw new IOException("PIN file is empty: " + pinFile);
        }
        return s.toCharArray();
    }

    /**
     * Reports whether the HSM marks the key as extractable or not sensitive. SunPKCS11 exposes these PKCS#11 attributes
     * only through the key's description; an unknown description is treated as unprotected.
     */
    public static List<String> protectionProblems(PrivateKey k) {
        List<String> out = new ArrayList<>();
        if (k.getEncoded() != null) {
            out.add("private key material is readable (getEncoded() is not null)");
        }
        String d = k.toString().toLowerCase(Locale.ROOT);
        if (d.contains("not sensitive")) {
            out.add("CKA_SENSITIVE is false");
        }
        if (d.contains(", extractable") || !d.contains("unextractable")) {
            out.add("CKA_EXTRACTABLE is not false");
        }
        if (!d.contains("token object")) {
            out.add("not a persistent token object");
        }
        return out;
    }

    /** Signs and verifies a probe value; proves the key is usable and matches the published public key. */
    public static void selfTest(PrivateKey priv, PublicKey pub, Provider p, String alg) throws GeneralSecurityException {
        byte[] probe = ("leaf-checker approval key self-test " + System.nanoTime()).getBytes(java.nio.charset.StandardCharsets.UTF_8);
        String jca = ApprovalKeys.jcaSignature(alg);
        Signature s = p == null ? Signature.getInstance(jca) : Signature.getInstance(jca, p);
        s.initSign(priv);
        s.update(probe);
        byte[] sig = s.sign();
        Signature v = Signature.getInstance(jca);
        v.initVerify(pub);
        v.update(probe);
        if (!v.verify(sig)) {
            throw new GeneralSecurityException("approval key self-test failed: the HSM signature does not verify with the key's certificate");
        }
    }
}
