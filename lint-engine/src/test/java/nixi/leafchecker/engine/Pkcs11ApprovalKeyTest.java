package nixi.leafchecker.engine;

import nixi.leafchecker.engine.approval.ApprovalClaims;
import nixi.leafchecker.engine.approval.ApprovalSigner;
import nixi.leafchecker.engine.approval.ApprovalVerifier;
import nixi.leafchecker.engine.approval.Pkcs11ApprovalKey;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Approval keys in a real PKCS#11 token (SoftHSM2). Runs when softhsm2-util and the SoftHSM2 library are installed
 * (CI installs them); skipped otherwise. The token directory is created under target/softhsm, and SOFTHSM2_CONF is
 * set for the test JVM by the surefire configuration.
 */
@org.junit.jupiter.api.TestMethodOrder(org.junit.jupiter.api.MethodOrderer.OrderAnnotation.class)
class Pkcs11ApprovalKeyTest {
    static final String LIB = firstExisting("/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
            "/usr/local/lib/softhsm/libsofthsm2.so", "/opt/homebrew/lib/softhsm/libsofthsm2.so");
    static final Path DIR = Path.of("target", "softhsm").toAbsolutePath();
    static final String PIN = "246810";
    static Path cfg;

    static String firstExisting(String... p) {
        for (String s : p) {
            if (Files.exists(Path.of(s))) {
                return s;
            }
        }
        return null;
    }

    static void run(List<String> cmd) throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder(cmd).redirectErrorStream(true);
        pb.environment().put("SOFTHSM2_CONF", DIR.resolve("softhsm2.conf").toString());
        Process p = pb.start();
        String out = new String(p.getInputStream().readAllBytes());
        if (p.waitFor() != 0) {
            throw new IOException(String.join(" ", cmd) + " failed: " + out);
        }
    }

    @BeforeAll
    static void token() throws Exception {
        Assumptions.assumeTrue(LIB != null, "SoftHSM2 library not installed");
        Assumptions.assumeTrue(DIR.resolve("softhsm2.conf").toString().equals(System.getenv("SOFTHSM2_CONF")),
                "SOFTHSM2_CONF not set by surefire for this JVM");
        Path tokens = DIR.resolve("tokens");
        if (Files.exists(DIR)) {
            try (var w = Files.walk(DIR)) {
                w.sorted(java.util.Comparator.reverseOrder()).forEach(f -> f.toFile().delete());
            }
        }
        Files.createDirectories(tokens);
        Files.writeString(DIR.resolve("softhsm2.conf"), "directories.tokendir = " + tokens + "\nobjectstore.backend = file\nlog.level = ERROR\n");
        run(List.of("softhsm2-util", "--init-token", "--free", "--label", "leaf-checker-test", "--pin", PIN, "--so-pin", "13579"));
        cfg = DIR.resolve("pkcs11.cfg");
        Files.writeString(cfg, "name = LeafCheckerTest\nlibrary = " + LIB + "\nslotListIndex = 0\n"
                + "attributes(*, CKO_PRIVATE_KEY, *) = {\n  CKA_TOKEN = true\n  CKA_PRIVATE = true\n  CKA_SENSITIVE = true\n  CKA_EXTRACTABLE = false\n}\n");
        String keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        List<String> kt = List.of(keytool, "-storetype", "PKCS11", "-addprovider", "SunPKCS11", "-providerarg", cfg.toString(), "-storepass", PIN);
        run(concat(kt, "-genkeypair", "-alias", "approval-es256", "-keyalg", "EC", "-groupname", "secp256r1", "-sigalg", "SHA256withECDSA",
                "-dname", "CN=Leaf Checker approval ES256", "-validity", "30"));
        run(concat(kt, "-genkeypair", "-alias", "approval-rs256", "-keyalg", "RSA", "-keysize", "3072", "-sigalg", "SHA256withRSA",
                "-dname", "CN=Leaf Checker approval RS256", "-validity", "30"));
        run(concat(kt, "-genkeypair", "-alias", "too-small", "-keyalg", "RSA", "-keysize", "1024", "-sigalg", "SHA256withRSA",
                "-dname", "CN=weak", "-validity", "30"));
    }

    static List<String> concat(List<String> a, String... b) {
        List<String> l = new java.util.ArrayList<>(a);
        l.addAll(List.of(b));
        return l;
    }

    static ApprovalClaims claims() {
        long now = Instant.now().getEpochSecond();
        return new ApprovalClaims(Map.of("iat", now, "nbf", now, "exp", now + 300, "tbsSha256", "cd".repeat(32), "jti", "hsm-1"));
    }

    @Test
    @org.junit.jupiter.api.Order(2)
    void ecAndRsaHsmKeysSignApprovalsThatVerifyWithThePublicKeyOnly() throws Exception {
        for (String alias : List.of("approval-es256", "approval-rs256")) {
            Pkcs11ApprovalKey.Loaded k = Pkcs11ApprovalKey.load(cfg, PIN.toCharArray(), alias, false);
            assertThat(k.privateKey().getEncoded()).as("private key stays in the HSM").isNull();
            assertThat(Pkcs11ApprovalKey.protectionProblems(k.privateKey())).isEmpty();
            String token = new ApprovalSigner(k.privateKey(), k.publicKey(), k.provider()).sign(claims());
            // the CA side verifies with nothing but the published public key (software provider)
            ApprovalClaims c = ApprovalVerifier.of(k.publicKey()).verify(token, Instant.now(), 0);
            assertThat(c.str("alg")).isEqualTo(alias.endsWith("es256") ? "ES256" : "RS256");
            assertThat(k.description()).contains("alias=" + alias).doesNotContain(PIN);
        }
    }

    @Test
    @org.junit.jupiter.api.Order(1)
    void misconfigurationsFailClosed() throws Exception {
        // must run before any successful login: PKCS#11 logins are per token, so once logged in, C_Login with any PIN
        // reports CKR_USER_ALREADY_LOGGED_IN, which the provider accepts (the service loads the key exactly once)
        assertThatThrownBy(() -> Pkcs11ApprovalKey.load(cfg, "000000".toCharArray(), "approval-es256", false))
                .hasMessageContaining("cannot log in");
        assertThatThrownBy(() -> Pkcs11ApprovalKey.load(cfg, PIN.toCharArray(), "no-such-key", false))
                .hasMessageContaining("no private key with alias");
        assertThatThrownBy(() -> Pkcs11ApprovalKey.load(cfg, PIN.toCharArray(), null, false))
                .hasMessageContaining("set the approval key alias");
        assertThatThrownBy(() -> Pkcs11ApprovalKey.load(cfg, PIN.toCharArray(), "too-small", false))
                .hasMessageContaining("2048");
        assertThatThrownBy(() -> Pkcs11ApprovalKey.load(DIR.resolve("missing.cfg"), PIN.toCharArray(), "approval-es256", false))
                .hasMessageContaining("not found");
    }

    @Test
    void pinFileIsReadWithoutTrailingNewline() throws Exception {
        Path f = DIR.resolve("pin.txt");
        Files.writeString(f, PIN + "\n");
        assertThat(new String(Pkcs11ApprovalKey.readPin(f))).isEqualTo(PIN);
        Files.writeString(f, "\n");
        assertThatThrownBy(() -> Pkcs11ApprovalKey.readPin(f)).hasMessageContaining("empty");
    }
}
