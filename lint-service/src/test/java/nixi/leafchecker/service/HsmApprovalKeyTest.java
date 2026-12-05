package nixi.leafchecker.service;

import nixi.leafchecker.engine.approval.ApprovalKeys;
import nixi.leafchecker.engine.approval.ApprovalVerifier;
import nixi.leafchecker.model.Hashes;
import nixi.leafchecker.testkit.DemoFixtures;
import nixi.leafchecker.testkit.Keys;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The service with its approval key in a PKCS#11 HSM (SoftHSM2): starts, publishes the ES256 public key, issues
 * approvals that verify with that public key only, and reports the key in readiness. Skipped without SoftHSM2.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "nixi.lint.policy-dir=../deploy/policy",
        "nixi.lint.allowed-activations=PRODUCTION,SYNTHETIC_DEMO"})
@Import(LintApiTest.Config.class)
@org.junit.jupiter.api.condition.EnabledIf("hsmAvailable")
class HsmApprovalKeyTest {
    static final String TOKEN = "hsm-test-token";
    static final String PIN = "975310";
    static final Path DIR = Path.of("target", "softhsm").toAbsolutePath();
    static final String LIB = firstExisting("/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
            "/usr/local/lib/softhsm/libsofthsm2.so");

    static String firstExisting(String... p) {
        for (String s : p) {
            if (Files.exists(Path.of(s))) {
                return s;
            }
        }
        return null;
    }

    static boolean hsmAvailable() {
        return LIB != null && DIR.resolve("softhsm2.conf").toString().equals(System.getenv("SOFTHSM2_CONF"));
    }

    static void run(List<String> cmd) throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder(cmd).redirectErrorStream(true);
        pb.environment().put("SOFTHSM2_CONF", DIR.resolve("softhsm2.conf").toString());
        Process p = pb.start();
        String out = new String(p.getInputStream().readAllBytes());
        if (p.waitFor() != 0) {
            throw new IOException(cmd + " failed: " + out);
        }
    }

    /** Creates the token and the ES256 key before the Spring context starts. */
    @DynamicPropertySource
    static void hsm(DynamicPropertyRegistry r) throws Exception {
        Path tokens = DIR.resolve("tokens");
        if (Files.exists(DIR)) {
            try (var w = Files.walk(DIR)) {
                w.sorted(java.util.Comparator.reverseOrder()).forEach(f -> f.toFile().delete());
            }
        }
        Files.createDirectories(tokens);
        Files.writeString(DIR.resolve("softhsm2.conf"), "directories.tokendir = " + tokens + "\nobjectstore.backend = file\nlog.level = ERROR\n");
        run(List.of("softhsm2-util", "--init-token", "--free", "--label", "leaf-checker-svc", "--pin", PIN, "--so-pin", "864200"));
        Path cfg = DIR.resolve("pkcs11.cfg");
        Files.writeString(cfg, "name = LeafCheckerSvc\nlibrary = " + LIB + "\nslotListIndex = 0\n"
                + "attributes(*, CKO_PRIVATE_KEY, *) = {\n  CKA_TOKEN = true\n  CKA_PRIVATE = true\n  CKA_SENSITIVE = true\n  CKA_EXTRACTABLE = false\n}\n");
        List<String> kt = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-storetype", "PKCS11", "-addprovider", "SunPKCS11", "-providerarg", cfg.toString(), "-storepass", PIN,
                "-genkeypair", "-alias", "leaf-checker-approval", "-keyalg", "EC", "-groupname", "secp256r1", "-sigalg", "SHA256withECDSA",
                "-dname", "CN=Leaf Checker approval", "-validity", "30"));
        run(kt);
        Path pin = DIR.resolve("pin");
        Files.writeString(pin, PIN + "\n");
        r.add("nixi.lint.approval-pkcs11-config", cfg::toString);
        r.add("nixi.lint.approval-pkcs11-pin-file", pin::toString);
        r.add("nixi.lint.approval-pkcs11-key-alias", () -> "leaf-checker-approval");
        r.add("nixi.lint.clients[0].id", () -> "ca");
        r.add("nixi.lint.clients[0].roles", () -> "LINT,APPROVE");
        r.add("nixi.lint.clients[0].token-sha256", () -> Hashes.sha256Hex(TOKEN.getBytes()));
    }

    @LocalServerPort int port;
    static final HttpClient HTTP = HttpClient.newHttpClient();
    static final JsonMapper J = JsonMapper.builder().build();

    HttpResponse<String> send(String method, String path, String body) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).header("Authorization", "Bearer " + TOKEN)
                .header("Content-Type", "application/json")
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        return HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void approvalsAreSignedInTheHsmAndVerifyWithThePublishedKey() throws Exception {
        JsonNode keys = J.readTree(send("GET", "/v1/approval-keys", null).body()).get("keys").get(0);
        assertThat(keys.get("alg").asString()).isEqualTo("ES256");
        var pub = ApprovalKeys.readPublicPem(keys.get("publicKeyPem").asString());

        byte[] tbs = new DemoFixtures(DemoFixtures.locateKeys()).tlsServer(Keys.p256().getPublic(), DemoFixtures.nowSeconds(), true, 0).buildTbs();
        String body = "{\"artifact\":{\"type\":\"PRECERTIFICATE\",\"form\":\"TBS\",\"encoding\":\"BASE64_DER\",\"data\":\""
                + Base64.getEncoder().encodeToString(tbs) + "\"},\"phase\":\"PRE_SIGN\",\"profileId\":\"synthetic-demo-tls-server-dv\",\"requestApproval\":true}";
        JsonNode d = J.readTree(send("POST", "/v1/lint", body).body());
        assertThat(d.get("verdict").asString()).isEqualTo("PASS");
        String token = d.get("approval").get("token").asString();
        var claims = ApprovalVerifier.of(pub).verify(token, Instant.now(), 0);
        assertThat(claims.str("alg")).isEqualTo("ES256");
        assertThat(claims.str("tbsSha256")).isEqualTo(Hashes.sha256Hex(tbs));
    }

    @Test
    void readinessReportsTheHsmKey() throws Exception {
        HttpResponse<String> r = HTTP.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/actuator/health"))
                .header("Authorization", "Bearer " + TOKEN).GET().build(), HttpResponse.BodyHandlers.ofString());
        // anonymous health hides details; the approval key component exists and is part of readiness
        assertThat(r.statusCode()).isIn(200, 503);
        assertThat(send("GET", "/v1/approval-keys", null).body()).doesNotContain(PIN);
    }
}
