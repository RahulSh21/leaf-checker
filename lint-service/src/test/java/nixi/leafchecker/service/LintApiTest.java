package nixi.leafchecker.service;

import nixi.leafchecker.model.Hashes;
import nixi.leafchecker.testkit.DemoFixtures;
import nixi.leafchecker.testkit.Keys;
import nixi.leafchecker.upstream.EngineHealth;
import nixi.leafchecker.upstream.EngineRequest;
import nixi.leafchecker.upstream.EngineResult;
import nixi.leafchecker.upstream.LintEngine;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "nixi.lint.policy-dir=../deploy/policy",
        "nixi.lint.approval-key-file=../deploy/demo/keys/approval-ed25519.key.pem",
        "nixi.lint.allowed-activations=PRODUCTION,SYNTHETIC_DEMO",
        "nixi.lint.max-concurrent=2",
        "nixi.lint.queue-wait=300ms",
        "nixi.lint.max-request-bytes=65536"})
@ExtendWith(OutputCaptureExtension.class)
class LintApiTest {
    static final String CA_TOKEN = "ca-secret-token-for-tests";
    static final String ADMIN_TOKEN = "admin-secret-token-for-tests";
    static final String READER_TOKEN = "reader-secret-token-for-tests";
    @org.springframework.test.context.DynamicPropertySource
    static void tokens(org.springframework.test.context.DynamicPropertyRegistry r) {
        // Lists bind from a single property source, so every client field is supplied here.
        r.add("nixi.lint.clients[0].id", () -> "ca");
        r.add("nixi.lint.clients[0].roles", () -> "LINT,APPROVE");
        r.add("nixi.lint.clients[1].id", () -> "admin");
        r.add("nixi.lint.clients[1].roles", () -> "LINT,ADMIN");
        r.add("nixi.lint.clients[2].id", () -> "reader");
        r.add("nixi.lint.clients[2].roles", () -> "LINT");
        r.add("nixi.lint.clients[0].token-sha256", () -> Hashes.sha256Hex(CA_TOKEN.getBytes()));
        r.add("nixi.lint.clients[1].token-sha256", () -> Hashes.sha256Hex(ADMIN_TOKEN.getBytes()));
        r.add("nixi.lint.clients[2].token-sha256", () -> Hashes.sha256Hex(READER_TOKEN.getBytes()));
    }

    static final JsonMapper J = JsonMapper.builder().build();
    static final HttpClient HTTP = HttpClient.newHttpClient();
    static final DemoFixtures FX = new DemoFixtures(DemoFixtures.locateKeys());

    static final class Stub implements LintEngine {
        volatile Function<EngineRequest, EngineResult> behaviour = Stub::clean;

        static EngineResult clean(EngineRequest req) {
            Map<String, EngineResult.LinterStatus> l = new TreeMap<>();
            req.requiredLinters().forEach(n -> l.put(n, new EngineResult.LinterStatus(n, "stub", true, true, true, null)));
            return new EngineResult("external-engine", "stub", req.engineProfile(), req.engineProfile(), true, List.of(), l, List.of(), 1);
        }

        @Override public String name() { return "external-engine"; }
        @Override public EngineResult lint(EngineRequest r, Duration t) { return behaviour.apply(r); }
        @Override public EngineHealth verify(Map<String, Set<String>> p, Duration t) {
            return new EngineHealth("external-engine", true, "stub", Map.of("linter-a", "stub"), Map.of(), null);
        }
    }

    @TestConfiguration
    static class Config {
        @Bean
        @Primary
        Stub stubEngine() {
            return new Stub();
        }
    }

    @LocalServerPort int port;
    @Autowired Stub stub;

    HttpResponse<String> post(String path, String token, String body) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body));
        if (token != null) {
            b.header("Authorization", "Bearer " + token);
        }
        return HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    HttpResponse<String> get(String path, String token) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).GET();
        if (token != null) {
            b.header("Authorization", "Bearer " + token);
        }
        return HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    static String lintBody(String type, byte[] der, boolean approval) {
        return "{\"artifact\":{\"type\":\"" + type + "\",\"form\":\"TBS\",\"encoding\":\"BASE64_DER\",\"data\":\"" + Base64.getEncoder().encodeToString(der)
                + "\"},\"phase\":\"PRE_SIGN\",\"profileId\":\"synthetic-demo-tls-server-dv\",\"requestApproval\":" + approval + "}";
    }

    static byte[] goodTbs() {
        return FX.tlsServer(Keys.p256().getPublic(), DemoFixtures.nowSeconds(), true, 0).buildTbs();
    }

    @Test
    void authenticationAndAuthorization() throws Exception {
        assertThat(post("/v1/lint", null, lintBody("PRECERTIFICATE", goodTbs(), true)).statusCode()).isEqualTo(401);
        assertThat(post("/v1/lint", "wrong-token", lintBody("PRECERTIFICATE", goodTbs(), true)).statusCode()).isEqualTo(401);
        assertThat(get("/v1/profiles", READER_TOKEN).statusCode()).isEqualTo(200);
        assertThat(post("/v1/admin/policy/reload", CA_TOKEN, "{}").statusCode()).isEqualTo(403);
        assertThat(get("/actuator/prometheus", CA_TOKEN).statusCode()).isEqualTo(403);
        assertThat(get("/actuator/health/liveness", null).statusCode()).isEqualTo(200);
        assertThat(get("/v1/openapi.yaml", null).body()).contains("openapi: 3.1.0");
        assertThat(get("/v1/approval-keys", null).body()).contains("Ed25519");
    }

    @Test
    void verdictsOverHttp(CapturedOutput out) throws Exception {
        byte[] tbs = goodTbs();
        HttpResponse<String> pass = post("/v1/lint", CA_TOKEN, lintBody("PRECERTIFICATE", tbs, true));
        assertThat(pass.statusCode()).isEqualTo(200);
        JsonNode p = J.readTree(pass.body());
        assertThat(p.get("verdict").asString()).isEqualTo("PASS");
        assertThat(p.get("signingPermitted").asBoolean()).isTrue();
        assertThat(p.get("approval").get("token").asString()).contains(".");
        // reader may lint but receives no approval
        JsonNode r = J.readTree(post("/v1/lint", READER_TOKEN, lintBody("PRECERTIFICATE", tbs, true)).body());
        assertThat(r.get("verdict").asString()).isEqualTo("PASS");
        assertThat(r.get("approval").isNull()).isTrue();
        // malformed artifact -> 200 FAIL
        HttpResponse<String> bad = post("/v1/lint", CA_TOKEN, lintBody("PRECERTIFICATE", "junk".getBytes(), true));
        assertThat(bad.statusCode()).isEqualTo(200);
        assertThat(J.readTree(bad.body()).get("verdict").asString()).isEqualTo("FAIL");
        // engine outage -> 200 INDETERMINATE, no approval
        stub.behaviour = req -> EngineResult.unavailable("external-engine", req.engineProfile(), "external-engine unreachable", 1);
        JsonNode ind = J.readTree(post("/v1/lint", CA_TOKEN, lintBody("PRECERTIFICATE", tbs, true)).body());
        stub.behaviour = Stub::clean;
        assertThat(ind.get("verdict").asString()).isEqualTo("INDETERMINATE");
        assertThat(ind.get("approval").isNull()).isTrue();
        // logs never carry the artifact, the token or the approval
        String b64 = Base64.getEncoder().encodeToString(tbs);
        assertThat(out.getAll()).doesNotContain(b64.substring(0, 40)).doesNotContain(CA_TOKEN)
                .doesNotContain(p.get("approval").get("token").asString().substring(0, 40));
        assertThat(out.getAll()).contains("AUDIT").contains(Hashes.sha256Hex(tbs));
    }

    @Test
    void invalidRequestsAreDistinguishedFromInvalidArtifacts() throws Exception {
        assertThat(post("/v1/lint", CA_TOKEN, "not json").statusCode()).isEqualTo(400);
        assertThat(post("/v1/lint", CA_TOKEN, "{\"phase\":\"PRE_SIGN\"}").statusCode()).isEqualTo(400);
        String unknownField = lintBody("PRECERTIFICATE", goodTbs(), true).replace("\"requestApproval\"", "\"extra\":1,\"requestApproval\"");
        HttpResponse<String> uf = post("/v1/lint", CA_TOKEN, unknownField);
        assertThat(uf.statusCode()).isEqualTo(400);
        assertThat(uf.body()).contains("UNKNOWN_FIELD");
        assertThat(post("/v1/lint", CA_TOKEN, lintBody("WIDGET", goodTbs(), true)).statusCode()).isEqualTo(400);
        assertThat(post("/v1/lint", CA_TOKEN, lintBody("PRECERTIFICATE", goodTbs(), true).replace("synthetic-demo-tls-server-dv", "nope")).statusCode()).isEqualTo(404);
        assertThat(post("/v1/lint", CA_TOKEN, lintBody("CRL", goodTbs(), true)).statusCode()).isEqualTo(400);
        String big = "{\"x\":\"" + "A".repeat(70_000) + "\"}";
        assertThat(post("/v1/lint", CA_TOKEN, big).statusCode()).isEqualTo(413);
        HttpResponse<String> text = HTTP.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/v1/lint"))
                .header("Authorization", "Bearer " + CA_TOKEN).header("Content-Type", "text/plain").POST(HttpRequest.BodyPublishers.ofString("x")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(text.statusCode()).isEqualTo(415);
    }

    @Test
    void saturationIsRejectedNotQueuedForever() throws Exception {
        CountDownLatch hold = new CountDownLatch(1);
        stub.behaviour = req -> {
            try {
                hold.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return Stub.clean(req);
        };
        try {
            List<CompletableFuture<HttpResponse<String>>> fs = new ArrayList<>();
            for (int i = 0; i < 6; i++) {
                HttpRequest r = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/v1/lint")).header("Content-Type", "application/json")
                        .header("Authorization", "Bearer " + CA_TOKEN).POST(HttpRequest.BodyPublishers.ofString(lintBody("PRECERTIFICATE", goodTbs(), true))).build();
                fs.add(HTTP.sendAsync(r, HttpResponse.BodyHandlers.ofString()));
            }
            Thread.sleep(1500);
            hold.countDown();
            long rejected = 0;
            long ok = 0;
            for (var f : fs) {
                HttpResponse<String> r = f.get(15, TimeUnit.SECONDS);
                if (r.statusCode() == 503) {
                    rejected++;
                    assertThat(r.headers().firstValue("Retry-After")).isPresent();
                } else if (r.statusCode() == 200) {
                    ok++;
                }
            }
            assertThat(ok).isEqualTo(2);
            assertThat(rejected).isEqualTo(4);
        } finally {
            stub.behaviour = Stub::clean;
        }
    }

    @Test
    void policyReloadAndCatalog() throws Exception {
        HttpResponse<String> r = post("/v1/admin/policy/reload", ADMIN_TOKEN, "{}");
        assertThat(r.statusCode()).isEqualTo(200);
        assertThat(r.body()).contains("RELOADED");
        JsonNode profiles = J.readTree(get("/v1/profiles", READER_TOKEN).body());
        assertThat(profiles.get("profiles").size()).isGreaterThanOrEqualTo(20);
        JsonNode rules = J.readTree(get("/v1/rules", READER_TOKEN).body());
        assertThat(rules.get("rules").size()).isGreaterThan(50);
        assertThat(rules.get("rules").get(0).has("tests")).isTrue();
        assertThat(get("/v1/profiles/nixi-tls-server-cca-ssl", READER_TOKEN).body()).contains("EVIDENCE_MISSING");
    }
}
