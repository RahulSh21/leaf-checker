package nixi.leafchecker.service;

import nixi.leafchecker.model.Hashes;
import nixi.leafchecker.testkit.CrlBuilder;
import nixi.leafchecker.testkit.DemoFixtures;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;

/** HTTP hardening: security headers, body limits by authentication state, per-client rate limits, large CRLs. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "nixi.lint.policy-dir=../deploy/policy",
        "nixi.lint.approval-key-file=../deploy/demo/keys/approval-ed25519.key.pem",
        "nixi.lint.allowed-activations=PRODUCTION,SYNTHETIC_DEMO",
        "nixi.lint.max-request-bytes=12582912",
        "nixi.lint.max-crl-bytes=8388608",
        "nixi.lint.rate-limit-per-minute=60",
        "nixi.lint.rate-limit-burst=30",
        "nixi.lint.unauthenticated-rate-limit-per-minute=600"})
@Import(LintApiTest.Config.class)
class SecurityHardeningTest {
    static final String CA = "hardening-ca-token";
    static final String LIMITED = "hardening-limited-token";

    @org.springframework.test.context.DynamicPropertySource
    static void tokens(org.springframework.test.context.DynamicPropertyRegistry r) {
        r.add("nixi.lint.clients[0].id", () -> "ca");
        r.add("nixi.lint.clients[0].roles", () -> "LINT,APPROVE");
        r.add("nixi.lint.clients[0].token-sha256", () -> Hashes.sha256Hex(CA.getBytes()));
        r.add("nixi.lint.clients[1].id", () -> "limited");
        r.add("nixi.lint.clients[1].roles", () -> "LINT");
        r.add("nixi.lint.clients[1].token-sha256", () -> Hashes.sha256Hex(LIMITED.getBytes()));
    }

    static final HttpClient HTTP = HttpClient.newHttpClient();
    static final JsonMapper J = JsonMapper.builder().build();
    static final DemoFixtures FX = new DemoFixtures(DemoFixtures.locateKeys());

    @LocalServerPort int port;
    @Autowired LintApiTest.Stub stub;

    HttpResponse<String> send(String method, String path, String token, String body) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).header("Content-Type", "application/json")
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        if (token != null) {
            b.header("Authorization", "Bearer " + token);
        }
        return HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void securityHeadersOnEveryResponse() throws Exception {
        for (HttpResponse<String> r : new HttpResponse[]{send("GET", "/v1/profiles", CA, null), send("GET", "/v1/profiles", null, null),
                send("GET", "/actuator/health/liveness", null, null)}) {
            assertThat(r.headers().firstValue("X-Content-Type-Options")).hasValue("nosniff");
            assertThat(r.headers().firstValue("Cross-Origin-Resource-Policy")).hasValue("same-origin");
            assertThat(r.headers().firstValue("X-Frame-Options")).hasValue("DENY");
            assertThat(r.headers().firstValue("Content-Security-Policy")).hasValueSatisfying(v -> assertThat(v).contains("default-src 'none'"));
            assertThat(r.headers().firstValue("Referrer-Policy")).hasValue("no-referrer");
            assertThat(r.headers().firstValue("Cache-Control")).hasValueSatisfying(v -> assertThat(v).contains("no-store"));
            assertThat(r.headers().firstValue("Server")).isEmpty();
        }
        // errors do not leak internals
        HttpResponse<String> bad = send("POST", "/v1/lint", CA, "{\"artifact\":");
        assertThat(bad.statusCode()).isEqualTo(400);
        assertThat(bad.body()).doesNotContain("Exception").doesNotContain("at nixi.").doesNotContain("tools.jackson");
    }

    @Test
    void unauthenticatedBodiesAreCappedBeforeBuffering() throws Exception {
        String big = "{\"x\":\"" + "A".repeat(10_000) + "\"}";
        assertThat(send("POST", "/v1/lint", null, big).statusCode()).isEqualTo(413);
        assertThat(send("POST", "/v1/lint", "not-a-valid-token", big).statusCode()).isEqualTo(413);
        // the same size is accepted for parsing (and rejected as a bad request) once authenticated
        assertThat(send("POST", "/v1/lint", CA, big).statusCode()).isEqualTo(400);
        // overlong Authorization header is not processed
        HttpRequest r = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/v1/profiles"))
                .header("Authorization", "Bearer " + "x".repeat(5000)).GET().build();
        assertThat(HTTP.send(r, HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(401);
    }

    @Test
    void perClientRateLimit() throws Exception {
        int ok = 0;
        HttpResponse<String> limited = null;
        for (int i = 0; i < 45; i++) {
            HttpResponse<String> r = send("GET", "/v1/rules", LIMITED, null);
            if (r.statusCode() == 200) {
                ok++;
            } else {
                limited = r;
            }
        }
        assertThat(ok).isBetween(30, 34);   // burst 30, refill 1/s
        assertThat(limited).isNotNull();
        assertThat(limited.statusCode()).isEqualTo(429);
        assertThat(limited.headers().firstValue("Retry-After")).isPresent();
        assertThat(limited.body()).contains("RATE_LIMITED");
        // another client has its own bucket; health probes are exempt
        assertThat(send("GET", "/v1/rules", CA, null).statusCode()).isEqualTo(200);
        assertThat(send("GET", "/actuator/health/liveness", null, null).statusCode()).isEqualTo(200);
    }

    static String crlBody(byte[] der) {
        return "{\"artifact\":{\"type\":\"CRL\",\"form\":\"TBS\",\"encoding\":\"BASE64_DER\",\"data\":\"" + Base64.getEncoder().encodeToString(der)
                + "\"},\"phase\":\"PRE_SIGN\",\"profileId\":\"synthetic-demo-subscriber-crl\",\"context\":{\"previousCrlNumber\":\"11\"},\"requestApproval\":true}";
    }

    @Test
    void largeCrlIsAcceptedAndOversizedCrlRejected() throws Exception {
        Instant now = DemoFixtures.nowSeconds();
        CrlBuilder b = FX.subscriberCrl(now, 12);
        BigInteger base = BigInteger.ONE.shiftLeft(120);
        for (int i = 0; i < 60_000; i++) {
            b.revoke(base.add(BigInteger.valueOf(i * 7919L)), now.minusSeconds(3600), 4);
        }
        byte[] der = b.buildTbs();
        assertThat(der.length).isGreaterThan(1_500_000);
        long t0 = System.nanoTime();
        HttpResponse<String> r = send("POST", "/v1/lint", CA, crlBody(der));
        long ms = (System.nanoTime() - t0) / 1_000_000;
        assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
        JsonNode d = J.readTree(r.body());
        assertThat(d.get("verdict").asString()).as(r.body().substring(0, Math.min(2000, r.body().length()))).isEqualTo("PASS");
        assertThat(ms).as("60k-entry CRL lint time").isLessThan(15_000);
        // duplicate serial among 60k entries is still found
        b.revoke(base, now.minusSeconds(3600), 4);
        JsonNode dup = J.readTree(send("POST", "/v1/lint", CA, crlBody(b.buildTbs())).body());
        assertThat(dup.get("verdict").asString()).isEqualTo("FAIL");
        // above the CRL limit: rejected as an artifact defect without parsing
        byte[] huge = new byte[9 * 1024 * 1024];
        huge[0] = 0x30;
        HttpResponse<String> tooBig = send("POST", "/v1/lint", CA, crlBody(huge));
        assertThat(tooBig.statusCode()).isIn(200, 413);
        if (tooBig.statusCode() == 200) {
            assertThat(tooBig.body()).contains("TOO_LARGE");
        }
    }

    @Test
    void oversizedCrlNumberIsRejected() throws Exception {
        String tbs = Base64.getEncoder().encodeToString(FX.subscriberCrlTbs(DemoFixtures.nowSeconds(), 12));
        for (String n : new String[]{"9".repeat(100_000), "9".repeat(50), "-1", "1e9", "0x10", ""}) {
            String body = "{\"artifact\":{\"type\":\"CRL\",\"form\":\"TBS\",\"encoding\":\"BASE64_DER\",\"data\":\"" + tbs
                    + "\"},\"phase\":\"PRE_SIGN\",\"profileId\":\"synthetic-demo-subscriber-crl\",\"context\":{\"previousCrlNumber\":\"" + n + "\"}}";
            HttpResponse<String> r = send("POST", "/v1/lint", CA, body);
            assertThat(r.statusCode()).as("previousCrlNumber of length " + n.length()).isEqualTo(400);
        }
        // the largest 20-octet value is accepted
        String max = BigInteger.ONE.shiftLeft(159).subtract(BigInteger.ONE).toString();
        String ok = "{\"artifact\":{\"type\":\"CRL\",\"form\":\"TBS\",\"encoding\":\"BASE64_DER\",\"data\":\"" + tbs
                + "\"},\"phase\":\"PRE_SIGN\",\"profileId\":\"synthetic-demo-subscriber-crl\",\"context\":{\"previousCrlNumber\":\"" + max + "\"}}";
        assertThat(send("POST", "/v1/lint", CA, ok).statusCode()).isEqualTo(200);
    }
}
