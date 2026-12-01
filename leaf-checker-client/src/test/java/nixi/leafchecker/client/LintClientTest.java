package nixi.leafchecker.client;

import com.sun.net.httpserver.HttpServer;
import nixi.leafchecker.engine.approval.ApprovalKeys;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The SDK client against a stub HTTP server: request shape, retries, problem handling and approval key loading. */
class LintClientTest {
    HttpServer server;
    URI base;
    final List<String> bodies = new ArrayList<>();
    final List<String> auth = new ArrayList<>();
    final AtomicInteger lintCalls = new AtomicInteger();
    volatile int failFirst;
    volatile int status = 200;
    volatile String response = "{}";
    static final KeyPair K1 = ApprovalKeys.generate();
    static final KeyPair K2 = ApprovalKeys.generate();

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/lint", ex -> {
            int n = lintCalls.incrementAndGet();
            bodies.add(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            auth.add(ex.getRequestHeaders().getFirst("Authorization"));
            int st = n <= failFirst ? 503 : status;
            byte[] out = (n <= failFirst ? "{\"status\":503,\"code\":\"NOT_READY\",\"message\":\"warming up\"}" : response).getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(st, out.length);
            ex.getResponseBody().write(out);
            ex.close();
        });
        server.createContext("/v1/approval-keys", ex -> {
            String json = "{\"keys\":[{\"publicKeyPem\":\"" + ApprovalKeys.toPem(K1.getPublic().getEncoded(), "PUBLIC KEY").replace("\n", "\\n") + "\"},"
                    + "{\"publicKeyPem\":\"" + ApprovalKeys.toPem(K2.getPublic().getEncoded(), "PUBLIC KEY").replace("\n", "\\n") + "\"}]}";
            byte[] out = json.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, out.length);
            ex.getResponseBody().write(out);
            ex.close();
        });
        server.createContext("/actuator/health/readiness", ex -> {
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        server.start();
        base = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    LintClient client(int attempts) {
        return LintClient.builder(base).bearerToken("t0k").maxAttempts(attempts).requestTimeout(Duration.ofSeconds(5)).build();
    }

    @Test
    void preSignSendsTheDocumentedRequestAndReadsTheApproval() throws Exception {
        response = "{\"decisionId\":\"d-1\",\"verdict\":\"PASS\",\"signingPermitted\":true,\"holdReasons\":[],\"findings\":[],"
                + "\"indeterminateReasons\":[],\"approval\":{\"token\":\"abc.def\",\"keyId\":\"k\"}}";
        LintClient.Response r = client(1).preSign("PRECERTIFICATE", new byte[]{0x30, 0x00}, "tls-dv", "ab".repeat(32));
        assertThat(r.permitted()).isTrue();
        assertThat(r.verdict()).isEqualTo("PASS");
        assertThat(r.approval()).isEqualTo("abc.def");
        assertThat(r.decisionId()).isEqualTo("d-1");
        assertThat(bodies.getFirst()).contains("\"type\":\"PRECERTIFICATE\"", "\"form\":\"TBS\"", "\"phase\":\"PRE_SIGN\"",
                "\"data\":\"MAA=\"", "\"requestApproval\":true", "\"signerCertSha256\":\"" + "ab".repeat(32) + "\"");
        assertThat(auth.getFirst()).isEqualTo("Bearer t0k");
    }

    @Test
    void postSignCarriesTheApprovalInTheContext() throws Exception {
        response = "{\"verdict\":\"PASS\",\"signingPermitted\":true}";
        assertThat(client(1).postSign("CERTIFICATE", new byte[]{1}, "tls-dv", null, "tok.sig", null).passed()).isTrue();
        assertThat(bodies.getFirst()).contains("\"form\":\"SIGNED\"", "\"phase\":\"POST_SIGN\"", "\"approvalToken\":\"tok.sig\"",
                "\"requestApproval\":false");
    }

    @Test
    void failReasonsAreCollected() throws Exception {
        response = "{\"verdict\":\"FAIL\",\"signingPermitted\":false,\"holdReasons\":[\"BLOCKING_FINDINGS\"],\"indeterminateReasons\":[],"
                + "\"findings\":[{\"ruleId\":\"r.keyusage\",\"blocking\":true,\"message\":\"bad\"},{\"ruleId\":\"r.info\",\"blocking\":false,\"message\":\"x\"}]}";
        LintClient.Response r = client(1).preSign("CERTIFICATE", new byte[]{1}, "p", null);
        assertThat(r.permitted()).isFalse();
        assertThat(r.holdReasons()).containsExactly("BLOCKING_FINDINGS", "r.keyusage: bad");
    }

    @Test
    void transient503IsRetriedThenSucceeds() throws Exception {
        failFirst = 2;
        response = "{\"verdict\":\"PASS\",\"signingPermitted\":true}";
        assertThat(client(3).preSign("CERTIFICATE", new byte[]{1}, "p", null).permitted()).isTrue();
        assertThat(lintCalls.get()).isEqualTo(3);
    }

    @Test
    void errorsAreNeverPermitted() throws Exception {
        failFirst = 5;
        LintClient.Response r = client(2).preSign("CERTIFICATE", new byte[]{1}, "p", null);
        assertThat(r.permitted()).isFalse();
        assertThat(r.verdict()).isEqualTo("HTTP_503");
        assertThat(r.holdReasons()).containsExactly("HTTP 503: warming up");
        // a 200 that is not a decision is not a permission either
        failFirst = 0;
        response = "not json";
        assertThat(client(1).preSign("CERTIFICATE", new byte[]{1}, "p", null).permitted()).isFalse();
        // even a 4xx carrying signingPermitted=true is refused
        status = 400;
        response = "{\"signingPermitted\":true}";
        assertThat(client(1).preSign("CERTIFICATE", new byte[]{1}, "p", null).permitted()).isFalse();
    }

    @Test
    void approvalKeysAreLoadedForRotation() throws Exception {
        var keys = client(1).approvalPublicKeys();
        assertThat(keys).containsExactly(K1.getPublic(), K2.getPublic());
        assertThat(client(1).ready()).isTrue();
    }

    @Test
    void unreachableServiceThrowsAfterRetries() {
        server.stop(0);
        assertThatThrownBy(() -> client(2).preSign("CERTIFICATE", new byte[]{1}, "p", null)).isInstanceOf(IOException.class);
        assertThat(client(1).ready()).isFalse();
    }
}
