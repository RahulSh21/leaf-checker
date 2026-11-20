package nixi.pkilint.upstream;

import com.sun.net.httpserver.HttpServer;
import nixi.pkilint.model.ArtifactType;
import nixi.pkilint.model.Finding;
import nixi.pkilint.model.Form;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Set;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Completion-proof tests against responses recorded from the real pkimetal v1.54.0 container, plus mutations that
 * model each failure mode observed in pkimetal's source. None of them may report completion.
 */
class PkimetalClientTest {
    static final JsonMapper J = JsonMapper.builder().build();
    static final Set<String> REQ = Set.of("zlint", "pkilint", "certlint", "x509lint", "ctlint", "dwklint", "rocacheck");
    static final String PROFILE = "tbr_leaf_tlsserver_dv_precertificate";

    static ArrayNode recorded(String name) throws Exception {
        return (ArrayNode) J.readTree(PkimetalClientTest.class.getResourceAsStream("/pkimetal/" + name).readAllBytes());
    }

    static EngineRequest req(Set<String> required) {
        return new EngineRequest(ArtifactType.PRECERTIFICATE, Form.TBS, new byte[]{0x30, 0x00}, PROFILE, required);
    }

    static EngineResult interpret(ArrayNode a) {
        return PkimetalClient.interpret(req(REQ), a, 1);
    }

    static ArrayNode mutate(Consumer<ArrayNode> m) throws Exception {
        ArrayNode a = recorded("v1.54.0-precert-tbs-complete.json");
        m.accept(a);
        return a;
    }

    static void removeWhere(ArrayNode a, String linter, String findingPrefix) {
        for (int i = a.size() - 1; i >= 0; i--) {
            JsonNode n = a.get(i);
            if (n.get("Linter").asString().equals(linter) && n.get("Finding").asString().startsWith(findingPrefix)) {
                a.remove(i);
            }
        }
    }

    @Test
    void recordedCompleteResponseProvesCompletion() throws Exception {
        EngineResult r = interpret(recorded("v1.54.0-precert-tbs-complete.json"));
        assertThat(r.completed()).as(r.problems().toString()).isTrue();
        assertThat(r.engineVersion()).isEqualTo("v1.54.0");
        assertThat(r.selectedProfile()).isEqualTo(PROFILE);
        assertThat(r.linters().get("zlint").version()).isEqualTo("v3.7.3");
        assertThat(r.findings()).noneMatch(Finding::blocking);
        // badkeys (not required) failed in this build because its blocklist is absent: recorded, not hidden.
        assertThat(r.linters().get("badkeys").completed()).isFalse();
    }

    @Test
    void recordedViolationsArePreservedWithOriginalIds() throws Exception {
        EngineResult r = interpret(recorded("v1.54.0-precert-tbs-400days.json"));
        assertThat(r.completed()).isTrue();
        assertThat(r.findings()).filteredOn(Finding::blocking).extracting(Finding::engineFindingId)
                .contains("e_tls_server_cert_valid_time_longer_than_398_days", "cabf.serverauth.certificate_validity_period_exceeds_200_days");
        assertThat(r.findings()).filteredOn(f -> f.engine().equals("pkimetal/zlint")).allMatch(f -> "v3.7.3".equals(f.engineVersion()));
    }

    @Test
    void missingCompletionMarkerIsIncomplete() throws Exception {
        // pkimetal's request deadline silently drops unfinished linters
        EngineResult r = interpret(mutate(a -> removeWhere(a, "zlint", "Queued:")));
        assertThat(r.completed()).isFalse();
        assertThat(r.problems()).anyMatch(p -> p.contains("zlint"));
    }

    @Test
    void backendTimeoutIsIncomplete() throws Exception {
        EngineResult r = interpret(mutate(a -> {
            ObjectNode f = a.addObject();
            f.put("Linter", "pkimetal");
            f.put("Finding", "pkilint: linting backend timed out");
            f.put("Severity", "fatal");
        }));
        assertThat(r.completed()).isFalse();
        assertThat(r.problems()).anyMatch(p -> p.contains("pkilint"));
    }

    @Test
    void notUsedLinterIsIncomplete() throws Exception {
        EngineResult r = interpret(mutate(a -> {
            removeWhere(a, "x509lint", "");
            ObjectNode f = a.addObject();
            f.put("Linter", "pkimetal");
            f.put("Finding", "x509lint: Not used [Available:false, Applicable:true]");
            f.put("Severity", "meta");
        }));
        assertThat(r.completed()).isFalse();
    }

    @Test
    void wrongProfileSelectedIsIncomplete() throws Exception {
        EngineResult r = interpret(mutate(a -> ((ObjectNode) a.get(0)).put("Finding", "Profile: rfc5280_leaf; Version: v1.54.0")));
        assertThat(r.completed()).isFalse();
        assertThat(r.problems()).anyMatch(p -> p.contains("selected profile"));
    }

    @Test
    void requestLevelFatalIsIncomplete() throws Exception {
        ArrayNode a = (ArrayNode) J.readTree("[{\"Linter\":\"pkimetal\",\"Finding\":\"Unrecognised profile\",\"Severity\":\"fatal\"}]");
        assertThat(interpret(a).completed()).isFalse();
        ArrayNode in = (ArrayNode) J.readTree("[{\"Linter\":\"pkimetal\",\"Finding\":\"Unrecognised input\",\"Severity\":\"fatal\"}]");
        assertThat(interpret(in).completed()).isFalse();
    }

    @Test
    void emptyOrMalformedIsIncomplete() throws Exception {
        assertThat(interpret((ArrayNode) J.readTree("[]")).completed()).isFalse();
        assertThat(interpret((ArrayNode) J.readTree("[{\"x\":1}]")).completed()).isFalse();
    }

    @Test
    void linterBugIsIncomplete() throws Exception {
        EngineResult r = interpret(mutate(a -> {
            ObjectNode f = a.addObject();
            f.put("Linter", "zlint");
            f.put("Finding", "panic in lint");
            f.put("Severity", "bug");
        }));
        assertThat(r.completed()).isFalse();
    }

    static HttpServer server(int status, String body, long delayMs) throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        s.createContext("/", ex -> {
            try {
                Thread.sleep(delayMs);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            byte[] b = body.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(status, b.length);
            ex.getResponseBody().write(b);
            ex.close();
        });
        s.start();
        return s;
    }

    static EngineResult call(HttpServer s, Duration timeout) {
        PkimetalClient c = new PkimetalClient(URI.create("http://127.0.0.1:" + s.getAddress().getPort()), Duration.ofSeconds(1), 1 << 20);
        return c.lint(req(REQ), timeout);
    }

    @Test
    void transportFailuresAreIncomplete() throws Exception {
        HttpServer s503 = server(503, "", 0);
        try {
            assertThat(call(s503, Duration.ofSeconds(2)).completed()).isFalse();
        } finally {
            s503.stop(0);
        }
        HttpServer slow = server(200, "[]", 1500);
        try {
            EngineResult r = call(slow, Duration.ofMillis(200));
            assertThat(r.completed()).isFalse();
            assertThat(r.problems().get(0)).contains("timed out");
        } finally {
            slow.stop(0);
        }
        HttpServer garbage = server(200, "<html>", 0);
        try {
            assertThat(call(garbage, Duration.ofSeconds(2)).completed()).isFalse();
        } finally {
            garbage.stop(0);
        }
        PkimetalClient down = new PkimetalClient(URI.create("http://127.0.0.1:1"), Duration.ofMillis(300), 1 << 20);
        assertThat(down.lint(req(REQ), Duration.ofSeconds(1)).completed()).isFalse();
    }

    @Test
    void endpointSelection() {
        assertThat(PkimetalClient.endpoint(ArtifactType.PRECERTIFICATE, Form.TBS)).isEqualTo("/linttbscert");
        assertThat(PkimetalClient.endpoint(ArtifactType.CRL, Form.SIGNED)).isEqualTo("/lintcrl");
        assertThat(PkimetalClient.endpoint(ArtifactType.OCSP_RESPONSE, Form.TBS)).isEqualTo("/linttbsocsp");
    }
}
