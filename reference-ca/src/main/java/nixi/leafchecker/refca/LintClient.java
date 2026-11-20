package nixi.leafchecker.refca;

import nixi.leafchecker.engine.api.LintJson;
import tools.jackson.databind.JsonNode;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/** Minimal HTTP client for the lint API used by the reference CA. */
public final class LintClient {
    private final URI base;
    private final String token;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    public LintClient(URI base, String token) {
        this.base = base;
        this.token = token;
    }

    public record Response(int status, JsonNode body) {
        public String verdict() {
            return body.has("verdict") ? body.get("verdict").asString() : "HTTP_" + status;
        }

        public boolean permitted() {
            return body.has("signingPermitted") && body.get("signingPermitted").asBoolean();
        }

        public String approval() {
            JsonNode a = body.get("approval");
            return a == null || a.isNull() ? null : a.get("token").asString();
        }
    }

    public static Map<String, Object> bytes(byte[] der) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("encoding", "BASE64_DER");
        m.put("data", Base64.getEncoder().encodeToString(der));
        return m;
    }

    public Response lint(String type, String phase, byte[] der, String profile, String signer, Map<String, Object> context, boolean approval) throws Exception {
        Map<String, Object> art = new LinkedHashMap<>(bytes(der));
        art.put("type", type);
        art.put("form", phase.equals("PRE_SIGN") ? "TBS" : "SIGNED");
        Map<String, Object> req = new LinkedHashMap<>();
        req.put("artifact", art);
        req.put("phase", phase);
        req.put("profileId", profile);
        if (signer != null) {
            req.put("signerCertSha256", signer);
        }
        if (context != null && !context.isEmpty()) {
            req.put("context", context);
        }
        req.put("requestApproval", approval);
        HttpResponse<String> r = http.send(HttpRequest.newBuilder(base.resolve("/v1/lint")).timeout(Duration.ofSeconds(30))
                .header("Authorization", "Bearer " + token).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(LintJson.JSON.writeValueAsBytes(req))).build(), HttpResponse.BodyHandlers.ofString());
        return new Response(r.statusCode(), LintJson.JSON.readTree(r.body()));
    }

    public String approvalPublicKeyPem() throws Exception {
        HttpResponse<String> r = http.send(HttpRequest.newBuilder(base.resolve("/v1/approval-keys")).GET().build(), HttpResponse.BodyHandlers.ofString());
        return LintJson.JSON.readTree(r.body()).get("keys").get(0).get("publicKeyPem").asString();
    }
}
