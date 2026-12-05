package nixi.leafchecker.client;

import nixi.leafchecker.engine.approval.ApprovalKeys;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.PublicKey;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * HTTP client for the Leaf Checker lint API, for use inside a CA's issuance workflow.
 *
 * <pre>{@code
 * LintClient lint = LintClient.builder(URI.create("https://leaf-checker:8443"))
 *         .bearerToken(token)                  // a client token with the LINT (and APPROVE) role
 *         .sslContext(mtlsContext)             // optional: mTLS client certificate and private trust store
 *         .build();
 * LintClient.Response r = lint.preSign("PRECERTIFICATE", tbsDer, "tls-server-dv", issuingCaSha256);
 * if (!r.permitted()) { hold(r.holdReasons()); }
 * byte[] cert = guard.sign(r.approval(), tbsDer, ...);  // SigningGuard checks the approval before the HSM signs
 * LintClient.Response post = lint.postSign("PRECERTIFICATE", cert, "tls-server-dv", issuingCaSha256, r.approval(), null);
 * if (!post.passed()) { quarantine(cert); }              // signed but never released
 * }</pre>
 *
 * <p>Network errors, HTTP 429 and HTTP 503 are retried with backoff (lint requests are idempotent: an approval that
 * is never used simply expires). Every other non-200 status is returned as a {@link Response} with the problem body,
 * so callers must treat anything but {@code permitted() == true} as "do not sign".</p>
 */
public final class LintClient {
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final URI base;
    private final String token;
    private final HttpClient http;
    private final Duration requestTimeout;
    private final int maxAttempts;

    private LintClient(Builder b) {
        this.base = Objects.requireNonNull(b.base, "base URI");
        this.token = b.token;
        HttpClient.Builder hb = HttpClient.newBuilder().connectTimeout(b.connectTimeout);
        if (b.sslContext != null) {
            hb.sslContext(b.sslContext);
        }
        this.http = hb.build();
        this.requestTimeout = b.requestTimeout;
        this.maxAttempts = b.maxAttempts;
    }

    /** Backwards-compatible constructor: bearer token, default timeouts, JVM default trust store. */
    public LintClient(URI base, String token) {
        this(builder(base).bearerToken(token));
    }

    public static Builder builder(URI base) {
        return new Builder(base);
    }

    public static final class Builder {
        private final URI base;
        private String token;
        private SSLContext sslContext;
        private Duration connectTimeout = Duration.ofSeconds(5);
        private Duration requestTimeout = Duration.ofSeconds(30);
        private int maxAttempts = 3;

        private Builder(URI base) {
            this.base = base;
        }

        /** Client token (sent as {@code Authorization: Bearer}). Omit when the service authenticates by mTLS only. */
        public Builder bearerToken(String t) {
            this.token = t;
            return this;
        }

        /** TLS settings: trust store for the service certificate and, for mTLS, the client key manager. */
        public Builder sslContext(SSLContext c) {
            this.sslContext = c;
            return this;
        }

        public Builder connectTimeout(Duration d) {
            this.connectTimeout = d;
            return this;
        }

        public Builder requestTimeout(Duration d) {
            this.requestTimeout = d;
            return this;
        }

        /** Total attempts for network errors, 429 and 503 (1 = no retry). */
        public Builder maxAttempts(int n) {
            if (n < 1) {
                throw new IllegalArgumentException("maxAttempts must be >= 1");
            }
            this.maxAttempts = n;
            return this;
        }

        public LintClient build() {
            return new LintClient(this);
        }
    }

    /** The decision, or the problem body for a non-200 status. Anything but {@link #permitted()} means do not sign. */
    public record Response(int status, JsonNode body) {
        /** PASS, FAIL, INDETERMINATE, or HTTP_&lt;status&gt; when no decision was returned. */
        public String verdict() {
            return status == 200 && body.has("verdict") ? body.get("verdict").asString() : "HTTP_" + status;
        }

        /** Verdict PASS: the release criterion after POST_SIGN, which never issues approvals. */
        public boolean passed() {
            return status == 200 && body.has("verdict") && "PASS".equals(body.get("verdict").asString());
        }

        /** PRE_SIGN: PASS and an approval was issued, so the CA may sign (after {@link SigningGuard} checks it). */
        public boolean permitted() {
            return status == 200 && body.has("signingPermitted") && body.get("signingPermitted").asBoolean();
        }

        /** The approval token, or null. */
        public String approval() {
            JsonNode a = body.get("approval");
            return a == null || a.isNull() ? null : a.get("token").asString();
        }

        public String decisionId() {
            return body.has("decisionId") ? body.get("decisionId").asString() : null;
        }

        /** Why signing is not permitted: hold reasons, blocking findings, indeterminate reasons or the problem message. */
        public List<String> holdReasons() {
            List<String> out = new ArrayList<>();
            if (status != 200) {
                out.add("HTTP " + status + ": " + (body.has("message") ? body.get("message").asString() : body.toString()));
                return out;
            }
            for (String f : List.of("holdReasons", "indeterminateReasons")) {
                if (body.has(f)) {
                    body.get(f).forEach(n -> out.add(n.asString()));
                }
            }
            if (body.has("findings")) {
                for (JsonNode n : body.get("findings")) {
                    if (n.has("blocking") && n.get("blocking").asBoolean()) {
                        out.add(n.get("ruleId").asString() + ": " + n.get("message").asString());
                    }
                }
            }
            return out;
        }
    }

    /** {@code {"encoding":"BASE64_DER","data":...}} for request bodies and context fields. */
    public static Map<String, Object> bytes(byte[] der) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("encoding", "BASE64_DER");
        m.put("data", Base64.getEncoder().encodeToString(der));
        return m;
    }

    /** Pre-sign check of TBS bytes, requesting an approval. */
    public Response preSign(String artifactType, byte[] tbsDer, String profileId, String signerCertSha256) throws IOException, InterruptedException {
        return lint(artifactType, "PRE_SIGN", tbsDer, profileId, signerCertSha256, null, true);
    }

    /** Post-sign check of the signed artifact, bound to the pre-sign approval. */
    public Response postSign(String artifactType, byte[] signedDer, String profileId, String signerCertSha256, String approvalToken,
                             Map<String, Object> extraContext) throws IOException, InterruptedException {
        Map<String, Object> ctx = new LinkedHashMap<>();
        if (extraContext != null) {
            ctx.putAll(extraContext);
        }
        if (approvalToken != null) {
            ctx.put("approvalToken", approvalToken);
        }
        return lint(artifactType, "POST_SIGN", signedDer, profileId, signerCertSha256, ctx, false);
    }

    public Response lint(String type, String phase, byte[] der, String profile, String signer, Map<String, Object> context, boolean approval)
            throws IOException, InterruptedException {
        Map<String, Object> art = new LinkedHashMap<>(bytes(der));
        art.put("type", type);
        art.put("form", "PRE_SIGN".equals(phase) ? "TBS" : "SIGNED");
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
        return lintRaw(req);
    }

    /** Sends a request body built by the caller (see the OpenAPI document at /v1/openapi.yaml). */
    public Response lintRaw(Map<String, Object> request) throws IOException, InterruptedException {
        HttpRequest.Builder b = request("/v1/lint").header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(JSON.writeValueAsBytes(request)));
        HttpResponse<String> r = send(b.build());
        String body = r.body() == null || r.body().isBlank() ? "{}" : r.body();
        JsonNode n;
        try {
            n = JSON.readTree(body);
        } catch (RuntimeException e) {
            n = JSON.createObjectNode().put("message", "non-JSON response");
        }
        return new Response(r.statusCode(), n);
    }

    /** All approval public keys published by the service (current and, during rotation, previous). */
    public List<PublicKey> approvalPublicKeys() throws IOException, InterruptedException {
        HttpResponse<String> r = send(request("/v1/approval-keys").GET().build());
        if (r.statusCode() != 200) {
            throw new IOException("GET /v1/approval-keys returned HTTP " + r.statusCode());
        }
        List<PublicKey> keys = new ArrayList<>();
        for (JsonNode k : JSON.readTree(r.body()).get("keys")) {
            try {
                keys.add(ApprovalKeys.readPublicPem(k.get("publicKeyPem").asString()));
            } catch (java.security.GeneralSecurityException e) {
                throw new IOException("unreadable approval key from the service", e);
            }
        }
        if (keys.isEmpty()) {
            throw new IOException("the service published no approval keys");
        }
        return keys;
    }

    /** PEM of the first published approval key. */
    public String approvalPublicKeyPem() throws IOException, InterruptedException {
        HttpResponse<String> r = send(request("/v1/approval-keys").GET().build());
        return JSON.readTree(r.body()).get("keys").get(0).get("publicKeyPem").asString();
    }

    /** True when the service reports itself ready (GET /actuator/health/readiness on the API port). */
    public boolean ready() {
        try {
            return send(request("/actuator/health/readiness").GET().build()).statusCode() == 200;
        } catch (IOException e) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private HttpRequest.Builder request(String path) {
        HttpRequest.Builder b = HttpRequest.newBuilder(base.resolve(path)).timeout(requestTimeout).header("Accept", "application/json");
        if (token != null) {
            b.header("Authorization", "Bearer " + token);
        }
        return b;
    }

    private HttpResponse<String> send(HttpRequest req) throws IOException, InterruptedException {
        IOException last = null;
        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            try {
                HttpResponse<String> r = http.send(req, HttpResponse.BodyHandlers.ofString());
                if ((r.statusCode() == 503 || r.statusCode() == 429) && attempt < maxAttempts) {
                    backoff(attempt);
                    continue;
                }
                return r;
            } catch (IOException e) {
                last = e;
                if (attempt < maxAttempts) {
                    backoff(attempt);
                }
            }
        }
        throw last;
    }

    private static void backoff(int attempt) throws InterruptedException {
        Thread.sleep(200L << (attempt - 1));
    }
}
