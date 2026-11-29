package nixi.leafchecker.engine.api;

import nixi.leafchecker.engine.LintRequest;
import nixi.leafchecker.engine.RequestException;
import nixi.leafchecker.engine.policy.Overlay;
import nixi.leafchecker.engine.policy.PolicySnapshot;
import nixi.leafchecker.engine.policy.Profile;
import nixi.leafchecker.model.ArtifactInput;
import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Encoding;
import nixi.leafchecker.model.Form;
import nixi.leafchecker.model.Phase;
import nixi.leafchecker.rules.Rule;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Wire format shared by the HTTP API and the CLI. Request-shape problems raise {@link RequestException} (HTTP 400);
 * artifact-content problems are left to the engine (FAIL decision).
 */
public final class LintJson {
    public static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Set<String> TOP = Set.of("artifact", "phase", "profileId", "profileRevision", "signerCertSha256", "context",
            "evaluationTime", "requestApproval");
    private static final Set<String> ART = Set.of("type", "form", "encoding", "data");
    private static final Set<String> CTX = Set.of("precertificate", "targetCertificate", "previousCrlNumber", "approvalToken");

    private LintJson() {}

    public static LintRequest parse(byte[] body) {
        JsonNode n;
        try {
            n = JSON.readTree(body);
        } catch (RuntimeException e) {
            throw RequestException.bad("MALFORMED_JSON", "request body is not valid JSON");
        }
        if (n == null || !n.isObject()) {
            throw RequestException.bad("MALFORMED_JSON", "request body must be a JSON object");
        }
        unknown(n, TOP, "request");
        JsonNode a = req(n, "artifact");
        unknown(a, ART, "artifact");
        ArtifactInput artifact = artifact(a, enumOf(ArtifactType.class, str(a, "type"), "artifact.type"),
                enumOf(Form.class, str(a, "form"), "artifact.form"));
        Phase phase = enumOf(Phase.class, str(n, "phase"), "phase");
        String profile = str(n, "profileId");
        ArtifactInput pre = null;
        ArtifactInput target = null;
        BigInteger prevCrl = null;
        String approval = null;
        if (n.has("context") && !n.get("context").isNull()) {
            JsonNode c = n.get("context");
            unknown(c, CTX, "context");
            if (c.has("precertificate")) {
                pre = artifact(c.get("precertificate"), ArtifactType.PRECERTIFICATE, Form.SIGNED);
            }
            if (c.has("targetCertificate")) {
                target = artifact(c.get("targetCertificate"), ArtifactType.CERTIFICATE, Form.SIGNED);
            }
            if (c.has("previousCrlNumber")) {
                String crlNumber = c.get("previousCrlNumber").asString();
                // RFC 5280 5.2.3: cRLNumber is a non-negative integer of at most 20 octets (at most 49 decimal digits)
                if (crlNumber == null || crlNumber.isEmpty() || crlNumber.length() > 49 || !crlNumber.chars().allMatch(ch -> ch >= '0' && ch <= '9')) {
                    throw RequestException.bad("BAD_FIELD", "context.previousCrlNumber must be a non-negative decimal integer of at most 20 octets");
                }
                prevCrl = new BigInteger(crlNumber);
                if (prevCrl.bitLength() > 159) {
                    throw RequestException.bad("BAD_FIELD", "context.previousCrlNumber exceeds 20 octets (RFC 5280 5.2.3)");
                }
            }
            if (c.has("approvalToken")) {
                approval = c.get("approvalToken").asString();
            }
        }
        Instant t = null;
        if (n.has("evaluationTime") && !n.get("evaluationTime").isNull()) {
            try {
                t = Instant.parse(n.get("evaluationTime").asString());
            } catch (DateTimeParseException e) {
                throw RequestException.bad("BAD_FIELD", "evaluationTime must be an RFC 3339 UTC instant");
            }
        }
        boolean wantApproval = n.has("requestApproval") && n.get("requestApproval").asBoolean();
        return new LintRequest(artifact, phase, profile, optStr(n, "profileRevision"), optStr(n, "signerCertSha256"), pre, target, prevCrl,
                approval, t, wantApproval);
    }

    static ArtifactInput artifact(JsonNode a, ArtifactType type, Form form) {
        if (a == null || !a.isObject()) {
            throw RequestException.bad("BAD_FIELD", "artifact objects must be JSON objects");
        }
        Encoding enc = enumOf(Encoding.class, str(a, "encoding"), "encoding");
        if (enc == Encoding.DER) {
            throw RequestException.bad("BAD_FIELD", "encoding DER is not accepted over JSON; use BASE64_DER or PEM");
        }
        String data = str(a, "data");
        if (data.isEmpty()) {
            throw RequestException.bad("BAD_FIELD", "artifact data is empty");
        }
        return new ArtifactInput(type, form, enc, data.getBytes(StandardCharsets.US_ASCII));
    }

    static void unknown(JsonNode n, Set<String> allowed, String where) {
        for (String f : n.propertyNames()) {
            if (!allowed.contains(f)) {
                throw RequestException.bad("UNKNOWN_FIELD", "unknown field '" + f + "' in " + where);
            }
        }
    }

    static JsonNode req(JsonNode n, String k) {
        JsonNode v = n.get(k);
        if (v == null || v.isNull()) {
            throw RequestException.bad("MISSING_FIELD", "missing required field '" + k + "'");
        }
        return v;
    }

    static String str(JsonNode n, String k) {
        JsonNode v = req(n, k);
        if (!v.isString()) {
            throw RequestException.bad("BAD_FIELD", "field '" + k + "' must be a string");
        }
        return v.asString();
    }

    static String optStr(JsonNode n, String k) {
        JsonNode v = n.get(k);
        return v == null || v.isNull() ? null : v.asString();
    }

    static <E extends Enum<E>> E enumOf(Class<E> c, String v, String field) {
        try {
            return Enum.valueOf(c, v);
        } catch (IllegalArgumentException e) {
            throw RequestException.bad("BAD_FIELD", "invalid " + field + " '" + v + "'; allowed: " + java.util.Arrays.toString(c.getEnumConstants()));
        }
    }

    // ------------------------------------------------------------------ catalog views

    public static Map<String, Object> profileView(Profile p, PolicySnapshot s) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", p.id());
        m.put("revision", p.revision());
        m.put("title", p.title());
        m.put("family", p.family());
        m.put("artifactTypes", p.artifactTypes());
        m.put("phases", p.phases());
        m.put("trustProgram", p.trustProgram());
        m.put("trustHierarchy", p.trustHierarchy());
        m.put("authorizedIssuer", p.authorizedIssuer());
        m.put("issuerBundle", p.issuerBundle());
        m.put("policyOids", p.policyOids());
        m.put("policyOidStatus", p.policyOidStatus());
        m.put("authorization", p.authorization());
        m.put("implementation", p.implementation());
        m.put("activation", p.activation());
        m.put("governingSources", p.governingSources());
        m.put("overlays", p.overlays());
        m.put("engines", p.engines());
        m.put("externalEvidence", p.externalEvidence());
        List<String> rules = new ArrayList<>();
        for (String o : p.overlays()) {
            for (Overlay.Binding b : s.overlays().get(o).bindings()) {
                rules.add(o + ":" + b.rule() + (b.effectiveFrom() != null || b.effectiveUntil() != null
                        ? "[" + (b.effectiveFrom() == null ? "" : b.effectiveFrom()) + ".." + (b.effectiveUntil() == null ? "" : b.effectiveUntil()) + "]" : ""));
            }
        }
        m.put("ruleBindings", rules);
        return m;
    }

    public static Map<String, Object> ruleView(Rule r, PolicySnapshot s) {
        var d = r.descriptor();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", d.id());
        m.put("title", d.title());
        m.put("sources", d.sources());
        m.put("effectiveDateBasis", d.basis());
        m.put("artifactTypes", d.artifactTypes());
        m.put("phases", d.phases());
        m.put("requiredContext", d.requiredContext());
        m.put("optionalContext", d.optionalContext());
        m.put("defaultSeverity", d.defaultSeverity());
        m.put("profileScope", d.profileScope());
        m.put("tests", d.tests());
        List<Map<String, Object>> bindings = new ArrayList<>();
        for (Overlay o : s.overlays().values()) {
            for (Overlay.Binding b : o.bindings()) {
                if (b.rule().equals(d.id())) {
                    Map<String, Object> bm = new LinkedHashMap<>();
                    bm.put("overlay", o.id());
                    bm.put("source", o.source().document() + " " + o.source().revision());
                    bm.put("section", b.section());
                    bm.put("severity", b.severity());
                    bm.put("effectiveFrom", b.effectiveFrom());
                    bm.put("effectiveUntil", b.effectiveUntil());
                    bm.put("basis", b.basis() == null ? d.basis() : b.basis());
                    bm.put("params", b.params());
                    bm.put("profiles", s.profiles().values().stream().filter(p -> p.overlays().contains(o.id())).map(Profile::id).sorted().toList());
                    bindings.add(bm);
                }
            }
        }
        m.put("bindings", bindings);
        return m;
    }
}
