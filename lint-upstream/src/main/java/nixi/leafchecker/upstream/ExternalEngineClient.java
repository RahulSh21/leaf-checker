package nixi.leafchecker.upstream;

import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Finding;
import nixi.leafchecker.model.Form;
import nixi.leafchecker.model.Severity;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Adapter for the pinned, self-hosted external lint engine (aggregate API, upstream v1.54.0).
 *
 * <p>Upstream wire names (the engine's own name in meta findings, linter names) are translated to Leaf Checker's
 * neutral identifiers by {@link EngineProtocol}; nothing outside this package sees them.
 *
 * <p>Completion proof (verified against the upstream v1.54.0 source, request/post.go and linter/linter.go): the engine emits,
 * per linter that ran, exactly one {@code meta} finding "Queued: ..; Runtime: ..; Version: .." after the backend
 * loop finishes; backend errors/timeouts emit a {@code fatal} finding with the engine's own Linter name and text
 * "&lt;linter&gt;: ..."; linters not run emit "&lt;linter&gt;: Not used [...]"; when the request deadline expires the engine
 * returns whatever arrived, silently omitting the rest. Therefore a required linter is complete only when its
 * completion meta is present AND no engine fatal names it. The first meta finding names the selected profile and
 * engine version; it must equal the requested profile.
 */
public final class ExternalEngineClient implements LintEngine {
    private static final Logger LOG = LoggerFactory.getLogger(ExternalEngineClient.class);
    private static final Pattern PROFILE_META = Pattern.compile("^Profile: (\\S+); Version: (\\S+)$");
    private static final Pattern DONE_META = Pattern.compile("^Queued: .*; Runtime: .*; Version: (\\S+)$");
    private static final Pattern NOT_USED = Pattern.compile("^(\\S+): Not used \\[(.*)]$");
    private static final JsonMapper JSON = JsonMapper.builder().build();
    public static final String NAME = EngineProtocol.ENGINE_ID;

    private final URI base;
    private final HttpClient http;
    private final int maxResponseBytes;

    public ExternalEngineClient(URI base, Duration connectTimeout, int maxResponseBytes) {
        this.base = base;
        this.maxResponseBytes = maxResponseBytes;
        this.http = HttpClient.newBuilder()
                .connectTimeout(connectTimeout)
                .proxy(HttpClient.Builder.NO_PROXY) // fixed internal endpoint; never routed or resolved elsewhere
                .followRedirects(HttpClient.Redirect.NEVER)
                .version(HttpClient.Version.HTTP_1_1)
                .build();
    }

    @Override
    public String name() {
        return NAME;
    }

    static String endpoint(ArtifactType t, Form f) {
        String kind = switch (t) {
            case CERTIFICATE, PRECERTIFICATE -> "cert";
            case CRL -> "crl";
            case OCSP_RESPONSE -> "ocsp";
        };
        return "/lint" + (f == Form.TBS ? "tbs" : "") + kind;
    }

    @Override
    public EngineResult lint(EngineRequest req, Duration timeout) {
        long start = System.nanoTime();
        String body = "b64input=" + URLEncoder.encode(Base64.getEncoder().encodeToString(req.der()), StandardCharsets.US_ASCII)
                + "&profile=" + URLEncoder.encode(req.engineProfile(), StandardCharsets.US_ASCII)
                + "&format=json&severity=meta";
        HttpRequest hr = HttpRequest.newBuilder(base.resolve(endpoint(req.type(), req.form())))
                .timeout(timeout)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        HttpResponse<byte[]> resp;
        try {
            resp = http.send(hr, HttpResponse.BodyHandlers.ofByteArray());
        } catch (java.net.http.HttpTimeoutException e) {
            return EngineResult.unavailable(NAME, req.engineProfile(), "lint engine request timed out after " + timeout.toMillis() + " ms", ms(start));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return EngineResult.unavailable(NAME, req.engineProfile(), "interrupted", ms(start));
        } catch (Exception e) {
            return EngineResult.unavailable(NAME, req.engineProfile(), "lint engine unreachable: " + e.getClass().getSimpleName(), ms(start));
        }
        if (resp.statusCode() != 200) {
            return EngineResult.unavailable(NAME, req.engineProfile(), "lint engine HTTP " + resp.statusCode(), ms(start));
        }
        if (resp.body().length > maxResponseBytes) {
            return EngineResult.unavailable(NAME, req.engineProfile(), "lint engine response exceeds " + maxResponseBytes + " bytes", ms(start));
        }
        try {
            return interpret(req, JSON.readTree(resp.body()), ms(start));
        } catch (RuntimeException e) {
            return EngineResult.unavailable(NAME, req.engineProfile(), "unparseable lint engine response: " + e.getClass().getSimpleName(), ms(start));
        }
    }

    /** Pure interpretation of an engine JSON response; package-visible for tests with recorded responses. */
    static EngineResult interpret(EngineRequest req, JsonNode arr, long elapsed) {
        List<String> problems = new ArrayList<>();
        List<Finding> findings = new ArrayList<>();
        Map<String, String> doneVersion = new HashMap<>();
        Map<String, String> notUsed = new HashMap<>();
        Map<String, String> failed = new HashMap<>();
        String selected = null;
        String version = null;
        if (!arr.isArray() || arr.isEmpty()) {
            return EngineResult.unavailable(NAME, req.engineProfile(), "lint engine returned no results", elapsed);
        }
        boolean first = true;
        for (JsonNode n : arr) {
            String rawLinter = text(n, "Linter");
            String finding = text(n, "Finding");
            String sev = text(n, "Severity");
            String code = text(n, "Code");
            String field = text(n, "Field");
            if (rawLinter == null || finding == null || sev == null) {
                problems.add("malformed finding object");
                continue;
            }
            String linter = EngineProtocol.toNeutral(rawLinter);
            if (EngineProtocol.isEngineSelf(rawLinter)) {
                Matcher pm = PROFILE_META.matcher(finding);
                if (first && sev.equals("meta") && pm.matches()) {
                    selected = pm.group(1);
                    version = pm.group(2);
                } else if (sev.equals("meta")) {
                    Matcher nu = NOT_USED.matcher(finding);
                    if (nu.matches()) {
                        notUsed.put(EngineProtocol.toNeutral(nu.group(1)), nu.group(2));
                    }
                } else if (sev.equals("fatal")) {
                    int colon = finding.indexOf(':');
                    String who = colon > 0 ? finding.substring(0, colon) : "";
                    if (!who.isEmpty() && !who.contains(" ")) {
                        String neutral = EngineProtocol.toNeutral(who);
                        failed.put(neutral, neutral + finding.substring(colon));
                    } else {
                        problems.add("lint engine request error: " + finding);
                    }
                } else {
                    problems.add("unexpected engine finding: " + sev + " " + finding);
                }
                first = false;
                continue;
            }
            first = false;
            if (sev.equals("meta")) {
                Matcher dm = DONE_META.matcher(finding);
                if (dm.matches()) {
                    doneVersion.put(linter, dm.group(1));
                }
                continue;
            }
            if (sev.equals("bug")) {
                failed.put(linter, linter + " reported a linter bug: " + finding);
            }
            findings.add(mapFinding(linter, finding, sev, code, field));
        }
        if (selected == null) {
            problems.add("lint engine did not report the selected profile");
        } else if (!selected.equals(req.engineProfile())) {
            problems.add("lint engine selected profile '" + selected + "' but '" + req.engineProfile() + "' was requested");
        }
        Map<String, EngineResult.LinterStatus> status = new TreeMap<>();
        Set<String> names = new java.util.TreeSet<>(doneVersion.keySet());
        names.addAll(notUsed.keySet());
        names.addAll(failed.keySet());
        names.addAll(req.requiredLinters());
        for (String l : names) {
            boolean required = req.requiredLinters().contains(l);
            boolean used = !notUsed.containsKey(l);
            boolean done = doneVersion.containsKey(l) && !failed.containsKey(l);
            String problem = notUsed.containsKey(l) ? "not used [" + notUsed.get(l) + "]"
                    : failed.containsKey(l) ? failed.get(l)
                    : !doneVersion.containsKey(l) ? "no completion marker (deadline exceeded or result truncated)" : null;
            status.put(l, new EngineResult.LinterStatus(l, doneVersion.get(l), used, done, required, problem));
            if (required && !done) {
                problems.add("required linter " + l + " did not complete: " + problem);
            }
        }
        // findings carry the linter version once known
        List<Finding> versioned = findings.stream().map(f -> new Finding(f.ruleId(), f.engine(),
                doneVersion.getOrDefault(f.engine().substring(NAME.length() + 1), null), f.engineFindingId(), f.severity(),
                f.blocking(), f.message(), f.field())).toList();
        return new EngineResult(NAME, version, req.engineProfile(), selected, problems.isEmpty(), problems, status, versioned, elapsed);
    }

    static Finding mapFinding(String linter, String finding, String sev, String code, String field) {
        Severity s;
        boolean blocking;
        switch (sev) {
            case "fatal" -> { s = Severity.FATAL; blocking = true; }
            case "error" -> { s = Severity.ERROR; blocking = true; }
            case "bug" -> { s = Severity.ERROR; blocking = false; }
            case "warning" -> { s = Severity.WARNING; blocking = false; }
            case "notice" -> { s = Severity.NOTICE; blocking = false; }
            default -> { s = Severity.INFO; blocking = false; }
        }
        String id = code != null && !code.isEmpty() ? code : finding;
        return new Finding("ENGINE:" + NAME + "/" + linter, NAME + "/" + linter, null, id, s, blocking, finding, field);
    }

    static String text(JsonNode n, String k) {
        JsonNode v = n.get(k);
        return v == null || v.isNull() ? null : v.asString();
    }

    static long ms(long start) {
        return (System.nanoTime() - start) / 1_000_000;
    }

    @Override
    public EngineHealth verify(Map<String, Set<String>> profileToRequired, Duration timeout) {
        try {
            JsonNode linters = get("/linters", timeout);
            JsonNode profiles = get("/profiles", timeout);
            Map<String, String> available = new TreeMap<>();
            for (JsonNode l : linters) {
                if (l.get("Instances").asInt() > 0) {
                    available.put(EngineProtocol.toNeutral(text(l, "Name")), text(l, "Version"));
                }
            }
            Map<String, Set<String>> served = new HashMap<>();
            for (JsonNode p : profiles) {
                Set<String> ls = new java.util.HashSet<>();
                if (p.get("Linters") != null) {
                    p.get("Linters").forEach(x -> ls.add(EngineProtocol.toNeutral(x.asString())));
                }
                served.put(text(p, "Name"), ls);
            }
            Map<String, List<String>> problems = new LinkedHashMap<>();
            for (var e : profileToRequired.entrySet()) {
                List<String> pr = new ArrayList<>();
                Set<String> s = served.get(e.getKey());
                if (s == null) {
                    pr.add("lint engine does not serve profile " + e.getKey());
                } else {
                    for (String req : e.getValue()) {
                        if (!s.contains(req)) {
                            pr.add("profile " + e.getKey() + " does not run required linter " + req);
                        }
                        if (!available.containsKey(req)) {
                            pr.add("required linter " + req + " has no running instances");
                        }
                    }
                }
                problems.put(e.getKey(), List.copyOf(pr));
            }
            // the engine's debug endpoints (buildinfo) are disabled in production; the version is taken from each lint response.
            String version = null;
            return new EngineHealth(NAME, true, version, available, problems, null);
        } catch (RuntimeException e) {
            LOG.warn("lint engine verification failed: {}", e.getClass().getSimpleName());
            return new EngineHealth(NAME, false, null, Map.of(), Map.of(), e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }

    private JsonNode get(String path, Duration timeout) {
        try {
            HttpResponse<byte[]> r = http.send(HttpRequest.newBuilder(base.resolve(path)).timeout(timeout).GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray());
            if (r.statusCode() != 200) {
                throw new IllegalStateException("HTTP " + r.statusCode() + " for " + path);
            }
            return JSON.readTree(r.body());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
