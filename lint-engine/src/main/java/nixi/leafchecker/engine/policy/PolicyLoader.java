package nixi.leafchecker.engine.policy;

import nixi.leafchecker.linking.IssuerBundle;
import nixi.leafchecker.model.ArtifactDecoder;
import nixi.leafchecker.model.ArtifactInput;
import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Encoding;
import nixi.leafchecker.model.Form;
import nixi.leafchecker.model.Hashes;
import nixi.leafchecker.model.ParsedCertificate;
import nixi.leafchecker.rules.Rule;
import nixi.leafchecker.rules.RuleRegistry;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Loads and validates a policy directory:
 * <pre>
 * manifest.json            {"policyVersion": "...", "profiles": ["profiles/x.json"], "overlays": [...], "bundles": ["bundles/demo"]}
 * profiles/*.json          {@link Profile}
 * overlays/*.json          {@link Overlay}
 * bundles/&lt;id&gt;/bundle.json  issuer bundle manifest pinning each certificate file by SHA-256
 * </pre>
 * Validation is all-or-nothing; a snapshot is returned only when every reference resolves.
 */
public final class PolicyLoader {
    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .build();
    private static final Set<String> KNOWN_ENGINES = Set.of("external-engine");

    private final RuleRegistry rules;
    private final Clock clock;

    public PolicyLoader(RuleRegistry rules, Clock clock) {
        this.rules = rules;
        this.clock = clock;
    }

    public PolicySnapshot load(Path dir) throws PolicyException {
        try {
            Map<String, String> fileHashes = new TreeMap<>();
            JsonNode manifest = readTree(dir, "manifest.json", fileHashes);
            String version = manifest.get("policyVersion").asString();
            Map<String, IssuerBundle> bundles = new LinkedHashMap<>();
            for (JsonNode b : manifest.get("bundles")) {
                IssuerBundle bundle = loadBundle(dir, b.asString(), fileHashes);
                if (bundles.put(bundle.id(), bundle) != null) {
                    throw new PolicyException("duplicate bundle " + bundle.id());
                }
            }
            Map<String, Overlay> overlays = new LinkedHashMap<>();
            for (JsonNode o : manifest.get("overlays")) {
                Overlay ov = read(dir, o.asString(), Overlay.class, fileHashes);
                if (overlays.put(ov.id(), ov) != null) {
                    throw new PolicyException("duplicate overlay " + ov.id());
                }
                for (Overlay.Binding bd : ov.bindings()) {
                    if (rules.get(bd.rule()).isEmpty()) {
                        throw new PolicyException("overlay " + ov.id() + " binds unknown rule " + bd.rule());
                    }
                    if (bd.severity() == null) {
                        throw new PolicyException("overlay " + ov.id() + " binding " + bd.rule() + " lacks severity");
                    }
                }
            }
            Map<String, Profile> profiles = new LinkedHashMap<>();
            for (JsonNode p : manifest.get("profiles")) {
                Profile pr = read(dir, p.asString(), Profile.class, fileHashes);
                validateProfile(pr, overlays, bundles);
                if (profiles.put(pr.id(), pr) != null) {
                    throw new PolicyException("duplicate profile " + pr.id());
                }
            }
            StringBuilder all = new StringBuilder();
            fileHashes.forEach((k, v) -> all.append(k).append('\0').append(v).append('\n'));
            String sha = Hashes.sha256Hex(all.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            nixi.leafchecker.rules.CtLogList ct = null;
            if (manifest.has("ctLogList") && !manifest.get("ctLogList").isNull()) {
                ct = CtLogListLoader.load(dir, manifest.get("ctLogList").asString(), fileHashes);
            }
            StringBuilder all2 = new StringBuilder();
            fileHashes.forEach((k, v) -> all2.append(k).append('\0').append(v).append('\n'));
            sha = Hashes.sha256Hex(all2.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return new PolicySnapshot(version, sha, clock.instant(), profiles, overlays, bundles, rules, ct);
        } catch (IOException | RuntimeException e) {
            throw new PolicyException("cannot load policy from " + dir + ": " + e.getMessage(), e);
        }
    }

    private void validateProfile(Profile p, Map<String, Overlay> overlays, Map<String, IssuerBundle> bundles) throws PolicyException {
        if (p.id() == null || p.revision() == null || p.family() == null || p.trustProgram() == null
                || p.authorization() == null || p.implementation() == null || p.artifactTypes() == null || p.phases() == null) {
            throw new PolicyException("profile " + p.id() + " is missing required fields");
        }
        for (String oid : p.overlays()) {
            Overlay o = overlays.get(oid);
            if (o == null) {
                throw new PolicyException("profile " + p.id() + " references unknown overlay " + oid);
            }
            if (!o.appliesToTrustPrograms().contains(p.trustProgram())) {
                throw new PolicyException("overlay " + oid + " does not apply to trust program " + p.trustProgram() + " (profile " + p.id() + ")");
            }
            for (Overlay.Binding b : o.bindings()) {
                Rule r = rules.get(b.rule()).orElseThrow();
                if (!r.descriptor().profileScope().contains("*") && !r.descriptor().profileScope().contains(p.family())) {
                    throw new PolicyException("rule " + r.id() + " (scope " + r.descriptor().profileScope() + ") cannot bind to family " + p.family());
                }
                if (r.descriptor().artifactTypes().stream().noneMatch(p.artifactTypes()::contains)) {
                    throw new PolicyException("rule " + r.id() + " in overlay " + oid + " does not examine any artifact type of profile " + p.id());
                }
            }
        }
        if (p.issuerBundle() != null) {
            IssuerBundle b = bundles.get(p.issuerBundle().id());
            if (b == null) {
                throw new PolicyException("profile " + p.id() + " references unknown bundle " + p.issuerBundle().id());
            }
            if (!b.digest().equals(p.issuerBundle().digest())) {
                throw new PolicyException("profile " + p.id() + " pins bundle digest " + p.issuerBundle().digest()
                        + " but bundle " + b.ref() + " has digest " + b.digest());
            }
        } else if (!"SELF_SIGNED".equals(p.issuerResolution()) && !"UNCONFIGURED".equals(p.issuerResolution())) {
            throw new PolicyException("profile " + p.id() + " has no issuer bundle (use issuerResolution UNCONFIGURED when issuer evidence is missing)");
        }
        if ("UNCONFIGURED".equals(p.issuerResolution()) && p.activation() == Profile.Activation.PRODUCTION) {
            throw new PolicyException("profile " + p.id() + " cannot be production-active without an approved issuer bundle");
        }
        for (Profile.EngineBinding e : p.engines()) {
            if (!KNOWN_ENGINES.contains(e.engine())) {
                throw new PolicyException("profile " + p.id() + " references unknown engine " + e.engine());
            }
            if (e.requiredLinters().isEmpty()) {
                throw new PolicyException("profile " + p.id() + " engine binding must name required linters");
            }
        }
        if (p.activation() == Profile.Activation.PRODUCTION && p.engines().isEmpty()) {
            throw new PolicyException("profile " + p.id() + " cannot be production-active without a verified upstream engine binding");
        }
    }

    private IssuerBundle loadBundle(Path policyDir, String rel, Map<String, String> fileHashes) throws IOException, PolicyException {
        Path dir = policyDir.resolve(rel).normalize();
        if (!dir.startsWith(policyDir.normalize())) {
            throw new PolicyException("bundle path escapes policy directory: " + rel);
        }
        byte[] manifestBytes = Files.readAllBytes(dir.resolve("bundle.json"));
        fileHashes.put(rel + "/bundle.json", Hashes.sha256Hex(manifestBytes));
        JsonNode m = JSON.readTree(manifestBytes);
        String id = m.get("id").asString();
        String version = m.get("version").asString();
        boolean synthetic = m.get("synthetic").asBoolean();
        CertificateFactory cf;
        try {
            cf = CertificateFactory.getInstance("X.509");
        } catch (java.security.cert.CertificateException e) {
            throw new IllegalStateException(e);
        }
        ArtifactDecoder decoder = new ArtifactDecoder(64 * 1024);
        List<IssuerBundle.Entry> entries = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (JsonNode c : m.get("certificates")) {
            String file = c.get("file").asString();
            Path f = dir.resolve(file).normalize();
            if (!f.startsWith(dir)) {
                throw new PolicyException("certificate path escapes bundle: " + file);
            }
            byte[] der = Files.readAllBytes(f);
            String actual = Hashes.sha256Hex(der);
            String pinned = c.get("sha256").asString();
            if (!actual.equals(pinned)) {
                throw new PolicyException("bundle " + id + ": " + file + " sha256 " + actual + " does not match pinned " + pinned);
            }
            if (!seen.add(actual)) {
                throw new PolicyException("bundle " + id + ": duplicate certificate " + file);
            }
            X509Certificate x;
            ParsedCertificate parsed;
            try {
                x = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der));
                parsed = (ParsedCertificate) decoder.decode(new ArtifactInput(ArtifactType.CERTIFICATE, Form.SIGNED, Encoding.DER, der));
            } catch (Exception e) {
                throw new PolicyException("bundle " + id + ": " + file + " is not a valid DER certificate", e);
            }
            Set<String> profiles = new HashSet<>();
            if (c.get("authorizedProfiles") != null) {
                c.get("authorizedProfiles").forEach(p -> profiles.add(p.asString()));
            }
            entries.add(new IssuerBundle.Entry(c.get("name").asString(), actual, IssuerBundle.Role.valueOf(c.get("role").asString()),
                    x, parsed, Set.copyOf(profiles), instant(c, "issuanceNotBefore"), instant(c, "issuanceNotAfter")));
        }
        return new IssuerBundle(id, version, Hashes.sha256Hex(manifestBytes), synthetic, entries);
    }

    private static Instant instant(JsonNode n, String k) {
        JsonNode v = n.get(k);
        return v == null || v.isNull() ? null : Instant.parse(v.asString());
    }

    private static JsonNode readTree(Path dir, String rel, Map<String, String> hashes) throws IOException {
        byte[] b = Files.readAllBytes(dir.resolve(rel));
        hashes.put(rel, Hashes.sha256Hex(b));
        return JSON.readTree(b);
    }

    private static <T> T read(Path dir, String rel, Class<T> type, Map<String, String> hashes) throws IOException {
        Path p = dir.resolve(rel).normalize();
        if (!p.startsWith(dir.normalize())) {
            throw new IOException("path escapes policy directory: " + rel);
        }
        byte[] b = Files.readAllBytes(p);
        hashes.put(rel, Hashes.sha256Hex(b));
        return JSON.readValue(b, type);
    }
}
