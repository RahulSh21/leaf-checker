package nixi.leafchecker.engine.policy;

import nixi.leafchecker.model.Hashes;
import nixi.leafchecker.rules.CtLogList;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * Loads a CT log list in the Chrome {@code log_list.json} v3 schema (operators[].logs[] and operators[].tiled_logs[]).
 * Each log's {@code log_id} must equal SHA-256 of its {@code key} (RFC 6962 3.2), otherwise loading fails.
 */
public final class CtLogListLoader {
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final List<String> STATES = List.of("pending", "qualified", "usable", "readonly", "retired", "rejected");

    private CtLogListLoader() {}

    public static CtLogList load(Path policyDir, String rel, Map<String, String> fileHashes) throws PolicyException {
        Path p = policyDir.resolve(rel).normalize();
        if (!p.startsWith(policyDir.normalize())) {
            throw new PolicyException("CT log list path escapes the policy directory: " + rel);
        }
        try {
            byte[] bytes = Files.readAllBytes(p);
            fileHashes.put(rel, Hashes.sha256Hex(bytes));
            return parse(JSON.readTree(bytes), rel);
        } catch (java.io.IOException | RuntimeException e) {
            throw new PolicyException("cannot load CT log list " + rel + ": " + e.getMessage(), e);
        }
    }

    public static CtLogList parse(JsonNode root, String source) throws PolicyException {
        List<CtLogList.Log> logs = new ArrayList<>();
        for (JsonNode op : root.get("operators")) {
            String operator = op.get("name").asString();
            for (String group : List.of("logs", "tiled_logs")) {
                if (op.get(group) == null) {
                    continue;
                }
                for (JsonNode l : op.get(group)) {
                    byte[] id = Base64.getDecoder().decode(l.get("log_id").asString());
                    byte[] keyDer = Base64.getDecoder().decode(l.get("key").asString());
                    if (!Arrays.equals(id, java.util.HexFormat.of().parseHex(Hashes.sha256Hex(keyDer)))) {
                        throw new PolicyException("CT log " + l.get("description").asString() + ": log_id is not SHA-256 of its key");
                    }
                    String state = null;
                    Instant since = null;
                    if (l.get("state") != null) {
                        for (String s : STATES) {
                            JsonNode st = l.get("state").get(s);
                            if (st != null) {
                                state = s;
                                since = st.get("timestamp") == null ? null : Instant.parse(st.get("timestamp").asString());
                            }
                        }
                    }
                    if (state == null) {
                        throw new PolicyException("CT log " + l.get("description").asString() + " has no recognised state");
                    }
                    Instant start = null;
                    Instant end = null;
                    JsonNode ti = l.get("temporal_interval");
                    if (ti != null) {
                        start = Instant.parse(ti.get("start_inclusive").asString());
                        end = Instant.parse(ti.get("end_exclusive").asString());
                    }
                    logs.add(new CtLogList.Log(id, publicKey(keyDer), l.get("description").asString(), operator, state, since, start, end));
                }
            }
        }
        String version = root.get("version") == null ? "unknown" : root.get("version").asString();
        Instant ts = root.get("log_list_timestamp") == null ? null : Instant.parse(root.get("log_list_timestamp").asString());
        return new CtLogList(source, version, ts, logs);
    }

    static PublicKey publicKey(byte[] spki) throws PolicyException {
        for (String alg : new String[]{"EC", "RSA"}) {
            try {
                return KeyFactory.getInstance(alg).generatePublic(new X509EncodedKeySpec(spki));
            } catch (Exception ignored) {
                // try next
            }
        }
        throw new PolicyException("unsupported CT log key");
    }
}
