package nixi.leafchecker.rules;

import java.security.PublicKey;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Trusted CT log list (Chrome log_list v3 schema), pinned in the policy snapshot. Each log carries its operator,
 * state (qualified, usable, readonly, retired, pending, rejected) with the state timestamp, and optional temporal
 * interval for the certificates it accepts.
 */
public record CtLogList(String source, String version, Instant listTimestamp, List<Log> logs) {
    public record Log(byte[] logId, PublicKey key, String description, String operator, String state, Instant stateSince,
                      Instant temporalStart, Instant temporalEnd) {
        public String logIdHex() {
            return HexFormat.of().formatHex(logId);
        }
    }

    public CtLogList {
        logs = List.copyOf(logs);
    }

    public Optional<Log> find(byte[] logId) {
        String h = HexFormat.of().formatHex(logId);
        return Optional.ofNullable(index().get(h));
    }

    private Map<String, Log> index() {
        return logs.stream().collect(Collectors.toMap(Log::logIdHex, Function.identity(), (a, b) -> a));
    }
}
