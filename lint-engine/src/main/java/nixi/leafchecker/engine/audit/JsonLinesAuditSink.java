package nixi.leafchecker.engine.audit;

import nixi.leafchecker.engine.Caller;
import nixi.leafchecker.engine.LintDecision;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/** Append-only JSON Lines audit file (one record per decision). */
public final class JsonLinesAuditSink implements AuditSink {
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private final Path file;

    public JsonLinesAuditSink(Path file) {
        this.file = file;
    }

    @Override
    public synchronized void record(Caller caller, LintDecision decision) {
        try {
            Files.writeString(file, JSON.writeValueAsString(AuditRecords.of(caller, decision)) + "\n", StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND, StandardOpenOption.WRITE);
        } catch (IOException e) {
            throw new IllegalStateException("audit write failed", e);
        }
    }
}
