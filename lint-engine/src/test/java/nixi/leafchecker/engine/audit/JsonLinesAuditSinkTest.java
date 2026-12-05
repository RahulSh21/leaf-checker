package nixi.leafchecker.engine.audit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The hash-chained audit file: continuation across restarts, and detection of every kind of tampering. */
class JsonLinesAuditSinkTest {
    @TempDir
    Path dir;

    Path write(int n) {
        Path f = dir.resolve("audit.jsonl");
        JsonLinesAuditSink s = new JsonLinesAuditSink(f);
        for (int i = 0; i < n; i++) {
            s.append(Map.of("decisionId", "d-" + i, "verdict", "PASS"));
        }
        return f;
    }

    List<String> lines(Path f) throws Exception {
        return new ArrayList<>(Files.readAllLines(f, StandardCharsets.UTF_8));
    }

    void rewrite(Path f, List<String> l) throws Exception {
        Files.writeString(f, String.join("\n", l) + "\n", StandardCharsets.UTF_8);
    }

    @Test
    void chainIsIntactAndContinuesAfterRestart() throws Exception {
        Path f = write(3);
        new JsonLinesAuditSink(f).append(Map.of("decisionId", "after-restart"));   // a new process continues the chain
        var v = JsonLinesAuditSink.verify(f);
        assertThat(v.intact()).as(v.problems().toString()).isTrue();
        assertThat(v.records()).isEqualTo(4);
        assertThat(lines(f).getFirst()).contains("\"seq\":1", "\"prevHash\":\"" + JsonLinesAuditSink.GENESIS + "\"");
        assertThat(lines(f).get(3)).contains("\"seq\":4", "after-restart");
    }

    @Test
    void editingDeletingInsertingAndReorderingAreDetected() throws Exception {
        Path f = write(5);
        List<String> orig = lines(f);

        List<String> edited = new ArrayList<>(orig);
        edited.set(1, edited.get(1).replace("PASS", "FAIL"));
        rewrite(f, edited);
        assertThat(JsonLinesAuditSink.verify(f).problems()).anyMatch(p -> p.contains("line 3") && p.contains("prevHash"));

        List<String> deleted = new ArrayList<>(orig);
        deleted.remove(2);
        rewrite(f, deleted);
        assertThat(JsonLinesAuditSink.verify(f).problems()).anyMatch(p -> p.contains("missing or inserted"));

        List<String> swapped = new ArrayList<>(orig);
        swapped.set(1, orig.get(2));
        swapped.set(2, orig.get(1));
        rewrite(f, swapped);
        assertThat(JsonLinesAuditSink.verify(f).intact()).isFalse();

        List<String> truncatedHead = new ArrayList<>(orig.subList(1, orig.size()));
        rewrite(f, truncatedHead);
        assertThat(JsonLinesAuditSink.verify(f).problems()).anyMatch(p -> p.contains("line 1") && p.contains("prevHash"));
    }

    @Test
    void damagedTailIsRefusedAtStartUp() throws Exception {
        Path f = write(2);
        Files.writeString(f, "{\"seq\":3,\"prevHash\":\"x", java.nio.file.StandardOpenOption.APPEND);   // torn write
        assertThatThrownBy(() -> new JsonLinesAuditSink(f)).hasMessageContaining("incomplete record");
        assertThat(JsonLinesAuditSink.verify(f).problems()).contains("file ends with an incomplete record");

        Path old = dir.resolve("old.jsonl");
        Files.writeString(old, "{\"decisionId\":\"legacy\"}\n");
        assertThatThrownBy(() -> new JsonLinesAuditSink(old)).hasMessageContaining("not a hash-chained audit log");
    }
}
