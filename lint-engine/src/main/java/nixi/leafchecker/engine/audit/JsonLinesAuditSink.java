package nixi.leafchecker.engine.audit;

import nixi.leafchecker.engine.Caller;
import nixi.leafchecker.engine.LintDecision;
import nixi.leafchecker.model.Hashes;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;

/**
 * Append-only, tamper-evident JSON Lines audit file: one record per decision, written with a synchronous data flush
 * (DSYNC) before the decision is returned. Each record carries {@code seq} and {@code prevHash}, the SHA-256 of the
 * previous line's bytes ({@code "0"*64} for the first record), so deleting, inserting, reordering or editing a record
 * breaks the chain ({@link #verify}). On start-up the chain is continued from the last record; a file whose last line
 * is incomplete or not a chained record is refused, so the service does not start on a damaged log.
 *
 * <p>The chain makes tampering detectable, not impossible: ship the file to write-once storage or a SIEM as well.</p>
 */
public final class JsonLinesAuditSink implements AuditSink {
    public static final String GENESIS = "0".repeat(64);
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private final Path file;
    private long seq;
    private String prevHash;

    public JsonLinesAuditSink(Path file) {
        this.file = file;
        String[] tail = readTail(file);
        this.seq = Long.parseLong(tail[0]);
        this.prevHash = tail[1];
    }

    /** {next seq, prevHash} to continue the chain of an existing file. */
    static String[] readTail(Path file) {
        try {
            if (!Files.exists(file) || Files.size(file) == 0) {
                return new String[]{"1", GENESIS};
            }
            byte[] last = lastLine(file);
            JsonNode n;
            try {
                n = JSON.readTree(new String(last, StandardCharsets.UTF_8));
            } catch (RuntimeException e) {
                throw new IllegalStateException("audit file " + file + " ends with an unreadable record; move it aside and investigate");
            }
            if (!n.has("seq") || !n.has("prevHash")) {
                throw new IllegalStateException("audit file " + file + " is not a hash-chained audit log (written by an older version?); "
                        + "archive it and start a new file");
            }
            return new String[]{Long.toString(n.get("seq").asLong() + 1), Hashes.sha256Hex(last)};
        } catch (IOException e) {
            throw new IllegalStateException("cannot read audit file " + file, e);
        }
    }

    /** The last complete line, without its newline; refuses a file that does not end with a newline (torn write). */
    private static byte[] lastLine(Path file) throws IOException {
        try (RandomAccessFile raf = new RandomAccessFile(file.toFile(), "r")) {
            long len = raf.length();
            raf.seek(len - 1);
            if (raf.read() != '\n') {
                throw new IllegalStateException("audit file " + file + " ends with an incomplete record (crash during a write?); "
                        + "move it aside, verify it with 'leaf-checker audit-verify', and start a new file");
            }
            long pos = len - 2;
            while (pos >= 0) {
                raf.seek(pos);
                if (raf.read() == '\n') {
                    break;
                }
                pos--;
            }
            byte[] b = new byte[(int) (len - 1 - (pos + 1))];
            raf.seek(pos + 1);
            raf.readFully(b);
            return b;
        }
    }

    @Override
    public void record(Caller caller, LintDecision decision) {
        append(AuditRecords.of(caller, decision));
    }

    /** Appends one chained record with these fields (seq and prevHash are added). */
    synchronized void append(java.util.Map<String, Object> fields) {
        ObjectNode rec = JSON.createObjectNode();
        rec.put("seq", seq);
        rec.put("prevHash", prevHash);
        rec.setAll((ObjectNode) JSON.valueToTree(fields));
        byte[] line = JSON.writeValueAsBytes(rec);
        ByteBuffer buf = ByteBuffer.allocate(line.length + 1).put(line).put((byte) '\n').flip();
        try (FileChannel ch = FileChannel.open(file, StandardOpenOption.CREATE, StandardOpenOption.APPEND, StandardOpenOption.WRITE,
                StandardOpenOption.DSYNC)) {
            while (buf.hasRemaining()) {
                ch.write(buf);
            }
        } catch (IOException e) {
            throw new IllegalStateException("audit write failed", e);
        }
        seq++;
        prevHash = Hashes.sha256Hex(line);
    }

    /** Result of {@link #verify}: number of records and every problem found (empty = intact). */
    public record Verification(long records, List<String> problems) {
        public boolean intact() {
            return problems.isEmpty();
        }
    }

    /** Checks the whole chain of an audit file. */
    public static Verification verify(Path file) throws IOException {
        List<String> problems = new ArrayList<>();
        byte[] all = Files.readAllBytes(file);
        if (all.length > 0 && all[all.length - 1] != '\n') {
            problems.add("file ends with an incomplete record");
        }
        String prev = GENESIS;
        long expected = -1;
        long count = 0;
        int start = 0;
        for (int i = 0; i < all.length; i++) {
            if (all[i] != '\n') {
                continue;
            }
            byte[] line = java.util.Arrays.copyOfRange(all, start, i);
            start = i + 1;
            count++;
            JsonNode n;
            try {
                n = JSON.readTree(new String(line, StandardCharsets.UTF_8));
            } catch (RuntimeException e) {
                problems.add("line " + count + ": not JSON");
                prev = Hashes.sha256Hex(line);
                continue;
            }
            long s = n.path("seq").asLong(-1);
            if (expected < 0) {
                expected = s; // a verified archive may start mid-chain only if its first prevHash is GENESIS
            }
            if (s != expected) {
                problems.add("line " + count + ": seq " + s + ", expected " + expected + " (record missing or inserted)");
            }
            if (!prev.equals(n.path("prevHash").asString(""))) {
                problems.add("line " + count + " (seq " + s + "): prevHash does not match the previous record (edited, deleted or reordered)");
            }
            prev = Hashes.sha256Hex(line);
            expected = s + 1;
        }
        return new Verification(count, problems);
    }
}
