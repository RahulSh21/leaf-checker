package nixi.leafchecker.model;

import com.code_intelligence.jazzer.junit.FuzzTest;

/**
 * Coverage-guided fuzzing of the strict DER decoder with Jazzer. Without JAZZER_FUZZ=1 it replays the seed corpus
 * (regression mode, part of every build); with JAZZER_FUZZ=1 it fuzzes for maxDuration. Invariant: every input either
 * decodes or fails with ArtifactParseException; nothing else (no RuntimeException, OOM or hang).
 */
class ArtifactDecoderFuzzTest {
    static final ArtifactDecoder DECODER = new ArtifactDecoder(64 * 1024, 1024 * 1024);

    @FuzzTest(maxDuration = "60s")
    void decodeNeverFailsUnexpectedly(byte[] data) {
        if (data.length < 1) {
            return;
        }
        ArtifactType type = ArtifactType.values()[(data[0] & 0xff) % ArtifactType.values().length];
        Form form = (data[0] & 0x10) != 0 ? Form.TBS : Form.SIGNED;
        Encoding enc = Encoding.values()[((data[0] & 0xff) >> 5) % Encoding.values().length];
        byte[] body = java.util.Arrays.copyOfRange(data, 1, data.length);
        try {
            DECODER.decode(new ArtifactInput(type, form, enc, body));
        } catch (ArtifactParseException expected) {
            // rejected input: fine
        }
    }
}
