package nixi.leafchecker.rules;

import nixi.leafchecker.rules.x509.Sct;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** RFC 6962 3.2/3.3 SCT wire format: parsing of untrusted SCT lists and the exact data a log signs. */
class SctTest {
    static Sct sct(int i, int extLen, int sigLen) {
        byte[] id = new byte[32];
        Arrays.fill(id, (byte) i);
        byte[] ext = new byte[extLen];
        Arrays.fill(ext, (byte) 0xEE);
        byte[] sig = new byte[sigLen];
        Arrays.fill(sig, (byte) (0x30 + i));
        return new Sct(0, id, 1_700_000_000_000L + i, ext, 4, 3, sig);
    }

    @Test
    void roundTrip() {
        List<Sct> in = List.of(sct(1, 0, 71), sct(2, 5, 72), sct(3, 0, 256));
        List<Sct> out = Sct.parseList(Sct.encodeList(in));
        assertThat(out).hasSize(3);
        for (int i = 0; i < 3; i++) {
            assertThat(out.get(i).logId()).isEqualTo(in.get(i).logId());
            assertThat(out.get(i).timestamp()).isEqualTo(in.get(i).timestamp());
            assertThat(out.get(i).extensions()).isEqualTo(in.get(i).extensions());
            assertThat(out.get(i).signature()).isEqualTo(in.get(i).signature());
            assertThat(out.get(i).hashAlgorithm()).isEqualTo(4);
            assertThat(out.get(i).signatureAlgorithm()).isEqualTo(3);
        }
    }

    @Test
    void everyTruncationIsRejectedCleanly() {
        byte[] good = Sct.encodeList(List.of(sct(1, 3, 70), sct(2, 0, 71)));
        for (int n = 0; n < good.length; n++) {
            byte[] cut = Arrays.copyOf(good, n);
            assertThatThrownBy(() -> Sct.parseList(cut)).as("length " + n).isInstanceOf(IllegalArgumentException.class);
        }
        // trailing byte after a well-formed list
        byte[] longer = Arrays.copyOf(good, good.length + 1);
        assertThatThrownBy(() -> Sct.parseList(longer)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void malformedFieldsAreRejected() {
        assertThatThrownBy(() -> Sct.parseList(new byte[]{0, 0})).hasMessageContaining("empty");
        // an SCT entry of length 0
        assertThatThrownBy(() -> Sct.parseList(new byte[]{0, 2, 0, 0})).hasMessageContaining("length invalid");
        // version 1 is not defined for v1 SCTs
        byte[] v1 = Sct.encodeList(List.of(new Sct(1, new byte[32], 0, new byte[0], 4, 3, new byte[8])));
        assertThatThrownBy(() -> Sct.parseList(v1)).hasMessageContaining("version");
        // signature length field larger than the remaining bytes
        byte[] one = sct(1, 0, 8).encode();
        ByteBuffer.wrap(one).putShort(one.length - 10, (short) 9);
        ByteBuffer list = ByteBuffer.allocate(4 + one.length).putShort((short) (2 + one.length)).putShort((short) one.length).put(one);
        assertThatThrownBy(() -> Sct.parseList(list.array())).isInstanceOf(IllegalArgumentException.class);
        // extensions length running past the entry
        byte[] two = sct(1, 0, 8).encode();
        ByteBuffer.wrap(two).putShort(41, (short) 0x7FFF);
        ByteBuffer list2 = ByteBuffer.allocate(4 + two.length).putShort((short) (2 + two.length)).putShort((short) two.length).put(two);
        assertThatThrownBy(() -> Sct.parseList(list2.array())).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void precertSignedDataLayout() {
        byte[] hash = new byte[32];
        Arrays.fill(hash, (byte) 0xAA);
        byte[] tbs = {0x30, 0x01, 0x00};
        byte[] d = Sct.precertSignedData(0x0102030405060708L, hash, tbs, new byte[]{0x7F});
        // sct_version(0) | signature_type certificate_timestamp(0) | timestamp | entry_type precert_entry(1) |
        // issuer_key_hash | uint24 length + TBSCertificate | uint16 length + extensions
        String expected = "00" + "00" + "0102030405060708" + "0001" + "aa".repeat(32) + "000003" + "300100" + "0001" + "7f";
        assertThat(HexFormat.of().formatHex(d)).isEqualTo(expected);
        assertThatThrownBy(() -> Sct.precertSignedData(0, new byte[20], tbs, new byte[0])).hasMessageContaining("32 bytes");
        assertThatThrownBy(() -> Sct.precertSignedData(0, hash, new byte[1 << 24], new byte[0])).hasMessageContaining("too large");
    }
}
