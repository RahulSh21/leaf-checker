package nixi.leafchecker.model;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Uses OpenSSL-generated certificates (fixtures/independent) so parsing is checked against an independent encoder. */
class ArtifactDecoderTest {
    static final ArtifactDecoder D = new ArtifactDecoder(64 * 1024);

    static Path fixtures() {
        Path p = Path.of("").toAbsolutePath();
        while (!Files.isDirectory(p.resolve("fixtures/independent"))) {
            p = p.getParent();
        }
        return p.resolve("fixtures/independent");
    }

    static byte[] der(String name) throws Exception {
        return Files.readAllBytes(fixtures().resolve(name + ".der"));
    }

    static ParsedArtifact decode(ArtifactType t, Form f, Encoding e, byte[] b) throws ArtifactParseException {
        return D.decode(new ArtifactInput(t, f, e, b));
    }

    static ArtifactParseException.Code code(ArtifactType t, Form f, Encoding e, byte[] b) {
        try {
            decode(t, f, e, b);
            return null;
        } catch (ArtifactParseException ex) {
            return ex.code();
        }
    }

    @Test
    void parsesOpensslCertificateInAllEncodings() throws Exception {
        byte[] d = der("valid-90d");
        ParsedCertificate c = (ParsedCertificate) decode(ArtifactType.CERTIFICATE, Form.SIGNED, Encoding.DER, d);
        assertThat(c.version()).isEqualTo(2);
        assertThat(c.extensions()).isNotEmpty();
        assertThat(c.isPrecertificate()).isFalse();
        byte[] pem = Files.readAllBytes(fixtures().resolve("valid-90d.pem"));
        ParsedArtifact p = decode(ArtifactType.CERTIFICATE, Form.SIGNED, Encoding.PEM, pem);
        assertThat(p.der()).isEqualTo(d);
        assertThat(p.originalBytes()).isEqualTo(pem); // original submitted bytes preserved exactly
        byte[] b64 = Base64.getMimeEncoder().encode(d);
        assertThat(decode(ArtifactType.CERTIFICATE, Form.SIGNED, Encoding.BASE64_DER, b64).sha256()).isEqualTo(Hashes.sha256Hex(d));
    }

    @Test
    void tbsAndSignedFormsAreDistinguished() throws Exception {
        byte[] d = der("valid-90d");
        ParsedCertificate signed = (ParsedCertificate) decode(ArtifactType.CERTIFICATE, Form.SIGNED, Encoding.DER, d);
        ParsedCertificate tbs = (ParsedCertificate) decode(ArtifactType.CERTIFICATE, Form.TBS, Encoding.DER, signed.tbsDer());
        assertThat(tbs.tbsDer()).isEqualTo(signed.tbsDer());
        assertThat(code(ArtifactType.CERTIFICATE, Form.TBS, Encoding.DER, d)).isEqualTo(ArtifactParseException.Code.TYPE_MISMATCH);
        assertThat(code(ArtifactType.CERTIFICATE, Form.SIGNED, Encoding.DER, signed.tbsDer())).isNotNull();
    }

    @Test
    void rejectsNonDerEncodings() throws Exception {
        byte[] d = der("valid-90d");
        // long-form length for the outer SEQUENCE (valid BER, invalid DER)
        int lenBytes = d[1] & 0x7f;
        int len = (int) new java.math.BigInteger(1, Arrays.copyOfRange(d, 2, 2 + lenBytes)).longValue();
        byte[] ber = new byte[6 + len];
        ber[0] = 0x30;
        ber[1] = (byte) 0x84;
        ber[2] = 0;
        ber[3] = 0;
        ber[4] = (byte) (len >> 8);
        ber[5] = (byte) len;
        System.arraycopy(d, 2 + lenBytes, ber, 6, len);
        assertThat(code(ArtifactType.CERTIFICATE, Form.SIGNED, Encoding.DER, ber)).isEqualTo(ArtifactParseException.Code.NOT_DER);
        // indefinite length
        byte[] indef = new byte[4 + len];
        indef[0] = 0x30;
        indef[1] = (byte) 0x80;
        System.arraycopy(d, 2 + lenBytes, indef, 2, len);
        assertThat(code(ArtifactType.CERTIFICATE, Form.SIGNED, Encoding.DER, indef)).isIn(ArtifactParseException.Code.NOT_DER, ArtifactParseException.Code.STRUCTURE);
    }

    @Test
    void rejectsTrailingData() throws Exception {
        byte[] d = der("valid-90d");
        byte[] t = Arrays.copyOf(d, d.length + 2);
        assertThat(code(ArtifactType.CERTIFICATE, Form.SIGNED, Encoding.DER, t)).isIn(ArtifactParseException.Code.TRAILING_DATA, ArtifactParseException.Code.STRUCTURE);
    }

    @Test
    void rejectsTruncatedAndGarbage() throws Exception {
        byte[] d = der("valid-90d");
        assertThat(code(ArtifactType.CERTIFICATE, Form.SIGNED, Encoding.DER, Arrays.copyOf(d, d.length - 10))).isEqualTo(ArtifactParseException.Code.STRUCTURE);
        assertThat(code(ArtifactType.CERTIFICATE, Form.SIGNED, Encoding.DER, "hello".getBytes())).isEqualTo(ArtifactParseException.Code.STRUCTURE);
        assertThat(code(ArtifactType.CERTIFICATE, Form.SIGNED, Encoding.DER, new byte[0])).isEqualTo(ArtifactParseException.Code.EMPTY);
        assertThat(code(ArtifactType.CRL, Form.SIGNED, Encoding.DER, d)).isEqualTo(ArtifactParseException.Code.STRUCTURE);
        assertThat(code(ArtifactType.OCSP_RESPONSE, Form.SIGNED, Encoding.DER, d)).isEqualTo(ArtifactParseException.Code.STRUCTURE);
    }

    @Test
    void transportEncodingErrors() throws Exception {
        assertThat(code(ArtifactType.CERTIFICATE, Form.SIGNED, Encoding.BASE64_DER, "!!!notbase64".getBytes())).isEqualTo(ArtifactParseException.Code.BAD_TRANSPORT_ENCODING);
        assertThat(code(ArtifactType.CERTIFICATE, Form.SIGNED, Encoding.PEM, "no pem here".getBytes())).isEqualTo(ArtifactParseException.Code.BAD_TRANSPORT_ENCODING);
        String pem = Files.readString(fixtures().resolve("valid-90d.pem"));
        assertThat(code(ArtifactType.CERTIFICATE, Form.SIGNED, Encoding.PEM, (pem + pem).getBytes(StandardCharsets.US_ASCII))).isEqualTo(ArtifactParseException.Code.BAD_TRANSPORT_ENCODING);
    }

    @Test
    void sizeLimit() throws Exception {
        ArtifactDecoder small = new ArtifactDecoder(100);
        assertThatThrownBy(() -> small.decode(new ArtifactInput(ArtifactType.CERTIFICATE, Form.SIGNED, Encoding.DER, der("valid-90d"))))
                .isInstanceOf(ArtifactParseException.class).extracting(e -> ((ArtifactParseException) e).code()).isEqualTo(ArtifactParseException.Code.TOO_LARGE);
    }

    @Test
    void timeTextIsTakenFromRawContent() throws Exception {
        ParsedCertificate c = (ParsedCertificate) decode(ArtifactType.CERTIFICATE, Form.SIGNED, Encoding.DER, der("valid-90d"));
        assertThat(c.notBefore().text()).matches("\\d{12}Z");
        assertThat(c.notBefore().utcTime()).isTrue();
    }

    @Test
    void inputBytesAreDefensivelyCopied() throws Exception {
        byte[] d = der("valid-90d");
        ArtifactInput in = new ArtifactInput(ArtifactType.CERTIFICATE, Form.SIGNED, Encoding.DER, d);
        d[10] ^= 0x01;
        assertThat(D.decode(in).der()).isEqualTo(der("valid-90d"));
    }
}
