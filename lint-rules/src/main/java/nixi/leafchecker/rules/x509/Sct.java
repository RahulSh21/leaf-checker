package nixi.leafchecker.rules.x509;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

/**
 * One SignedCertificateTimestamp (RFC 6962 3.2), as carried in a TLS-encoded SignedCertificateTimestampList (3.3).
 *
 * @param hashAlgorithm      TLS HashAlgorithm (4 = sha256)
 * @param signatureAlgorithm TLS SignatureAlgorithm (1 = rsa, 3 = ecdsa)
 */
public record Sct(int version, byte[] logId, long timestamp, byte[] extensions, int hashAlgorithm, int signatureAlgorithm, byte[] signature) {

    /** Parses a SignedCertificateTimestampList; throws IllegalArgumentException when malformed. */
    public static List<Sct> parseList(byte[] tls) {
        ByteBuffer b = ByteBuffer.wrap(tls);
        if (b.remaining() < 2) {
            throw new IllegalArgumentException("SCT list too short");
        }
        int total = b.getShort() & 0xffff;
        if (total != b.remaining() || total == 0) {
            throw new IllegalArgumentException("SCT list length mismatch or empty");
        }
        List<Sct> out = new ArrayList<>();
        while (b.hasRemaining()) {
            if (b.remaining() < 2) {
                throw new IllegalArgumentException("truncated SCT length");
            }
            int len = b.getShort() & 0xffff;
            if (len == 0 || len > b.remaining()) {
                throw new IllegalArgumentException("SCT length invalid");
            }
            ByteBuffer s = b.slice(b.position(), len);
            b.position(b.position() + len);
            out.add(parse(s));
        }
        return List.copyOf(out);
    }

    static Sct parse(ByteBuffer s) {
        try {
            int version = s.get() & 0xff;
            if (version != 0) {
                throw new IllegalArgumentException("unsupported SCT version " + version);
            }
            byte[] id = new byte[32];
            s.get(id);
            long ts = s.getLong();
            int extLen = s.getShort() & 0xffff;
            byte[] ext = new byte[extLen];
            s.get(ext);
            int hash = s.get() & 0xff;
            int sig = s.get() & 0xff;
            int sigLen = s.getShort() & 0xffff;
            if (sigLen != s.remaining()) {
                throw new IllegalArgumentException("SCT signature length mismatch");
            }
            byte[] sv = new byte[sigLen];
            s.get(sv);
            return new Sct(version, id, ts, ext, hash, sig, sv);
        } catch (java.nio.BufferUnderflowException e) {
            throw new IllegalArgumentException("truncated SCT", e);
        }
    }

    /**
     * The data a log signs for a precertificate entry (RFC 6962 3.2): version, signature_type=certificate_timestamp,
     * timestamp, entry_type=precert_entry, issuer_key_hash, TBSCertificate (final certificate TBS without the SCT
     * list, i.e. the precertificate TBS without poison and with issuer/AKI of the final issuer), extensions.
     */
    public static byte[] precertSignedData(long timestamp, byte[] issuerKeyHash, byte[] tbs, byte[] extensions) {
        if (issuerKeyHash.length != 32) {
            throw new IllegalArgumentException("issuer_key_hash must be 32 bytes (SHA-256)");
        }
        if (tbs.length >= 1 << 24 || extensions.length >= 1 << 16) {
            throw new IllegalArgumentException("TBSCertificate or SCT extensions too large for the RFC 6962 encoding");
        }
        ByteBuffer b = ByteBuffer.allocate(1 + 1 + 8 + 2 + 32 + 3 + tbs.length + 2 + extensions.length);
        b.put((byte) 0).put((byte) 0).putLong(timestamp).putShort((short) 1).put(issuerKeyHash);
        b.put((byte) (tbs.length >>> 16)).put((byte) (tbs.length >>> 8)).put((byte) tbs.length).put(tbs);
        b.putShort((short) extensions.length).put(extensions);
        return b.array();
    }

    /** Serialises one SCT in the TLS wire format used inside the list. */
    public byte[] encode() {
        ByteBuffer b = ByteBuffer.allocate(1 + 32 + 8 + 2 + extensions.length + 2 + 2 + signature.length);
        b.put((byte) version).put(logId).putLong(timestamp).putShort((short) extensions.length).put(extensions)
                .put((byte) hashAlgorithm).put((byte) signatureAlgorithm).putShort((short) signature.length).put(signature);
        return b.array();
    }

    public static byte[] encodeList(List<Sct> scts) {
        int total = 0;
        List<byte[]> enc = new ArrayList<>();
        for (Sct s : scts) {
            byte[] e = s.encode();
            enc.add(e);
            total += 2 + e.length;
        }
        ByteBuffer b = ByteBuffer.allocate(2 + total);
        b.putShort((short) total);
        for (byte[] e : enc) {
            b.putShort((short) e.length).put(e);
        }
        return b.array();
    }
}
