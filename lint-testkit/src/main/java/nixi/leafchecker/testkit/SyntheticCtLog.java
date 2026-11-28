package nixi.leafchecker.testkit;

import java.nio.ByteBuffer;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.ArrayList;
import java.util.List;

/** A SYNTHETIC Certificate Transparency log that issues real, verifiable SCTs (RFC 6962 3.2) for tests and demos. */
public final class SyntheticCtLog {
    public final String description;
    public final String operator;
    public final PublicKey publicKey;
    private final PrivateKey privateKey;
    public final byte[] logId;

    public SyntheticCtLog(String description, String operator, KeyPair kp) {
        this.description = description;
        this.operator = operator;
        this.publicKey = kp.getPublic();
        this.privateKey = kp.getPrivate();
        this.logId = sha256(publicKey.getEncoded());
    }

    public SyntheticCtLog(String description, String operator, PublicKey pub, PrivateKey priv) {
        this.description = description;
        this.operator = operator;
        this.publicKey = pub;
        this.privateKey = priv;
        this.logId = sha256(pub.getEncoded());
    }

    public byte[] privateKeyEncoded() {
        return privateKey.getEncoded();
    }

    static byte[] sha256(byte[] b) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(b);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Issues an SCT (TLS-encoded, without the list framing) for a precertificate entry.
     *
     * @param tbsForLog   final-certificate TBS without the SCT list extension (= precert TBS without poison, with the
     *                    final issuer/AKI when a Precertificate Signing CA was used)
     * @param issuerSpki  DER SubjectPublicKeyInfo of the final certificate's issuer
     */
    public byte[] issueSct(byte[] tbsForLog, byte[] issuerSpki, long timestampMillis) {
        byte[] issuerKeyHash = sha256(issuerSpki);
        ByteBuffer d = ByteBuffer.allocate(1 + 1 + 8 + 2 + 32 + 3 + tbsForLog.length + 2);
        d.put((byte) 0).put((byte) 0).putLong(timestampMillis).putShort((short) 1).put(issuerKeyHash);
        d.put((byte) (tbsForLog.length >>> 16)).put((byte) (tbsForLog.length >>> 8)).put((byte) tbsForLog.length).put(tbsForLog);
        d.putShort((short) 0);
        byte[] sig;
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initSign(privateKey);
            s.update(d.array());
            sig = s.sign();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        ByteBuffer out = ByteBuffer.allocate(1 + 32 + 8 + 2 + 2 + 2 + sig.length);
        out.put((byte) 0).put(logId).putLong(timestampMillis).putShort((short) 0).put((byte) 4).put((byte) 3)
                .putShort((short) sig.length).put(sig);
        return out.array();
    }

    /** Wraps SCTs in a SignedCertificateTimestampList and the extnValue OCTET STRING. */
    public static byte[] sctListExtension(List<byte[]> scts) {
        int total = 0;
        for (byte[] s : scts) {
            total += 2 + s.length;
        }
        ByteBuffer b = ByteBuffer.allocate(2 + total);
        b.putShort((short) total);
        for (byte[] s : scts) {
            b.putShort((short) s.length).put(s);
        }
        return Exts.der(new org.bouncycastle.asn1.DEROctetString(b.array()));
    }

    /** Final certificate TBS builder from a precertificate TBS builder, embedding real SCTs from {@code logs}. */
    public static TbsCertBuilder finalWithScts(TbsCertBuilder precert, byte[] issuerSpki, long timestampMillis, SyntheticCtLog... logs) {
        TbsCertBuilder f = precert.copy();
        f.removeExt(Exts.POISON);
        byte[] tbsForLog = f.buildTbs();
        List<byte[]> scts = new ArrayList<>();
        for (SyntheticCtLog l : logs) {
            scts.add(l.issueSct(tbsForLog, issuerSpki, timestampMillis));
        }
        f.ext(Exts.SCT, false, sctListExtension(scts));
        return f;
    }

    /** Chrome log_list v3 JSON entry. */
    public String logListEntry(String state, String stateTimestamp) {
        java.util.Base64.Encoder e = java.util.Base64.getEncoder();
        return "{\"description\": \"" + description + "\", \"log_id\": \"" + e.encodeToString(logId) + "\", \"key\": \""
                + e.encodeToString(publicKey.getEncoded()) + "\", \"url\": \"https://ct.synthetic-demo-nixi.in/" + description.replace(' ', '-').toLowerCase(java.util.Locale.ROOT)
                + "/\", \"mmd\": 86400, \"state\": {\"" + state + "\": {\"timestamp\": \"" + stateTimestamp + "\"}}}";
    }
}
