package nixi.leafchecker.testkit;

import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERGeneralizedTime;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DERUTCTime;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

import java.math.BigInteger;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

/**
 * Builds arbitrary (including deliberately defective) TBSCertificates for SYNTHETIC fixtures.
 * Extensions are emitted verbatim in insertion order, so duplicates and odd criticality can be produced.
 */
public final class TbsCertBuilder {
    public record Ext(String oid, boolean critical, byte[] value) {}

    private static final SecureRandom RNG = new SecureRandom();

    private BigInteger serial = new BigInteger(1, randomBytes(16)).setBit(127);
    private AlgorithmIdentifier sigAlg;
    private X500Name issuer;
    private X500Name subject;
    private Instant notBefore;
    private Instant notAfter;
    private SubjectPublicKeyInfo spki;
    private final List<Ext> exts = new ArrayList<>();
    private int version = 2;

    public static byte[] randomBytes(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    public TbsCertBuilder serial(BigInteger s) { this.serial = s; return this; }
    public TbsCertBuilder version(int v) { this.version = v; return this; }
    public TbsCertBuilder signatureAlgorithm(AlgorithmIdentifier a) { this.sigAlg = a; return this; }
    public TbsCertBuilder issuer(X500Name n) { this.issuer = n; return this; }
    public TbsCertBuilder issuer(String dn) { return issuer(new X500Name(dn)); }
    public TbsCertBuilder subject(X500Name n) { this.subject = n; return this; }
    public TbsCertBuilder subject(String dn) { return subject(new X500Name(dn)); }
    public TbsCertBuilder validity(Instant nb, Instant na) { this.notBefore = nb; this.notAfter = na; return this; }
    public TbsCertBuilder publicKey(PublicKey k) { this.spki = SubjectPublicKeyInfo.getInstance(k.getEncoded()); return this; }
    public TbsCertBuilder ext(String oid, boolean critical, byte[] value) { exts.add(new Ext(oid, critical, value)); return this; }
    /** Replaces an extension in place (keeping its position), or appends it when absent. */
    public TbsCertBuilder replaceExt(String oid, boolean critical, byte[] value) {
        for (int i = 0; i < exts.size(); i++) {
            if (exts.get(i).oid().equals(oid)) {
                exts.set(i, new Ext(oid, critical, value));
                return this;
            }
        }
        return ext(oid, critical, value);
    }
    public TbsCertBuilder removeExt(String oid) { exts.removeIf(e -> e.oid().equals(oid)); return this; }
    public List<Ext> exts() { return List.copyOf(exts); }
    public X500Name subject() { return subject; }
    public X500Name issuer() { return issuer; }

    public TbsCertBuilder copy() {
        TbsCertBuilder b = new TbsCertBuilder();
        b.serial = serial; b.sigAlg = sigAlg; b.issuer = issuer; b.subject = subject; b.notBefore = notBefore;
        b.notAfter = notAfter; b.spki = spki; b.version = version; b.exts.addAll(exts);
        return b;
    }

    public static ASN1Primitive time(Instant t) {
        java.time.ZonedDateTime z = t.atZone(ZoneOffset.UTC);
        int year = z.getYear();
        if (year >= 1950 && year < 2050) {
            return new DERUTCTime(java.time.format.DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'").format(z));
        }
        return new DERGeneralizedTime(java.time.format.DateTimeFormatter.ofPattern("yyyyMMddHHmmss'Z'").format(z));
    }

    public byte[] buildTbs() {
        ASN1EncodableVector v = new ASN1EncodableVector();
        if (version != 0) {
            v.add(new DERTaggedObject(true, 0, new ASN1Integer(version)));
        }
        v.add(new ASN1Integer(serial));
        v.add(sigAlg);
        v.add(issuer);
        v.add(new DERSequence(new org.bouncycastle.asn1.ASN1Encodable[]{time(notBefore), time(notAfter)}));
        v.add(subject);
        v.add(spki);
        if (!exts.isEmpty()) {
            ASN1EncodableVector ev = new ASN1EncodableVector();
            for (Ext e : exts) {
                ASN1EncodableVector one = new ASN1EncodableVector();
                one.add(new ASN1ObjectIdentifier(e.oid()));
                if (e.critical()) {
                    one.add(ASN1Boolean.TRUE);
                }
                one.add(new DEROctetString(e.value()));
                ev.add(new DERSequence(one));
            }
            v.add(new DERTaggedObject(true, 3, new DERSequence(ev)));
        }
        return Exts.der(new DERSequence(v));
    }

    /** Signs the TBS with {@code key} (SYNTHETIC) and returns the Certificate DER. */
    public byte[] sign(PrivateKey key) {
        if (sigAlg == null) {
            sigAlg = Keys.sigAlgFor(key);
        }
        return assemble(buildTbs(), sigAlg, Keys.sign(key, buildTbs()));
    }

    public static byte[] assemble(byte[] tbs, AlgorithmIdentifier alg, byte[] signature) {
        try {
            ASN1EncodableVector v = new ASN1EncodableVector();
            v.add(ASN1Primitive.fromByteArray(tbs));
            v.add(alg);
            v.add(new DERBitString(signature));
            return Exts.der(new DERSequence(v));
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
