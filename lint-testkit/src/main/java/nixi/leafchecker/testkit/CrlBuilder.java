package nixi.leafchecker.testkit;

import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;

import java.math.BigInteger;
import java.security.PrivateKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/** SYNTHETIC CRL builder. */
public final class CrlBuilder {
    public record Revoked(BigInteger serial, Instant date, Integer reason) {}

    private X500Name issuer;
    private Instant thisUpdate;
    private Instant nextUpdate;
    private AlgorithmIdentifier sigAlg;
    private final List<Revoked> revoked = new ArrayList<>();
    private final List<TbsCertBuilder.Ext> exts = new ArrayList<>();

    public CrlBuilder issuer(X500Name n) { issuer = n; return this; }
    public CrlBuilder times(Instant tu, Instant nu) { thisUpdate = tu; nextUpdate = nu; return this; }
    public CrlBuilder sigAlg(AlgorithmIdentifier a) { sigAlg = a; return this; }
    public CrlBuilder revoke(BigInteger serial, Instant when, Integer reason) { revoked.add(new Revoked(serial, when, reason)); return this; }
    public CrlBuilder ext(String oid, boolean critical, byte[] value) { exts.add(new TbsCertBuilder.Ext(oid, critical, value)); return this; }

    public byte[] buildTbs() {
        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(new ASN1Integer(1));
        v.add(sigAlg);
        v.add(issuer);
        v.add(TbsCertBuilder.time(thisUpdate));
        if (nextUpdate != null) {
            v.add(TbsCertBuilder.time(nextUpdate));
        }
        if (!revoked.isEmpty()) {
            ASN1EncodableVector rv = new ASN1EncodableVector();
            for (Revoked r : revoked) {
                ASN1EncodableVector e = new ASN1EncodableVector();
                e.add(new ASN1Integer(r.serial()));
                e.add(TbsCertBuilder.time(r.date()));
                if (r.reason() != null) {
                    e.add(new DERSequence(new DERSequence(new org.bouncycastle.asn1.ASN1Encodable[]{
                            new ASN1ObjectIdentifier(Exts.REASON), new DEROctetString(Exts.der(new ASN1Enumerated(r.reason())))})));
                }
                rv.add(new DERSequence(e));
            }
            v.add(new DERSequence(rv));
        }
        if (!exts.isEmpty()) {
            ASN1EncodableVector ev = new ASN1EncodableVector();
            for (TbsCertBuilder.Ext e : exts) {
                ASN1EncodableVector one = new ASN1EncodableVector();
                one.add(new ASN1ObjectIdentifier(e.oid()));
                if (e.critical()) {
                    one.add(ASN1Boolean.TRUE);
                }
                one.add(new DEROctetString(e.value()));
                ev.add(new DERSequence(one));
            }
            v.add(new DERTaggedObject(true, 0, new DERSequence(ev)));
        }
        return Exts.der(new DERSequence(v));
    }

    public byte[] sign(PrivateKey key) {
        if (sigAlg == null) {
            sigAlg = Keys.sigAlgFor(key);
        }
        byte[] tbs = buildTbs();
        return TbsCertBuilder.assemble(tbs, sigAlg, Keys.sign(key, tbs));
    }
}
