package nixi.leafchecker.linking;

import nixi.leafchecker.model.Der;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;

import java.util.Set;

/** RFC 6962 3.1 TBS comparison helpers. */
public final class TbsCompare {
    private TbsCompare() {}

    /** Returns the TBSCertificate DER with every extension whose OID is in {@code remove} dropped (order preserved). */
    public static byte[] withoutExtensions(byte[] tbsDer, Set<String> remove) {
        ASN1Sequence tbs = ASN1Sequence.getInstance(tbsDer);
        ASN1EncodableVector out = new ASN1EncodableVector();
        for (ASN1Encodable e : tbs) {
            if (e instanceof ASN1TaggedObject t && t.getTagNo() == 3) {
                ASN1EncodableVector exts = new ASN1EncodableVector();
                for (ASN1Encodable x : ASN1Sequence.getInstance(t.getExplicitBaseObject())) {
                    String oid = ASN1ObjectIdentifier.getInstance(ASN1Sequence.getInstance(x).getObjectAt(0)).getId();
                    if (!remove.contains(oid)) {
                        exts.add(x);
                    }
                }
                if (exts.size() > 0) {
                    out.add(new DERTaggedObject(true, 3, new DERSequence(exts)));
                }
            } else {
                out.add(e);
            }
        }
        return Der.encode(new DERSequence(out));
    }
}
