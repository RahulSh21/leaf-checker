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

    /**
     * RFC 6962 3.1 / 3.2: the TBSCertificate a Precertificate Signing CA's precertificate stands for, with the issuer
     * replaced by {@code issuerDer} and the authorityKeyIdentifier extension value replaced by {@code akiValue}.
     */
    public static byte[] withIssuerAndAki(byte[] tbsDer, byte[] issuerDer, byte[] akiValue) {
        ASN1Sequence tbs = ASN1Sequence.getInstance(tbsDer);
        ASN1EncodableVector out = new ASN1EncodableVector();
        int i = 0;
        int issuerIndex = tbs.getObjectAt(0) instanceof ASN1TaggedObject ? 3 : 2;
        for (ASN1Encodable e : tbs) {
            if (i == issuerIndex) {
                out.add(org.bouncycastle.asn1.x500.X500Name.getInstance(issuerDer));
            } else if (e instanceof ASN1TaggedObject t && t.getTagNo() == 3) {
                ASN1EncodableVector exts = new ASN1EncodableVector();
                for (ASN1Encodable x : ASN1Sequence.getInstance(t.getExplicitBaseObject())) {
                    ASN1Sequence ext = ASN1Sequence.getInstance(x);
                    String oid = ASN1ObjectIdentifier.getInstance(ext.getObjectAt(0)).getId();
                    if (oid.equals("2.5.29.35") && akiValue != null) {
                        ASN1EncodableVector one = new ASN1EncodableVector();
                        for (int k = 0; k < ext.size() - 1; k++) {
                            one.add(ext.getObjectAt(k));
                        }
                        one.add(new org.bouncycastle.asn1.DEROctetString(akiValue));
                        exts.add(new DERSequence(one));
                    } else {
                        exts.add(x);
                    }
                }
                out.add(new DERTaggedObject(true, 3, new DERSequence(exts)));
            } else {
                out.add(e);
            }
            i++;
        }
        return Der.encode(new DERSequence(out));
    }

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
