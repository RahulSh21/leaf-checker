package nixi.leafchecker.testkit;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERGeneralizedTime;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.ocsp.CertID;
import org.bouncycastle.asn1.ocsp.CertStatus;
import org.bouncycastle.asn1.ocsp.ResponderID;
import org.bouncycastle.asn1.ocsp.ResponseData;
import org.bouncycastle.asn1.ocsp.SingleResponse;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.time.Instant;
import java.util.Date;

/** SYNTHETIC OCSP response builder (single response, status good). */
public final class OcspBuilder {
    private Certificate issuer;
    private BigInteger serial;
    private Instant producedAt;
    private Instant thisUpdate;
    private Instant nextUpdate;
    private Certificate responderCert; // null => signed by issuer, byKey
    private boolean includeResponderCert = true;

    public OcspBuilder issuer(byte[] issuerCertDer) { issuer = Certificate.getInstance(issuerCertDer); return this; }
    public OcspBuilder serial(BigInteger s) { serial = s; return this; }
    public OcspBuilder times(Instant produced, Instant tu, Instant nu) { producedAt = produced; thisUpdate = tu; nextUpdate = nu; return this; }
    public OcspBuilder delegatedResponder(byte[] certDer) { responderCert = certDer == null ? null : Certificate.getInstance(certDer); return this; }
    public OcspBuilder includeResponderCert(boolean b) { includeResponderCert = b; return this; }

    public static CertID certId(Certificate issuer, BigInteger serial) {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] nameHash = sha1.digest(issuer.getSubject().getEncoded("DER"));
            SubjectPublicKeyInfo spki = issuer.getSubjectPublicKeyInfo();
            byte[] keyHash = MessageDigest.getInstance("SHA-1").digest(spki.getPublicKeyData().getBytes());
            return new CertID(new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1, DERNull.INSTANCE),
                    new DEROctetString(nameHash), new DEROctetString(keyHash), new ASN1Integer(serial));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public byte[] buildTbs() {
        Certificate signerCert = responderCert != null ? responderCert : issuer;
        byte[] keyHash;
        try {
            keyHash = MessageDigest.getInstance("SHA-1").digest(signerCert.getSubjectPublicKeyInfo().getPublicKeyData().getBytes());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        ResponderID rid = new ResponderID(new DEROctetString(keyHash));
        SingleResponse sr = new SingleResponse(certId(issuer, serial), new CertStatus(),
                new DERGeneralizedTime(Date.from(thisUpdate)),
                nextUpdate == null ? null : new DERGeneralizedTime(Date.from(nextUpdate)), (org.bouncycastle.asn1.x509.Extensions) null);
        ResponseData rd = new ResponseData(rid, new ASN1GeneralizedTime(Date.from(producedAt)), new DERSequence(sr),
                (org.bouncycastle.asn1.x509.Extensions) null);
        return Exts.der(rd);
    }

    public byte[] sign(PrivateKey key) {
        AlgorithmIdentifier alg = Keys.sigAlgFor(key);
        byte[] tbs = buildTbs();
        byte[] sig = Keys.sign(key, tbs);
        ASN1EncodableVector basic = new ASN1EncodableVector();
        try {
            basic.add(ASN1Primitive.fromByteArray(tbs));
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
        basic.add(alg);
        basic.add(new DERBitString(sig));
        if (responderCert != null && includeResponderCert) {
            basic.add(new DERTaggedObject(true, 0, new DERSequence(responderCert)));
        }
        byte[] basicDer = Exts.der(new DERSequence(basic));
        ASN1EncodableVector rb = new ASN1EncodableVector();
        rb.add(new ASN1ObjectIdentifier("1.3.6.1.5.5.7.48.1.1"));
        rb.add(new DEROctetString(basicDer));
        ASN1EncodableVector resp = new ASN1EncodableVector();
        resp.add(new ASN1Enumerated(0));
        resp.add(new DERTaggedObject(true, 0, new DERSequence(rb)));
        return Exts.der(new DERSequence(resp));
    }

    public static ResponseData parse(byte[] tbs) {
        return ResponseData.getInstance(tbs);
    }
}
