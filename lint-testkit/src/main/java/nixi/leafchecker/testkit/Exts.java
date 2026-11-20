package nixi.leafchecker.testkit;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.GeneralSubtree;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.NameConstraints;
import org.bouncycastle.asn1.x509.PolicyInformation;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

import java.io.IOException;
import java.security.PublicKey;
import java.util.Arrays;

/** Extension value builders (DER of extnValue contents). */
public final class Exts {
    public static final String KU = "2.5.29.15", EKU = "2.5.29.37", BC = "2.5.29.19", SKI = "2.5.29.14", AKI = "2.5.29.35",
            SAN = "2.5.29.17", CP = "2.5.29.32", AIA = "1.3.6.1.5.5.7.1.1", CDP = "2.5.29.31", NC = "2.5.29.30",
            POISON = "1.3.6.1.4.1.11129.2.4.3", SCT = "1.3.6.1.4.1.11129.2.4.2", CRL_NUMBER = "2.5.29.20",
            IDP = "2.5.29.28", REASON = "2.5.29.21", OCSP_NOCHECK = "1.3.6.1.5.5.7.48.1.5";

    private Exts() {}

    public static byte[] der(ASN1Encodable e) {
        try {
            return e.toASN1Primitive().getEncoded("DER");
        } catch (IOException ex) {
            throw new IllegalStateException(ex);
        }
    }

    public static byte[] keyUsage(int bits) {
        return der(new KeyUsage(bits));
    }

    public static byte[] eku(String... oids) {
        return der(new ExtendedKeyUsage(Arrays.stream(oids).map(o -> KeyPurposeId.getInstance(new ASN1ObjectIdentifier(o))).toArray(KeyPurposeId[]::new)));
    }

    public static byte[] basicConstraints(boolean ca, Integer pathLen) {
        return der(pathLen == null ? new BasicConstraints(ca) : new BasicConstraints(pathLen));
    }

    public static byte[] ski(byte[] keyId) {
        return der(new DEROctetString(keyId));
    }

    public static byte[] aki(byte[] keyId) {
        return der(new AuthorityKeyIdentifier(keyId));
    }

    /** RFC 5280 method 1 key identifier: SHA-1 of the subjectPublicKey BIT STRING contents. */
    public static byte[] keyId(PublicKey key) {
        try {
            byte[] spk = SubjectPublicKeyInfo.getInstance(key.getEncoded()).getPublicKeyData().getBytes();
            return java.security.MessageDigest.getInstance("SHA-1").digest(spk);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static byte[] sanDns(String... names) {
        return der(new GeneralNames(Arrays.stream(names).map(n -> new GeneralName(GeneralName.dNSName, n)).toArray(GeneralName[]::new)));
    }

    public static byte[] san(GeneralName... names) {
        return der(new GeneralNames(names));
    }

    public static byte[] sanEmail(String... addrs) {
        return der(new GeneralNames(Arrays.stream(addrs).map(n -> new GeneralName(GeneralName.rfc822Name, n)).toArray(GeneralName[]::new)));
    }

    public static byte[] policies(String... oids) {
        return der(new CertificatePolicies(Arrays.stream(oids).map(o -> new PolicyInformation(new ASN1ObjectIdentifier(o))).toArray(PolicyInformation[]::new)));
    }

    public static byte[] aia(String ocspUrl, String caIssuersUrl) {
        ASN1EncodableVector v = new ASN1EncodableVector();
        if (ocspUrl != null) {
            v.add(new AccessDescription(AccessDescription.id_ad_ocsp, new GeneralName(GeneralName.uniformResourceIdentifier, ocspUrl)));
        }
        if (caIssuersUrl != null) {
            v.add(new AccessDescription(AccessDescription.id_ad_caIssuers, new GeneralName(GeneralName.uniformResourceIdentifier, caIssuersUrl)));
        }
        return der(AuthorityInformationAccess.getInstance(new DERSequence(v)));
    }

    public static byte[] cdp(String url) {
        DistributionPointName dpn = new DistributionPointName(new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, url)));
        return der(new CRLDistPoint(new DistributionPoint[]{new DistributionPoint(dpn, null, null)}));
    }

    public static byte[] nameConstraintsPermittedDns(String... dns) {
        GeneralSubtree[] subtrees = Arrays.stream(dns).map(d -> new GeneralSubtree(new GeneralName(GeneralName.dNSName, d))).toArray(GeneralSubtree[]::new);
        return der(new NameConstraints(subtrees, null));
    }

    public static byte[] poison() {
        return der(DERNull.INSTANCE);
    }

    public static byte[] crlNumber(long n) {
        return der(new ASN1Integer(n));
    }

    public static byte[] ia5(String s) {
        return der(new DERIA5String(s));
    }

    /** Encodes a TLS SignedCertificateTimestampList with {@code count} syntactically valid dummy SCTs (SYNTHETIC). */
    public static byte[] sctList(int count) {
        java.io.ByteArrayOutputStream list = new java.io.ByteArrayOutputStream();
        for (int i = 0; i < count; i++) {
            java.io.ByteArrayOutputStream sct = new java.io.ByteArrayOutputStream();
            sct.write(0); // v1
            byte[] logId = new byte[32];
            Arrays.fill(logId, (byte) (i + 1));
            sct.writeBytes(logId);
            sct.writeBytes(new byte[]{0, 0, 1, (byte) 0x90, 0, 0, 0, (byte) i}); // timestamp
            sct.writeBytes(new byte[]{0, 0}); // no extensions
            sct.writeBytes(new byte[]{4, 3}); // sha256 / ecdsa
            byte[] sig = new byte[70];
            sct.write(0);
            sct.write(sig.length);
            sct.writeBytes(sig);
            byte[] s = sct.toByteArray();
            list.write(s.length >> 8);
            list.write(s.length & 0xff);
            list.writeBytes(s);
        }
        byte[] l = list.toByteArray();
        byte[] out = new byte[l.length + 2];
        out[0] = (byte) (l.length >> 8);
        out[1] = (byte) l.length;
        System.arraycopy(l, 0, out, 2, l.length);
        return der(new DEROctetString(out));
    }
}
