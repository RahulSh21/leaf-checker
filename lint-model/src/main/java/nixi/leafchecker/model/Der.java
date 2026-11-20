package nixi.leafchecker.model;

import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Strict DER helpers. */
public final class Der {
    private Der() {}

    /** Parses exactly one DER object occupying all of {@code der}; rejects BER, trailing data and non-canonical encodings. */
    public static ASN1Primitive parseStrict(byte[] der) throws ArtifactParseException {
        if (der.length == 0) {
            throw new ArtifactParseException(ArtifactParseException.Code.EMPTY, "artifact is empty");
        }
        ASN1Primitive prim;
        try (ASN1InputStream in = new ASN1InputStream(der)) {
            prim = in.readObject();
            if (prim == null) {
                throw new ArtifactParseException(ArtifactParseException.Code.STRUCTURE, "no ASN.1 object found");
            }
            if (in.readObject() != null) {
                throw new ArtifactParseException(ArtifactParseException.Code.TRAILING_DATA, "trailing data after the top-level ASN.1 object");
            }
        } catch (IOException | RuntimeException e) {
            throw new ArtifactParseException(ArtifactParseException.Code.STRUCTURE, "malformed ASN.1: " + safe(e), e);
        }
        byte[] reencoded;
        try {
            reencoded = prim.getEncoded(ASN1Encoding.DER);
        } catch (IOException | RuntimeException e) {
            throw new ArtifactParseException(ArtifactParseException.Code.STRUCTURE, "cannot DER re-encode: " + safe(e), e);
        }
        if (!Arrays.equals(reencoded, der)) {
            throw new ArtifactParseException(ArtifactParseException.Code.NOT_DER,
                    "encoding is not canonical DER (X.690 DER re-encoding differs from the submitted bytes)");
        }
        return prim;
    }

    public static byte[] encode(ASN1Encodable e) {
        try {
            return e.toASN1Primitive().getEncoded(ASN1Encoding.DER);
        } catch (IOException ex) {
            throw new IllegalStateException(ex);
        }
    }

    /** Reads an RFC 5280 Extensions SEQUENCE preserving order and duplicates. */
    public static List<RawExtension> rawExtensions(ASN1Sequence extensions) throws ArtifactParseException {
        List<RawExtension> out = new ArrayList<>();
        int idx = 0;
        for (ASN1Encodable e : extensions) {
            try {
                ASN1Sequence ext = ASN1Sequence.getInstance(e);
                if (ext.size() < 2 || ext.size() > 3) {
                    throw new ArtifactParseException(ArtifactParseException.Code.STRUCTURE, "extension #" + idx + " has " + ext.size() + " elements");
                }
                String oid = ASN1ObjectIdentifier.getInstance(ext.getObjectAt(0)).getId();
                boolean critical = false;
                boolean explicitFalse = false;
                ASN1OctetString value;
                if (ext.size() == 3) {
                    critical = ASN1Boolean.getInstance(ext.getObjectAt(1)).isTrue();
                    explicitFalse = !critical;
                    value = ASN1OctetString.getInstance(ext.getObjectAt(2));
                } else {
                    value = ASN1OctetString.getInstance(ext.getObjectAt(1));
                }
                out.add(new RawExtension(oid, critical, explicitFalse, value.getOctets(), idx));
            } catch (IllegalArgumentException ex) {
                throw new ArtifactParseException(ArtifactParseException.Code.STRUCTURE, "extension #" + idx + " malformed: " + safe(ex), ex);
            }
            idx++;
        }
        return List.copyOf(out);
    }

    static String safe(Throwable e) {
        String m = e.getMessage();
        if (m == null) {
            return e.getClass().getSimpleName();
        }
        return m.length() > 200 ? m.substring(0, 200) : m;
    }
}
