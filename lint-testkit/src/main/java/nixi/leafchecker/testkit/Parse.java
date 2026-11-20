package nixi.leafchecker.testkit;

import nixi.leafchecker.model.ArtifactDecoder;
import nixi.leafchecker.model.ArtifactInput;
import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Encoding;
import nixi.leafchecker.model.Form;
import nixi.leafchecker.model.ParsedArtifact;
import nixi.leafchecker.model.ParsedCertificate;
import nixi.leafchecker.model.ParsedCrl;
import nixi.leafchecker.model.ParsedOcspResponse;

/** Test helpers to parse synthetic artifacts. */
public final class Parse {
    private static final ArtifactDecoder D = new ArtifactDecoder(1 << 20);

    private Parse() {}

    public static ParsedArtifact any(ArtifactType t, Form f, byte[] der) {
        try {
            return D.decode(new ArtifactInput(t, f, Encoding.DER, der));
        } catch (nixi.leafchecker.model.ArtifactParseException e) {
            throw new IllegalStateException(e.code() + ": " + e.getMessage(), e);
        }
    }

    public static ParsedCertificate tbs(byte[] der) {
        return cert(der, Form.TBS);
    }

    public static ParsedCertificate cert(byte[] der, Form f) {
        try {
            return (ParsedCertificate) D.decode(new ArtifactInput(ArtifactType.CERTIFICATE, f, Encoding.DER, der));
        } catch (nixi.leafchecker.model.ArtifactParseException e) {
            if (e.code() == nixi.leafchecker.model.ArtifactParseException.Code.TYPE_MISMATCH) {
                return (ParsedCertificate) any(ArtifactType.PRECERTIFICATE, f, der);
            }
            throw new IllegalStateException(e.code() + ": " + e.getMessage(), e);
        }
    }

    public static ParsedCrl crl(byte[] der, Form f) {
        return (ParsedCrl) any(ArtifactType.CRL, f, der);
    }

    public static ParsedOcspResponse ocsp(byte[] der, Form f) {
        return (ParsedOcspResponse) any(ArtifactType.OCSP_RESPONSE, f, der);
    }
}
