package nixi.pkilint.testkit;

import nixi.pkilint.model.ArtifactDecoder;
import nixi.pkilint.model.ArtifactInput;
import nixi.pkilint.model.ArtifactType;
import nixi.pkilint.model.Encoding;
import nixi.pkilint.model.Form;
import nixi.pkilint.model.ParsedArtifact;
import nixi.pkilint.model.ParsedCertificate;
import nixi.pkilint.model.ParsedCrl;
import nixi.pkilint.model.ParsedOcspResponse;

/** Test helpers to parse synthetic artifacts. */
public final class Parse {
    private static final ArtifactDecoder D = new ArtifactDecoder(1 << 20);

    private Parse() {}

    public static ParsedArtifact any(ArtifactType t, Form f, byte[] der) {
        try {
            return D.decode(new ArtifactInput(t, f, Encoding.DER, der));
        } catch (nixi.pkilint.model.ArtifactParseException e) {
            throw new IllegalStateException(e.code() + ": " + e.getMessage(), e);
        }
    }

    public static ParsedCertificate tbs(byte[] der) {
        return cert(der, Form.TBS);
    }

    public static ParsedCertificate cert(byte[] der, Form f) {
        try {
            return (ParsedCertificate) D.decode(new ArtifactInput(ArtifactType.CERTIFICATE, f, Encoding.DER, der));
        } catch (nixi.pkilint.model.ArtifactParseException e) {
            if (e.code() == nixi.pkilint.model.ArtifactParseException.Code.TYPE_MISMATCH) {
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
