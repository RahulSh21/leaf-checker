package nixi.leafchecker.model;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.ASN1UTCTime;
import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.BERTags;
import org.bouncycastle.asn1.ocsp.BasicOCSPResponse;
import org.bouncycastle.asn1.ocsp.ResponseData;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Decodes and structurally parses submitted artifacts. Pure function of its inputs; thread-safe. */
public final class ArtifactDecoder {

    private static final Pattern PEM = Pattern.compile(
            "-----BEGIN ([A-Z0-9 ]+)-----\\s*([A-Za-z0-9+/=\\s]+?)\\s*-----END \\1-----");

    private final int maxDerBytes;
    private final int maxCrlBytes;

    public ArtifactDecoder(int maxDerBytes) {
        this(maxDerBytes, maxDerBytes);
    }

    /** @param maxDerBytes limit for certificates, precertificates and OCSP responses; @param maxCrlBytes limit for CRLs */
    public ArtifactDecoder(int maxDerBytes, int maxCrlBytes) {
        this.maxDerBytes = maxDerBytes;
        this.maxCrlBytes = maxCrlBytes;
    }

    public ParsedArtifact decode(ArtifactInput input) throws ArtifactParseException {
        byte[] original = input.original();
        int limit = input.declaredType() == ArtifactType.CRL ? maxCrlBytes : maxDerBytes;
        if (original.length > (long) limit * 2 + 1024) {
            // bound the transport-decoding work: base64/PEM is at most ~4/3 of DER plus line breaks and armour
            throw new ArtifactParseException(ArtifactParseException.Code.TOO_LARGE,
                    "encoded artifact is " + original.length + " bytes; limit for " + input.declaredType() + " is " + limit + " DER bytes");
        }
        byte[] der = transportDecode(input.encoding(), original);
        if (der.length > limit) {
            throw new ArtifactParseException(ArtifactParseException.Code.TOO_LARGE,
                    "artifact is " + der.length + " bytes; limit for " + input.declaredType() + " is " + limit);
        }
        ASN1Primitive prim = Der.parseStrict(der);
        return switch (input.declaredType()) {
            case CERTIFICATE, PRECERTIFICATE -> {
                ParsedCertificate c = parseCertificate(input.declaredType(), input.form(), original, der, prim);
                if (input.declaredType() == ArtifactType.CERTIFICATE && c.isPrecertificate()) {
                    throw new ArtifactParseException(ArtifactParseException.Code.TYPE_MISMATCH,
                            "declared CERTIFICATE but the CT precertificate poison extension is present");
                }
                if (input.declaredType() == ArtifactType.PRECERTIFICATE && !c.isPrecertificate()) {
                    throw new ArtifactParseException(ArtifactParseException.Code.TYPE_MISMATCH,
                            "declared PRECERTIFICATE but the CT precertificate poison extension is absent");
                }
                yield c;
            }
            case CRL -> parseCrl(input.form(), original, der, prim);
            case OCSP_RESPONSE -> parseOcsp(input.form(), original, der, prim);
        };
    }

    static byte[] transportDecode(Encoding encoding, byte[] original) throws ArtifactParseException {
        if (original.length == 0) {
            throw new ArtifactParseException(ArtifactParseException.Code.EMPTY, "artifact is empty");
        }
        try {
            return switch (encoding) {
                case DER -> original.clone();
                case BASE64_DER -> Base64.getDecoder().decode(stripWhitespace(new String(original, StandardCharsets.US_ASCII)));
                case PEM -> {
                    String s = new String(original, StandardCharsets.US_ASCII);
                    Matcher m = PEM.matcher(s);
                    if (!m.find()) {
                        throw new ArtifactParseException(ArtifactParseException.Code.BAD_TRANSPORT_ENCODING, "no PEM block found");
                    }
                    String body = m.group(2);
                    if (m.find()) {
                        throw new ArtifactParseException(ArtifactParseException.Code.BAD_TRANSPORT_ENCODING, "more than one PEM block");
                    }
                    yield Base64.getDecoder().decode(stripWhitespace(body));
                }
            };
        } catch (IllegalArgumentException e) {
            throw new ArtifactParseException(ArtifactParseException.Code.BAD_TRANSPORT_ENCODING, "invalid base64: " + Der.safe(e), e);
        }
    }

    private static String stripWhitespace(String s) {
        return s.replaceAll("\\s+", "");
    }

    // ---------------------------------------------------------------- certificates

    private ParsedCertificate parseCertificate(ArtifactType type, Form form, byte[] original, byte[] der, ASN1Primitive prim)
            throws ArtifactParseException {
        try {
            ASN1Sequence top = ASN1Sequence.getInstance(prim);
            ASN1Sequence tbs;
            AlgorithmIdentifier outerAlg = null;
            byte[] outerAlgDer = null;
            byte[] sig = null;
            if (form == Form.SIGNED) {
                if (top.size() != 3) {
                    throw structure("Certificate must have 3 elements, found " + top.size());
                }
                tbs = ASN1Sequence.getInstance(top.getObjectAt(0));
                outerAlg = AlgorithmIdentifier.getInstance(top.getObjectAt(1));
                outerAlgDer = Der.encode(top.getObjectAt(1));
                ASN1BitString bits = ASN1BitString.getInstance(top.getObjectAt(2));
                if (bits.getPadBits() != 0) {
                    throw structure("signatureValue BIT STRING has unused bits");
                }
                sig = bits.getOctets();
            } else {
                tbs = top;
                if (looksLikeSignedCertificate(top)) {
                    throw new ArtifactParseException(ArtifactParseException.Code.TYPE_MISMATCH,
                            "declared form TBS but input looks like a signed Certificate");
                }
            }
            int i = 0;
            int version = 0;
            if (tbs.getObjectAt(0) instanceof ASN1TaggedObject t0 && t0.getTagNo() == 0 && t0.getTagClass() == BERTags.CONTEXT_SPECIFIC) {
                version = ASN1Integer.getInstance(t0.getExplicitBaseObject()).intValueExact();
                i++;
            }
            ASN1Integer serialInt = ASN1Integer.getInstance(tbs.getObjectAt(i++));
            byte[] serialContent = contentOf(Der.encode(serialInt));
            AlgorithmIdentifier sigAlg = AlgorithmIdentifier.getInstance(tbs.getObjectAt(i));
            byte[] sigAlgDer = Der.encode(tbs.getObjectAt(i++));
            byte[] issuerDer = Der.encode(tbs.getObjectAt(i));
            X500Name issuer = X500Name.getInstance(tbs.getObjectAt(i++));
            ASN1Sequence validity = ASN1Sequence.getInstance(tbs.getObjectAt(i++));
            if (validity.size() != 2) {
                throw structure("validity must have 2 elements");
            }
            X509Time nb = time(validity.getObjectAt(0));
            X509Time na = time(validity.getObjectAt(1));
            byte[] subjectDer = Der.encode(tbs.getObjectAt(i));
            X500Name subject = X500Name.getInstance(tbs.getObjectAt(i++));
            SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(tbs.getObjectAt(i++));
            boolean iuid = false;
            boolean suid = false;
            boolean extPresent = false;
            List<RawExtension> exts = List.of();
            for (; i < tbs.size(); i++) {
                ASN1TaggedObject t = ASN1TaggedObject.getInstance(tbs.getObjectAt(i));
                switch (t.getTagNo()) {
                    case 1 -> iuid = true;
                    case 2 -> suid = true;
                    case 3 -> {
                        extPresent = true;
                        exts = Der.rawExtensions(ASN1Sequence.getInstance(t.getExplicitBaseObject()));
                    }
                    default -> throw structure("unexpected TBSCertificate tag [" + t.getTagNo() + "]");
                }
            }
            return new ParsedCertificate(type, form, original, der, Der.encode(tbs), version, serialInt.getValue(), serialContent,
                    sigAlg, sigAlgDer, outerAlg, outerAlgDer, sig, issuer, issuerDer, nb, na, subject, subjectDer, spki,
                    iuid, suid, extPresent, exts);
        } catch (IllegalArgumentException | IllegalStateException | ArithmeticException | ClassCastException
                 | ArrayIndexOutOfBoundsException e) {
            throw new ArtifactParseException(ArtifactParseException.Code.STRUCTURE, "not a valid " + type + " " + form + ": " + Der.safe(e), e);
        }
    }

    private static boolean looksLikeSignedCertificate(ASN1Sequence top) {
        return top.size() == 3 && top.getObjectAt(0) instanceof ASN1Sequence
                && top.getObjectAt(1) instanceof ASN1Sequence && top.getObjectAt(2) instanceof ASN1BitString;
    }

    static X509Time time(ASN1Encodable e) throws ArtifactParseException {
        try {
            // The text is taken from the raw content octets: BC accessors normalise the value.
            if (e instanceof ASN1UTCTime u) {
                return new X509Time(u.getAdjustedDate().toInstant(), true, new String(contentOf(Der.encode(u)), java.nio.charset.StandardCharsets.US_ASCII));
            }
            if (e instanceof ASN1GeneralizedTime g) {
                return new X509Time(g.getDate().toInstant(), false, new String(contentOf(Der.encode(g)), java.nio.charset.StandardCharsets.US_ASCII));
            }
        } catch (ParseException ex) {
            throw structure("unparseable Time: " + Der.safe(ex));
        }
        throw structure("Time must be UTCTime or GeneralizedTime");
    }

    /** Content octets of a short-or-long-form DER TLV. */
    static byte[] contentOf(byte[] tlv) {
        int lenByte = tlv[1] & 0xff;
        int off = 2;
        if (lenByte > 0x80) {
            off += lenByte - 0x80;
        }
        byte[] out = new byte[tlv.length - off];
        System.arraycopy(tlv, off, out, 0, out.length);
        return out;
    }

    private static ArtifactParseException structure(String msg) {
        return new ArtifactParseException(ArtifactParseException.Code.STRUCTURE, msg);
    }

    // ---------------------------------------------------------------- CRLs

    private ParsedCrl parseCrl(Form form, byte[] original, byte[] der, ASN1Primitive prim) throws ArtifactParseException {
        try {
            ASN1Sequence top = ASN1Sequence.getInstance(prim);
            ASN1Sequence tbs;
            AlgorithmIdentifier outerAlg = null;
            byte[] outerAlgDer = null;
            byte[] sig = null;
            if (form == Form.SIGNED) {
                if (top.size() != 3) {
                    throw structure("CertificateList must have 3 elements");
                }
                tbs = ASN1Sequence.getInstance(top.getObjectAt(0));
                outerAlg = AlgorithmIdentifier.getInstance(top.getObjectAt(1));
                outerAlgDer = Der.encode(top.getObjectAt(1));
                sig = ASN1BitString.getInstance(top.getObjectAt(2)).getOctets();
            } else {
                tbs = top;
                if (top.size() == 3 && top.getObjectAt(0) instanceof ASN1Sequence && top.getObjectAt(2) instanceof ASN1BitString) {
                    throw new ArtifactParseException(ArtifactParseException.Code.TYPE_MISMATCH, "declared form TBS but input looks like a signed CRL");
                }
            }
            int i = 0;
            Integer version = null;
            if (tbs.getObjectAt(0) instanceof ASN1Integer v) {
                version = v.intValueExact();
                i++;
            }
            AlgorithmIdentifier sigAlg = AlgorithmIdentifier.getInstance(tbs.getObjectAt(i));
            byte[] sigAlgDer = Der.encode(tbs.getObjectAt(i++));
            byte[] issuerDer = Der.encode(tbs.getObjectAt(i));
            X500Name issuer = X500Name.getInstance(tbs.getObjectAt(i++));
            X509Time thisUpdate = time(tbs.getObjectAt(i++));
            X509Time nextUpdate = null;
            if (i < tbs.size() && (tbs.getObjectAt(i) instanceof ASN1UTCTime || tbs.getObjectAt(i) instanceof ASN1GeneralizedTime)) {
                nextUpdate = time(tbs.getObjectAt(i++));
            }
            List<ParsedCrl.Entry> entries = new ArrayList<>();
            if (i < tbs.size() && tbs.getObjectAt(i) instanceof ASN1Sequence revoked) {
                for (ASN1Encodable re : revoked) {
                    ASN1Sequence r = ASN1Sequence.getInstance(re);
                    ASN1Integer s = ASN1Integer.getInstance(r.getObjectAt(0));
                    X509Time rd = time(r.getObjectAt(1));
                    List<RawExtension> ee = r.size() > 2 ? Der.rawExtensions(ASN1Sequence.getInstance(r.getObjectAt(2))) : List.of();
                    entries.add(new ParsedCrl.Entry(s.getValue(), contentOf(Der.encode(s)), rd, ee));
                }
                i++;
            }
            List<RawExtension> exts = List.of();
            if (i < tbs.size()) {
                ASN1TaggedObject t = ASN1TaggedObject.getInstance(tbs.getObjectAt(i++));
                if (t.getTagNo() != 0) {
                    throw structure("unexpected TBSCertList tag [" + t.getTagNo() + "]");
                }
                exts = Der.rawExtensions(ASN1Sequence.getInstance(t.getExplicitBaseObject()));
            }
            if (i != tbs.size()) {
                throw structure("unexpected trailing TBSCertList elements");
            }
            return new ParsedCrl(form, original, der, Der.encode(tbs), version, sigAlg, sigAlgDer, outerAlg, outerAlgDer, sig,
                    issuer, issuerDer, thisUpdate, nextUpdate, List.copyOf(entries), exts);
        } catch (IllegalArgumentException | IllegalStateException | ArithmeticException | ClassCastException
                 | ArrayIndexOutOfBoundsException e) {
            throw new ArtifactParseException(ArtifactParseException.Code.STRUCTURE, "not a valid CRL " + form + ": " + Der.safe(e), e);
        }
    }

    // ---------------------------------------------------------------- OCSP

    private ParsedOcspResponse parseOcsp(Form form, byte[] original, byte[] der, ASN1Primitive prim) throws ArtifactParseException {
        try {
            if (form == Form.TBS) {
                ResponseData rd = ResponseData.getInstance(prim);
                return new ParsedOcspResponse(form, original, der, der, 0, ParsedOcspResponse.OID_BASIC, rd, null, null, List.of());
            }
            ASN1Sequence top = ASN1Sequence.getInstance(prim);
            int status = ASN1Enumerated.getInstance(top.getObjectAt(0)).intValueExact();
            if (top.size() == 1) {
                return new ParsedOcspResponse(form, original, der, der, status, null, null, null, null, List.of());
            }
            ASN1Sequence rb = ASN1Sequence.getInstance(ASN1TaggedObject.getInstance(top.getObjectAt(1)).getExplicitBaseObject());
            String rtype = ASN1ObjectIdentifier.getInstance(rb.getObjectAt(0)).getId();
            byte[] respBytes = ASN1OctetString.getInstance(rb.getObjectAt(1)).getOctets();
            if (!ParsedOcspResponse.OID_BASIC.equals(rtype)) {
                return new ParsedOcspResponse(form, original, der, der, status, rtype, null, null, null, List.of());
            }
            ASN1Primitive basicPrim = Der.parseStrict(respBytes);
            BasicOCSPResponse basic = BasicOCSPResponse.getInstance(basicPrim);
            List<Certificate> certs = new ArrayList<>();
            if (basic.getCerts() != null) {
                for (ASN1Encodable c : basic.getCerts()) {
                    certs.add(Certificate.getInstance(c));
                }
            }
            byte[] tbs = Der.encode(basic.getTbsResponseData());
            return new ParsedOcspResponse(form, original, der, tbs, status, rtype, basic.getTbsResponseData(),
                    basic.getSignatureAlgorithm(), basic.getSignature().getOctets(), List.copyOf(certs));
        } catch (IllegalArgumentException | IllegalStateException | ArithmeticException | ClassCastException
                 | ArrayIndexOutOfBoundsException e) {
            throw new ArtifactParseException(ArtifactParseException.Code.STRUCTURE, "not a valid OCSP response " + form + ": " + Der.safe(e), e);
        }
    }

}
