package nixi.leafchecker.testkit;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.KeyUsage;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;

/**
 * Valid SYNTHETIC to-be-signed artifacts for every activatable leaf profile (TLS DV/OV/IV/EV, code signing OV/EV,
 * timestamping, the twelve S/MIME validation-type x generation combinations), issued by the demo Issuing CA (G2) or,
 * for RSASSA-PSS, by the demo RSA Issuing CA.
 */
public final class ProfileFixtures {
    public static final String C = "2.5.4.6", ST = "2.5.4.8", L = "2.5.4.7", O = "2.5.4.10", CN = "2.5.4.3", SERIAL = "2.5.4.5",
            GIVEN = "2.5.4.42", SURNAME = "2.5.4.4", ORG_ID = "2.5.4.97", BUSINESS_CATEGORY = "2.5.4.15", JUR_C = "1.3.6.1.4.1.311.60.2.1.3",
            EMAIL = "1.2.840.113549.1.9.1", PSEUDONYM = "2.5.4.65", OU = "2.5.4.11";
    public static final String ORG = "SYNTHETIC Demo Org Pvt Ltd";
    public static final String ORG_REG = "U72900DL2020PTC000001";
    public static final String MAILBOX = "asha.rao@synthetic-demo-nixi.in";

    public static final String SERVER_AUTH = "1.3.6.1.5.5.7.3.1", CODE_SIGNING = "1.3.6.1.5.5.7.3.3", EMAIL_PROTECTION = "1.3.6.1.5.5.7.3.4",
            TIME_STAMPING = "1.3.6.1.5.5.7.3.8";

    private final DemoFixtures fx;

    public ProfileFixtures(DemoFixtures fx) {
        this.fx = fx;
    }

    /** Subject from (oid, value) pairs in the given order; C, jurisdictionC and serialNumber are PrintableString, emailAddress IA5String. */
    public static X500Name name(String... kv) {
        X500NameBuilder nb = new X500NameBuilder(BCStyle.INSTANCE);
        for (int i = 0; i < kv.length; i += 2) {
            nb.addRDN(new ASN1ObjectIdentifier(kv[i]), encode(kv[i], kv[i + 1]));
        }
        return nb.build();
    }

    static ASN1Encodable encode(String oid, String v) {
        if (oid.equals(C) || oid.equals(JUR_C) || oid.equals(SERIAL)) {
            return new DERPrintableString(v);
        }
        if (oid.equals(EMAIL)) {
            return new DERIA5String(v);
        }
        return new DERUTF8String(v);
    }

    public enum TlsType { DV, OV, IV, EV }

    public static String tlsPolicyOid(TlsType t) {
        return switch (t) {
            case DV -> "2.23.140.1.2.1";
            case OV -> "2.23.140.1.2.2";
            case IV -> "2.23.140.1.2.3";
            case EV -> "2.23.140.1.1";
        };
    }

    public static X500Name tlsSubject(TlsType t) {
        String d = DemoFixtures.DOMAIN;
        return switch (t) {
            case DV -> name(CN, d);
            case OV -> name(C, "IN", ST, "Delhi", L, "New Delhi", O, ORG, CN, d);
            case IV -> name(C, "IN", ST, "Delhi", L, "New Delhi", SURNAME, "Rao", GIVEN, "Asha", CN, d);
            case EV -> name(C, "IN", ST, "Delhi", L, "New Delhi", O, ORG, CN, d, BUSINESS_CATEGORY, "Private Organization", JUR_C, "IN", SERIAL, ORG_REG);
        };
    }

    /** TLS server certificate (or precertificate) of the given validation type, issued by G2 (ECDSA P-256). */
    public TbsCertBuilder tls(TlsType t, PublicKey subjectKey, Instant now, boolean precert) {
        TbsCertBuilder b = fx.tlsServer(subjectKey, now, precert, 0).subject(tlsSubject(t));
        return b.replaceExt(Exts.CP, false, Exts.policies(tlsPolicyOid(t)));
    }

    /** The same TLS certificate issued by the RSA Issuing CA and signed with RSASSA-PSS (BR 7.1.3.2.1 encodings). */
    public TbsCertBuilder tlsRsaPss(TlsType t, PublicKey subjectKey, Instant now, boolean precert, int hashBits) {
        return tls(t, subjectKey, now, precert).issuer(SyntheticPki.RSA_ISSUING).signatureAlgorithm(Keys.pss(hashBits))
                .replaceExt(Exts.AKI, false, Exts.aki(Exts.keyId(fx.rsaPub)));
    }

    /** Signs {@code tbs} with RSASSA-PSS under the RSA Issuing CA key. */
    public byte[] signRsaPss(byte[] tbs, int hashBits) {
        return TbsCertBuilder.assemble(tbs, Keys.pss(hashBits), Keys.signPss(fx.rsaKey, hashBits, tbs));
    }

    TbsCertBuilder leaf(X500Name subject, PublicKey key, Instant now, Duration validity) {
        Instant nb = now.minusSeconds(60);
        return new TbsCertBuilder().issuer(SyntheticPki.ISSUING).subject(subject).publicKey(key).signatureAlgorithm(Keys.sigAlgFor(fx.g2Key))
                .validity(nb, nb.plus(validity).minusSeconds(1)).ext(Exts.AKI, false, Exts.aki(Exts.keyId(fx.g2Pub)));
    }

    public static X500Name codeSigningSubject(boolean ev) {
        return ev ? name(C, "IN", ST, "Delhi", L, "New Delhi", O, ORG, CN, ORG, BUSINESS_CATEGORY, "Private Organization", JUR_C, "IN", SERIAL, ORG_REG)
                : name(C, "IN", ST, "Delhi", L, "New Delhi", O, ORG, CN, ORG);
    }

    /** Code signing certificate (CSBR): RSA-3072+ subscriber key, 365-day validity, critical KU digitalSignature. */
    public TbsCertBuilder codeSigning(boolean ev, KeyPair k, Instant now) {
        return leaf(codeSigningSubject(ev), k.getPublic(), now, Duration.ofDays(365))
                .ext(Exts.KU, true, Exts.keyUsage(KeyUsage.digitalSignature))
                .ext(Exts.EKU, false, Exts.eku(CODE_SIGNING))
                .ext(Exts.CP, false, Exts.policies(ev ? "2.23.140.1.3" : "2.23.140.1.4.1"))
                .ext(Exts.CDP, false, Exts.cdp(DemoFixtures.CRL_URL))
                .ext(Exts.AIA, false, Exts.aia(DemoFixtures.OCSP_URL, DemoFixtures.CA_ISSUERS_URL));
    }

    /** Timestamp Authority certificate (CSBR, RFC 3161): critical EKU timeStamping. */
    public TbsCertBuilder tsa(KeyPair k, Instant now) {
        return leaf(name(C, "IN", ST, "Delhi", L, "New Delhi", O, "SYNTHETIC Demo Time Stamping", CN, "SYNTHETIC Demo TSA"), k.getPublic(), now, Duration.ofDays(365))
                .ext(Exts.KU, true, Exts.keyUsage(KeyUsage.digitalSignature))
                .ext(Exts.EKU, true, Exts.eku(TIME_STAMPING))
                .ext(Exts.CP, false, Exts.policies("2.23.140.1.4.2"))
                .ext(Exts.CDP, false, Exts.cdp(DemoFixtures.CRL_URL))
                .ext(Exts.AIA, false, Exts.aia(DemoFixtures.OCSP_URL, DemoFixtures.CA_ISSUERS_URL));
    }

    public enum SmimeType { MV, OV, SV, IV }

    public enum Generation { LEGACY, MULTIPURPOSE, STRICT }

    public static String smimePolicyOid(SmimeType t, Generation g) {
        int type = t.ordinal() + 1;
        int gen = g.ordinal() + 1;
        return "2.23.140.1.5." + type + "." + gen;
    }

    public static X500Name smimeSubject(SmimeType t) {
        return switch (t) {
            case MV -> name(CN, MAILBOX);
            case OV -> name(C, "IN", O, ORG, ORG_ID, "NTRIN-" + ORG_REG, CN, ORG);
            case SV -> name(C, "IN", O, ORG, ORG_ID, "NTRIN-" + ORG_REG, GIVEN, "Asha", SURNAME, "Rao", CN, "Asha Rao");
            case IV -> name(C, "IN", GIVEN, "Asha", SURNAME, "Rao", CN, "Asha Rao");
        };
    }

    /** S/MIME subscriber certificate (SBR) for the validation type and generation; signing-only ECDSA key. */
    public TbsCertBuilder smime(SmimeType t, Generation g, KeyPair k, Instant now) {
        return leaf(smimeSubject(t), k.getPublic(), now, Duration.ofDays(365))
                .ext(Exts.KU, true, Exts.keyUsage(KeyUsage.digitalSignature))
                .ext(Exts.EKU, false, Exts.eku(EMAIL_PROTECTION))
                .ext(Exts.CP, false, Exts.policies(smimePolicyOid(t, g)))
                .ext(Exts.SAN, false, Exts.sanEmail(MAILBOX))
                .ext(Exts.SKI, false, Exts.ski(Exts.keyId(k.getPublic())))
                .ext(Exts.CDP, false, Exts.cdp(DemoFixtures.CRL_URL))
                .ext(Exts.AIA, false, Exts.aia(null, DemoFixtures.CA_ISSUERS_URL));
    }

    /** Profile id suffix for an S/MIME combination, e.g. smime-mv-strict. */
    public static String smimeProfile(SmimeType t, Generation g) {
        return "smime-" + t.name().toLowerCase(Locale.ROOT) + "-" + g.name().toLowerCase(Locale.ROOT);
    }

    public static String tlsProfile(TlsType t) {
        return "tls-server-" + t.name().toLowerCase(Locale.ROOT);
    }

    public PrivateKey g2Key() {
        return fx.g2Key;
    }
}
