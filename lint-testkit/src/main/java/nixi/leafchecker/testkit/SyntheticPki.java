package nixi.leafchecker.testkit;

import org.bouncycastle.asn1.x500.X500Name;

import java.security.KeyPair;
import java.time.Instant;

/** A SYNTHETIC demo hierarchy. Names carry "SYNTHETIC" so they can never be mistaken for real CAs. */
public final class SyntheticPki {
    /** BR 7.1.4.2 attribute order: countryName first, commonName last. */
    public static final String ORG = "C=IN,O=SYNTHETIC DEMO - NOT TRUSTED";
    public static final X500Name ROOT_R1 = new X500Name(ORG + ",CN=NIXI-SYNTHETIC Demo Root CA R1");
    public static final X500Name ROOT_R0 = new X500Name(ORG + ",CN=NIXI-SYNTHETIC Demo Legacy Root R0");
    public static final X500Name ISSUING = new X500Name(ORG + ",CN=NIXI-SYNTHETIC Demo Issuing CA");
    public static final X500Name PSC = new X500Name(ORG + ",CN=NIXI-SYNTHETIC Demo Precertificate Signing CA");
    public static final X500Name RSA_ISSUING = new X500Name(ORG + ",CN=NIXI-SYNTHETIC Demo RSA Issuing CA");
    public static final X500Name RESPONDER = new X500Name("C=IN,ST=Delhi,L=New Delhi,O=SYNTHETIC DEMO - NOT TRUSTED,CN=NIXI-SYNTHETIC Demo OCSP Responder");

    public final KeyPair r1 = Keys.ec("secp384r1");
    public final KeyPair r0 = Keys.ec("secp384r1");
    public final KeyPair g1 = Keys.p256();
    public final KeyPair g2 = Keys.p256();
    public final KeyPair responder = Keys.p256();
    public final KeyPair psc = Keys.p256();
    public final KeyPair rsaIssuing = Keys.rsa(4096);
    public final SyntheticCtLog ctA1 = new SyntheticCtLog("NIXI-SYNTHETIC CT Log A1", "SYNTHETIC CT Operator A", Keys.p256());
    public final SyntheticCtLog ctB1 = new SyntheticCtLog("NIXI-SYNTHETIC CT Log B1", "SYNTHETIC CT Operator B", Keys.p256());
    public final SyntheticCtLog ctA2 = new SyntheticCtLog("NIXI-SYNTHETIC CT Log A2 (retired)", "SYNTHETIC CT Operator A", Keys.p256());
    public byte[] r1Cert, r0Cert, g1Cert, g2Cert, g2CrossCert, responderCert, pscCert, rsaIssuingCert;
    /** Precertificate Signing CA window: BR 7.1.2.4 prohibits their use from 2026-03-15. */
    public static final Instant PSC_WINDOW_END = Instant.parse("2026-03-15T00:00:00Z");

    public static final Instant ROOT_NB = Instant.parse("2026-01-01T00:00:00Z");
    public static final Instant ROOT_NA = Instant.parse("2046-01-01T00:00:00Z");
    public static final Instant G1_NB = Instant.parse("2026-01-01T00:00:00Z");
    public static final Instant G2_NB = Instant.parse("2026-10-01T00:00:00Z");
    /** G1 may sign until this instant; G2 from G2_WINDOW_START (overlapping rollover). */
    public static final Instant G1_WINDOW_END = Instant.parse("2026-11-01T00:00:00Z");
    public static final Instant G2_WINDOW_START = Instant.parse("2026-10-15T00:00:00Z");

    public SyntheticPki() {
        r1Cert = ca(ROOT_R1, r1, ROOT_R1, r1, ROOT_NB, ROOT_NA, null);
        r0Cert = ca(ROOT_R0, r0, ROOT_R0, r0, ROOT_NB, ROOT_NA, null);
        g1Cert = ca(ISSUING, g1, ROOT_R1, r1, G1_NB, Instant.parse("2031-01-01T00:00:00Z"), 0);
        g2Cert = ca(ISSUING, g2, ROOT_R1, r1, G2_NB, Instant.parse("2031-10-01T00:00:00Z"), 0);
        g2CrossCert = ca(ISSUING, g2, ROOT_R0, r0, G2_NB, Instant.parse("2031-10-01T00:00:00Z"), 0);
        pscCert = new TbsCertBuilder().issuer(ISSUING).subject(PSC).publicKey(psc.getPublic())
                .validity(G1_NB, Instant.parse("2027-01-01T00:00:00Z"))
                .ext(Exts.BC, true, Exts.basicConstraints(true, 0))
                .ext(Exts.KU, true, Exts.keyUsage(org.bouncycastle.asn1.x509.KeyUsage.keyCertSign | org.bouncycastle.asn1.x509.KeyUsage.digitalSignature))
                .ext(Exts.EKU, false, Exts.eku("1.3.6.1.4.1.11129.2.4.4"))
                .ext(Exts.SKI, false, Exts.ski(Exts.keyId(psc.getPublic())))
                .ext(Exts.AKI, false, Exts.aki(Exts.keyId(g1.getPublic())))
                .sign(g1.getPrivate());
        rsaIssuingCert = ca(RSA_ISSUING, rsaIssuing, ROOT_R1, r1, G1_NB, Instant.parse("2031-01-01T00:00:00Z"), 0);
        responderCert = new TbsCertBuilder().issuer(ISSUING).subject(RESPONDER).publicKey(responder.getPublic())
                .validity(Instant.parse("2026-11-01T00:00:00Z"), Instant.parse("2027-11-01T00:00:00Z"))
                .ext(Exts.AKI, false, Exts.aki(Exts.keyId(g2.getPublic())))
                .ext(Exts.SKI, false, Exts.ski(Exts.keyId(responder.getPublic())))
                .ext(Exts.KU, true, Exts.keyUsage(org.bouncycastle.asn1.x509.KeyUsage.digitalSignature))
                .ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.9"))
                .ext(Exts.OCSP_NOCHECK, false, Exts.der(org.bouncycastle.asn1.DERNull.INSTANCE))
                .sign(g2.getPrivate());
    }

    public static byte[] ca(X500Name subject, KeyPair subjectKey, X500Name issuer, KeyPair issuerKey, Instant nb, Instant na, Integer pathLen) {
        TbsCertBuilder b = new TbsCertBuilder().issuer(issuer).subject(subject).publicKey(subjectKey.getPublic()).validity(nb, na)
                .ext(Exts.BC, true, Exts.basicConstraints(true, pathLen))
                .ext(Exts.KU, true, Exts.keyUsage(org.bouncycastle.asn1.x509.KeyUsage.keyCertSign | org.bouncycastle.asn1.x509.KeyUsage.cRLSign
                        | org.bouncycastle.asn1.x509.KeyUsage.digitalSignature))
                .ext(Exts.SKI, false, Exts.ski(Exts.keyId(subjectKey.getPublic())));
        if (!subject.equals(issuer) || subjectKey != issuerKey) {
            b.ext(Exts.AKI, false, Exts.aki(Exts.keyId(issuerKey.getPublic())));
        }
        return b.sign(issuerKey.getPrivate());
    }
}
