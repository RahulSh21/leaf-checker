package nixi.leafchecker.testkit;

import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.KeyUsage;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;

/** Builds valid SYNTHETIC artifacts for the demo profiles using the committed demo keys (deploy/demo/keys). */
public final class DemoFixtures {
    public static final String DOMAIN = "www.synthetic-demo-nixi.in";
    public static final String OCSP_URL = "http://ocsp.synthetic-demo-nixi.in";
    public static final String CA_ISSUERS_URL = "http://repo.synthetic-demo-nixi.in/issuing-g2.der";
    public static final String CRL_URL = "http://crl.synthetic-demo-nixi.in/issuing-g2.crl";

    public final PrivateKey g2Key;
    public final PublicKey g2Pub;
    public final byte[] g2Cert;
    public final PrivateKey g1Key;
    public final PublicKey g1Pub;
    public final byte[] g1Cert;
    public final PrivateKey rootKey;
    public final byte[] rootCert;
    public final PrivateKey responderKey;
    public final byte[] responderCert;
    public final PrivateKey rsaKey;
    public final PublicKey rsaPub;
    public final byte[] rsaCert;
    public final PrivateKey pscKey;
    public final PublicKey pscPub;
    public final byte[] pscCert;
    /** SYNTHETIC CT logs pinned in deploy/policy/ct/synthetic-log-list.json: A1 (usable, operator A), B1 (qualified, operator B), A2 (retired). */
    public final SyntheticCtLog ctA1, ctB1, ctA2;

    public DemoFixtures(Path keysDir) {
        try {
            g2Key = readKey(keysDir.resolve("issuing-g2.key.pem"));
            g2Cert = Files.readAllBytes(keysDir.resolve("issuing-g2.cert.der"));
            g2Pub = x509(g2Cert).getPublicKey();
            g1Key = readKey(keysDir.resolve("issuing-g1.key.pem"));
            g1Cert = Files.readAllBytes(keysDir.resolve("issuing-g1.cert.der"));
            g1Pub = x509(g1Cert).getPublicKey();
            rootKey = readKey(keysDir.resolve("root-r1.key.pem"));
            rootCert = Files.readAllBytes(keysDir.resolve("root-r1.cert.der"));
            responderKey = readKey(keysDir.resolve("ocsp-responder.key.pem"));
            responderCert = Files.readAllBytes(keysDir.resolve("ocsp-responder.cert.der"));
            rsaKey = readKey(keysDir.resolve("rsa-issuing.key.pem"));
            rsaCert = Files.readAllBytes(keysDir.resolve("rsa-issuing.cert.der"));
            rsaPub = x509(rsaCert).getPublicKey();
            pscKey = readKey(keysDir.resolve("precert-signing-ca.key.pem"));
            pscCert = Files.readAllBytes(keysDir.resolve("precert-signing-ca.cert.der"));
            pscPub = x509(pscCert).getPublicKey();
            String logList = Files.readString(logListPath(keysDir));
            ctA1 = log(logList, "NIXI-SYNTHETIC CT Log A1", "SYNTHETIC CT Operator A", keysDir.resolve("nixi-synthetic-ct-log-a1.key.pem"));
            ctB1 = log(logList, "NIXI-SYNTHETIC CT Log B1", "SYNTHETIC CT Operator B", keysDir.resolve("nixi-synthetic-ct-log-b1.key.pem"));
            ctA2 = log(logList, "NIXI-SYNTHETIC CT Log A2 (retired)", "SYNTHETIC CT Operator A", keysDir.resolve("nixi-synthetic-ct-log-a2-retired.key.pem"));
        } catch (Exception e) {
            throw new IllegalStateException("cannot load demo keys from " + keysDir, e);
        }
    }

    /** The pinned synthetic CT log list: $NIXI_LINT_POLICY_DIR/ct (container images), else ../../policy/ct beside deploy/demo/keys. */
    static Path logListPath(Path keysDir) {
        String rel = "ct/synthetic-log-list.json";
        String env = System.getenv("NIXI_LINT_POLICY_DIR");
        if (env != null && !env.isBlank() && Files.isRegularFile(Path.of(env).resolve(rel))) {
            return Path.of(env).resolve(rel);
        }
        Path abs = keysDir.toAbsolutePath().normalize();
        if (abs.getParent() != null && abs.getParent().getParent() != null) {
            Path p = abs.getParent().getParent().resolve("policy").resolve(rel);
            if (Files.isRegularFile(p)) {
                return p;
            }
        }
        throw new IllegalStateException("synthetic CT log list not found: set NIXI_LINT_POLICY_DIR or use the repository layout (deploy/demo/keys, deploy/policy)");
    }

    static SyntheticCtLog log(String logList, String description, String operator, Path keyFile) throws Exception {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("\"description\": \"" + java.util.regex.Pattern.quote(description)
                + "\", \"log_id\": \"[^\"]+\", \"key\": \"([^\"]+)\"").matcher(logList);
        if (!m.find()) {
            throw new IllegalStateException("log " + description + " not in the synthetic log list");
        }
        PublicKey pub = KeyFactory.getInstance("EC").generatePublic(new java.security.spec.X509EncodedKeySpec(Base64.getDecoder().decode(m.group(1))));
        return new SyntheticCtLog(description, operator, pub, readKey(keyFile));
    }

    /**
     * Final certificate TBS for {@code precert}: poison removed and real SCTs from the pinned synthetic logs A1 and B1
     * (plus A2 when {@code logs} = 3), signed over the final TBS and the issuer key per RFC 6962 3.2.
     */
    public TbsCertBuilder finalWithRealScts(TbsCertBuilder precert, PublicKey issuerKey, int logs) {
        long ts = Instant.now().minusSeconds(5).toEpochMilli();
        SyntheticCtLog[] l = logs >= 3 ? new SyntheticCtLog[]{ctA1, ctB1, ctA2} : logs == 1 ? new SyntheticCtLog[]{ctA1} : new SyntheticCtLog[]{ctA1, ctB1};
        return SyntheticCtLog.finalWithScts(precert, issuerKey.getEncoded(), ts, l);
    }

    /** Finds deploy/demo/keys by walking up from the working directory. */
    public static Path locateKeys() {
        Path p = Path.of("").toAbsolutePath();
        while (p != null) {
            Path k = p.resolve("deploy/demo/keys");
            if (Files.isDirectory(k)) {
                return k;
            }
            p = p.getParent();
        }
        throw new IllegalStateException("deploy/demo/keys not found");
    }

    public static Path locatePolicy() {
        return locateKeys().getParent().getParent().resolve("policy");
    }

    public static X509Certificate x509(byte[] der) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new java.io.ByteArrayInputStream(der));
    }

    static PrivateKey readKey(Path p) throws Exception {
        String s = Files.readString(p);
        String b64 = s.substring(s.indexOf("-----BEGIN PRIVATE KEY-----") + 27, s.indexOf("-----END PRIVATE KEY-----")).replaceAll("\\s+", "");
        byte[] der = Base64.getDecoder().decode(b64);
        for (String alg : new String[]{"EC", "RSA", "Ed25519"}) {
            try {
                return KeyFactory.getInstance(alg).generatePrivate(new PKCS8EncodedKeySpec(der));
            } catch (Exception ignored) {
                // try next
            }
        }
        throw new IllegalArgumentException("unsupported key " + p);
    }

    public static Instant nowSeconds() {
        return Instant.now().truncatedTo(ChronoUnit.SECONDS);
    }

    /** A valid DV TLS server TBS for the synthetic demo profile; precert adds the poison, final adds {@code scts} SCTs. */
    public TbsCertBuilder tlsServer(PublicKey subjectKey, Instant now, boolean precert, int scts) {
        Instant nb = now.minusSeconds(60);
        TbsCertBuilder b = new TbsCertBuilder().issuer(SyntheticPki.ISSUING).subject("CN=" + DOMAIN).publicKey(subjectKey)
                .signatureAlgorithm(Keys.sigAlgFor(g2Key))
                .validity(nb, nb.plus(Duration.ofDays(90)).minusSeconds(1))
                .ext(Exts.AKI, false, Exts.aki(Exts.keyId(g2Pub)))
                .ext(Exts.AIA, false, Exts.aia(OCSP_URL, CA_ISSUERS_URL))
                .ext(Exts.CP, false, Exts.policies("2.23.140.1.2.1"))
                .ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.1"))
                .ext(Exts.KU, true, Exts.keyUsage(KeyUsage.digitalSignature))
                .ext(Exts.SAN, false, Exts.sanDns(DOMAIN, "synthetic-demo-nixi.in"))
                .ext(Exts.CDP, false, Exts.cdp(CRL_URL));
        if (precert) {
            b.ext(Exts.POISON, true, Exts.poison());
        } else if (scts > 0) {
            b.ext(Exts.SCT, false, Exts.sctList(scts));
        }
        return b;
    }

    /** Final certificate TBS derived from a precertificate TBS by replacing the poison with an SCT list (RFC 6962 3.1). */
    public static TbsCertBuilder finalFromPrecert(TbsCertBuilder precert, int scts) {
        TbsCertBuilder f = precert.copy();
        f.removeExt(Exts.POISON);
        f.ext(Exts.SCT, false, Exts.sctList(scts));
        return f;
    }

    public TbsCertBuilder smimeStrictSigning(PublicKey subjectKey, Instant now, String mailbox) {
        Instant nb = now.minusSeconds(60);
        return new TbsCertBuilder().issuer(SyntheticPki.ISSUING).subject("CN=" + mailbox).publicKey(subjectKey)
                .signatureAlgorithm(Keys.sigAlgFor(g2Key)).validity(nb, nb.plus(Duration.ofDays(365)))
                .ext(Exts.AKI, false, Exts.aki(Exts.keyId(g2Pub)))
                .ext(Exts.KU, true, Exts.keyUsage(KeyUsage.digitalSignature))
                .ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.4"))
                .ext(Exts.CP, false, Exts.policies("2.23.140.1.5.1.3"))
                .ext(Exts.SAN, false, Exts.sanEmail(mailbox))
                .ext(Exts.CDP, false, Exts.cdp(CRL_URL))
                .ext(Exts.AIA, false, Exts.aia(null, CA_ISSUERS_URL));
    }

    public byte[] subscriberCrlTbs(Instant now, long crlNumber, BigInteger... revoked) {
        CrlBuilder c = new CrlBuilder().issuer(SyntheticPki.ISSUING).sigAlg(Keys.sigAlgFor(g2Key))
                .times(now.minusSeconds(60), now.minusSeconds(60).plus(Duration.ofDays(7)))
                .ext(Exts.AKI, false, Exts.aki(Exts.keyId(g2Pub)))
                .ext(Exts.CRL_NUMBER, false, Exts.crlNumber(crlNumber));
        for (BigInteger s : revoked) {
            c.revoke(s, now.minusSeconds(3600), 4); // before thisUpdate
        }
        return c.buildTbs();
    }

    public CrlBuilder subscriberCrl(Instant now, long crlNumber) {
        return new CrlBuilder().issuer(SyntheticPki.ISSUING).sigAlg(Keys.sigAlgFor(g2Key))
                .times(now.minusSeconds(60), now.minusSeconds(60).plus(Duration.ofDays(7)))
                .ext(Exts.AKI, false, Exts.aki(Exts.keyId(g2Pub)))
                .ext(Exts.CRL_NUMBER, false, Exts.crlNumber(crlNumber));
    }

    public OcspBuilder ocspGood(BigInteger serial, Instant now, boolean delegated) {
        OcspBuilder o = new OcspBuilder().issuer(g2Cert).serial(serial).times(now.minusSeconds(30), now.minusSeconds(60), now.minusSeconds(60).plus(Duration.ofDays(4)));
        if (delegated) {
            o.delegatedResponder(responderCert);
        }
        return o;
    }

    public static byte[] signWith(PrivateKey key, byte[] tbs) {
        return TbsCertBuilder.assemble(tbs, Keys.sigAlgFor(key), Keys.sign(key, tbs));
    }

    public static Certificate cert(byte[] der) {
        return Certificate.getInstance(der);
    }

    public static KeyPair subscriberKey() {
        return Keys.p256();
    }

    static byte[] nullDer() {
        return Exts.der(DERNull.INSTANCE);
    }
}
