package nixi.leafchecker.engine;

import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Form;
import nixi.leafchecker.model.Phase;
import nixi.leafchecker.testkit.DemoFixtures;
import nixi.leafchecker.testkit.Exts;
import nixi.leafchecker.testkit.Keys;
import nixi.leafchecker.testkit.SyntheticPki;
import nixi.leafchecker.testkit.TbsCertBuilder;
import nixi.leafchecker.upstream.LintEngine;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.math.BigInteger;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static nixi.leafchecker.engine.TestEngines.*;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Valid and invalid cases for every activatable (synthetic demo) profile. Runs with the stub engine always, and
 * additionally against the real lint engine when -Dengine.url is set, so valid fixtures must satisfy the upstream
 * linters too.
 */
class ProfileMatrixTest {
    static DemoFixtures fx;
    static final Map<String, Object> REAL = new LinkedHashMap<>();

    @BeforeAll
    static void init() {
        fx = new DemoFixtures(DemoFixtures.locateKeys());
    }

    record Case(String profile, ArtifactType type, Phase phase, Supplier<byte[]> artifact, Verdict expected, String why, Map<String, Object> ctx) {}

    static Instant now() {
        return DemoFixtures.nowSeconds();
    }

    static TbsCertBuilder leafBase(String subject, Duration validity) {
        Instant nb = now().minusSeconds(60);
        return new TbsCertBuilder().issuer(SyntheticPki.ISSUING).subject(subject).signatureAlgorithm(Keys.sigAlgFor(fx.g2Key))
                .validity(nb, nb.plus(validity).minusSeconds(1)).ext(Exts.AKI, false, Exts.aki(Exts.keyId(fx.g2Pub)));
    }

    static TbsCertBuilder codeSigning(KeyPair k) {
        return leafBase("C=IN,ST=Delhi,L=New Delhi,O=SYNTHETIC Demo Software Publisher,CN=SYNTHETIC Demo Software Publisher", Duration.ofDays(365))
                .publicKey(k.getPublic())
                .ext(Exts.KU, true, Exts.keyUsage(KeyUsage.digitalSignature))
                .ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.3"))
                .ext(Exts.CP, false, Exts.policies("2.23.140.1.4.1"))
                .ext(Exts.CDP, false, Exts.cdp(DemoFixtures.CRL_URL))
                .ext(Exts.AIA, false, Exts.aia(DemoFixtures.OCSP_URL, DemoFixtures.CA_ISSUERS_URL));
    }

    static TbsCertBuilder tsa(KeyPair k) {
        return leafBase("C=IN,ST=Delhi,L=New Delhi,O=SYNTHETIC Demo Time Stamping,CN=SYNTHETIC Demo TSA", Duration.ofDays(365))
                .publicKey(k.getPublic())
                .ext(Exts.KU, true, Exts.keyUsage(KeyUsage.digitalSignature))
                .ext(Exts.EKU, true, Exts.eku("1.3.6.1.5.5.7.3.8"))
                .ext(Exts.CP, false, Exts.policies("2.23.140.1.4.2"))
                .ext(Exts.CDP, false, Exts.cdp(DemoFixtures.CRL_URL))
                .ext(Exts.AIA, false, Exts.aia(DemoFixtures.OCSP_URL, DemoFixtures.CA_ISSUERS_URL));
    }

    static TbsCertBuilder tlsClient() {
        return leafBase("C=IN,O=SYNTHETIC Demo Org,CN=SYNTHETIC Demo Client", Duration.ofDays(365)).publicKey(Keys.p256().getPublic())
                .ext(Exts.KU, true, Exts.keyUsage(KeyUsage.digitalSignature))
                .ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.2"))
                .ext(Exts.CDP, false, Exts.cdp(DemoFixtures.CRL_URL));
    }

    static TbsCertBuilder responder() {
        Instant nb = now().minusSeconds(3600);
        return new TbsCertBuilder().issuer(SyntheticPki.ISSUING).subject("C=IN,ST=Delhi,L=New Delhi,O=SYNTHETIC DEMO - NOT TRUSTED,CN=NIXI-SYNTHETIC Demo OCSP Responder 2")
                .publicKey(Keys.p256().getPublic()).signatureAlgorithm(Keys.sigAlgFor(fx.g2Key)).validity(nb, nb.plus(Duration.ofDays(90)))
                .ext(Exts.AKI, false, Exts.aki(Exts.keyId(fx.g2Pub)))
                .ext(Exts.KU, true, Exts.keyUsage(KeyUsage.digitalSignature))
                .ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.9"))
                .ext(Exts.OCSP_NOCHECK, false, Exts.der(DERNull.INSTANCE));
    }

    static TbsCertBuilder subordinate() {
        KeyPair k = Keys.p256();
        Instant nb = now().minusSeconds(60);
        return new TbsCertBuilder().issuer(SyntheticPki.ROOT_R1).subject(SyntheticPki.ORG + ",CN=NIXI-SYNTHETIC Demo Sub CA 3")
                .publicKey(k.getPublic()).signatureAlgorithm(Keys.sigAlgFor(fx.rootKey)).validity(nb, nb.plus(Duration.ofDays(1825)))
                .ext(Exts.BC, true, Exts.basicConstraints(true, 0))
                .ext(Exts.KU, true, Exts.keyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign | KeyUsage.digitalSignature))
                .ext(Exts.SKI, false, Exts.ski(Exts.keyId(k.getPublic())))
                .ext(Exts.AKI, false, Exts.aki(Exts.keyId(DemoFixtures.cert(fx.rootCert).getSubjectPublicKeyInfo().getPublicKeyData().getBytes().length > 0
                        ? keyOf(fx.rootCert) : null)))
                .ext(Exts.CDP, false, Exts.cdp("http://crl.synthetic-demo-nixi.in/root-r1.crl"))
                .ext(Exts.AIA, false, Exts.aia(null, "http://repo.synthetic-demo-nixi.in/root-r1.der"));
    }

    static java.security.PublicKey keyOf(byte[] cert) {
        try {
            return DemoFixtures.x509(cert).getPublicKey();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] root(boolean valid) {
        KeyPair k = Keys.ec("secp384r1");
        Instant nb = now().minusSeconds(60);
        return new TbsCertBuilder().issuer(SyntheticPki.ORG + ",CN=NIXI-SYNTHETIC Demo Root CA R9").subject(SyntheticPki.ORG + ",CN=NIXI-SYNTHETIC Demo Root CA R9")
                .publicKey(k.getPublic()).validity(nb, nb.plus(Duration.ofDays(3650)))
                .ext(Exts.BC, true, Exts.basicConstraints(valid, null))
                .ext(Exts.KU, true, Exts.keyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign))
                .ext(Exts.SKI, false, Exts.ski(Exts.keyId(k.getPublic())))
                .sign(k.getPrivate());
    }

    static byte[] caCrl(boolean valid) {
        Instant t = now().minusSeconds(60);
        var b = new nixi.leafchecker.testkit.CrlBuilder().issuer(SyntheticPki.ROOT_R1).sigAlg(Keys.sigAlgFor(fx.rootKey))
                .times(t, t.plus(Duration.ofDays(valid ? 180 : 400)))
                .ext(Exts.AKI, false, Exts.aki(Exts.keyId(keyOf(fx.rootCert)))).ext(Exts.CRL_NUMBER, false, Exts.crlNumber(3));
        return b.buildTbs();
    }

    static Stream<Arguments> cases() {
        List<Case> c = new ArrayList<>();
        String tls = "synthetic-demo-tls-server-dv";
        c.add(new Case(tls, ArtifactType.PRECERTIFICATE, Phase.PRE_SIGN, () -> fx.tlsServer(Keys.p256().getPublic(), now(), true, 0).buildTbs(), Verdict.PASS, "valid DV precert", Map.of()));
        c.add(new Case(tls, ArtifactType.PRECERTIFICATE, Phase.PRE_SIGN, () -> fx.tlsServer(Keys.p256().getPublic(), now(), true, 0).removeExt(Exts.CP)
                .ext(Exts.CP, false, Exts.policies("2.23.140.1.2.2")).buildTbs(), Verdict.FAIL, "OV policy OID in DV profile", Map.of()));
        String smime = "synthetic-demo-smime-mailbox-strict-signing";
        c.add(new Case(smime, ArtifactType.CERTIFICATE, Phase.PRE_SIGN, () -> fx.smimeStrictSigning(Keys.p256().getPublic(), now(), "alice@synthetic-demo-nixi.in").buildTbs(), Verdict.PASS, "valid strict signing", Map.of()));
        c.add(new Case(smime, ArtifactType.CERTIFICATE, Phase.PRE_SIGN, () -> fx.smimeStrictSigning(Keys.p256().getPublic(), now(), "alice@synthetic-demo-nixi.in")
                .removeExt(Exts.EKU).ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.4", "1.3.6.1.5.5.7.3.2")).buildTbs(), Verdict.FAIL, "strict forbids clientAuth", Map.of()));
        String cs = "synthetic-demo-code-signing";
        c.add(new Case(cs, ArtifactType.CERTIFICATE, Phase.PRE_SIGN, () -> codeSigning(Keys.rsa(3072)).buildTbs(), Verdict.PASS, "valid OV code signing RSA-3072", Map.of()));
        c.add(new Case(cs, ArtifactType.CERTIFICATE, Phase.PRE_SIGN, () -> codeSigning(Keys.rsa(2048)).buildTbs(), Verdict.FAIL, "RSA-2048 below CSBR 3072", Map.of()));
        String tsa = "synthetic-demo-tsa";
        c.add(new Case(tsa, ArtifactType.CERTIFICATE, Phase.PRE_SIGN, () -> tsa(Keys.rsa(3072)).buildTbs(), Verdict.PASS, "valid TSA", Map.of()));
        c.add(new Case(tsa, ArtifactType.CERTIFICATE, Phase.PRE_SIGN, () -> tsa(Keys.rsa(3072)).removeExt(Exts.EKU).ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.8")).buildTbs(),
                Verdict.FAIL, "timeStamping EKU not critical (RFC 3161 2.3)", Map.of()));
        String cl = "synthetic-demo-tls-client";
        c.add(new Case(cl, ArtifactType.CERTIFICATE, Phase.PRE_SIGN, () -> tlsClient().buildTbs(), Verdict.PASS, "valid client auth", Map.of()));
        c.add(new Case(cl, ArtifactType.CERTIFICATE, Phase.PRE_SIGN, () -> tlsClient().removeExt(Exts.EKU).ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.2", "1.3.6.1.5.5.7.3.1")).buildTbs(),
                Verdict.FAIL, "serverAuth forbidden in client profile", Map.of()));
        String rsp = "synthetic-demo-ocsp-responder-cert";
        c.add(new Case(rsp, ArtifactType.CERTIFICATE, Phase.PRE_SIGN, () -> responder().buildTbs(), Verdict.PASS, "valid delegated responder", Map.of()));
        c.add(new Case(rsp, ArtifactType.CERTIFICATE, Phase.PRE_SIGN, () -> responder().removeExt(Exts.OCSP_NOCHECK).buildTbs(), Verdict.FAIL, "missing id-pkix-ocsp-nocheck", Map.of()));
        String sub = "synthetic-demo-subordinate-ca";
        c.add(new Case(sub, ArtifactType.CERTIFICATE, Phase.PRE_SIGN, () -> subordinate().buildTbs(), Verdict.PASS, "valid subordinate CA", Map.of()));
        c.add(new Case(sub, ArtifactType.CERTIFICATE, Phase.PRE_SIGN, () -> subordinate().removeExt(Exts.BC).ext(Exts.BC, false, Exts.basicConstraints(true, 0)).buildTbs(),
                Verdict.FAIL, "basicConstraints not critical", Map.of()));
        String root = "synthetic-demo-root-ca";
        c.add(new Case(root, ArtifactType.CERTIFICATE, Phase.POST_SIGN, () -> root(true), Verdict.PASS, "valid self-signed root", Map.of()));
        c.add(new Case(root, ArtifactType.CERTIFICATE, Phase.POST_SIGN, () -> root(false), Verdict.FAIL, "root with cA=FALSE", Map.of()));
        String crl = "synthetic-demo-subscriber-crl";
        c.add(new Case(crl, ArtifactType.CRL, Phase.PRE_SIGN, () -> fx.subscriberCrlTbs(now(), 12, BigInteger.valueOf(987654321987L)), Verdict.PASS, "valid subscriber CRL",
                Map.of("previousCrlNumber", BigInteger.valueOf(11))));
        c.add(new Case(crl, ArtifactType.CRL, Phase.PRE_SIGN, () -> fx.subscriberCrl(now(), 12).times(now().minusSeconds(60), now().plus(Duration.ofDays(12))).buildTbs(),
                Verdict.FAIL, "nextUpdate more than 10 days", Map.of("previousCrlNumber", BigInteger.valueOf(11))));
        String arl = "synthetic-demo-ca-crl";
        c.add(new Case(arl, ArtifactType.CRL, Phase.PRE_SIGN, () -> caCrl(true), Verdict.PASS, "valid CA CRL", Map.of()));
        c.add(new Case(arl, ArtifactType.CRL, Phase.PRE_SIGN, () -> caCrl(false), Verdict.FAIL, "CA CRL nextUpdate beyond 12 months", Map.of()));
        String ocsp = "synthetic-demo-ocsp-response";
        c.add(new Case(ocsp, ArtifactType.OCSP_RESPONSE, Phase.PRE_SIGN, () -> fx.ocspGood(targetSerial(), now(), true).buildTbs(), Verdict.PASS, "valid delegated OCSP", Map.of("target", true)));
        c.add(new Case(ocsp, ArtifactType.OCSP_RESPONSE, Phase.PRE_SIGN, () -> fx.ocspGood(targetSerial(), now(), true).times(now(), now(), now().plus(Duration.ofDays(11))).buildTbs(),
                Verdict.FAIL, "OCSP validity interval > 10 days", Map.of("target", true)));
        return c.stream().map(x -> Arguments.of(x.profile() + ": " + x.why(), x));
    }

    static byte[] TARGET;

    static BigInteger targetSerial() {
        return DemoFixtures.cert(target()).getSerialNumber().getValue();
    }

    static synchronized byte[] target() {
        if (TARGET == null) {
            TARGET = DemoFixtures.signWith(fx.g2Key, fx.tlsServer(Keys.p256().getPublic(), now(), false, 2).buildTbs());
        }
        return TARGET;
    }

    static LintRequest request(Case c) {
        byte[] a = c.artifact().get();
        Form form = c.phase().requiredForm();
        var targetIn = c.ctx().containsKey("target") ? der(ArtifactType.CERTIFICATE, Form.SIGNED, target()) : null;
        BigInteger prev = (BigInteger) c.ctx().get("previousCrlNumber");
        return new LintRequest(der(c.type(), form, a), c.phase(), c.profile(), null, null, null, targetIn, prev, null, null, true);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("cases")
    void stubEngine(String name, Case c) {
        LintDecision d = TestEngines.engine(new StubEngine(), Clock.systemUTC()).evaluate(request(c), CA);
        Verdict expected = c.expected();
        assertThat(d.verdict()).as(name + " " + d.findings().stream().filter(f -> f.blocking()).toList() + d.indeterminateReasons()).isEqualTo(expected);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("cases")
    void realEngine(String name, Case c) {
        LintEngine pk = TestEngines.realEngineOrNull();
        org.junit.jupiter.api.Assumptions.assumeTrue(pk != null, "set -Dengine.url");
        LintDecision d = TestEngines.engine(pk, Clock.systemUTC()).evaluate(request(c), CA);
        Verdict expected = c.expected();
        assertThat(d.engines()).as(name).allMatch(LintDecision.EngineSummary::completed);
        assertThat(d.verdict()).as(name + " " + d.findings().stream().filter(f -> f.blocking()).map(f -> f.ruleId() + "#" + f.engineFindingId() + ":" + f.message()).toList()
                + d.indeterminateReasons()).isEqualTo(expected);
    }
}
