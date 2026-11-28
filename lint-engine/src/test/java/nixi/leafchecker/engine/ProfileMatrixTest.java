package nixi.leafchecker.engine;

import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Form;
import nixi.leafchecker.model.Phase;
import nixi.leafchecker.testkit.DemoFixtures;
import nixi.leafchecker.testkit.Exts;
import nixi.leafchecker.testkit.Keys;
import nixi.leafchecker.testkit.ProfileFixtures;
import nixi.leafchecker.testkit.ProfileFixtures.Generation;
import nixi.leafchecker.testkit.ProfileFixtures.SmimeType;
import nixi.leafchecker.testkit.ProfileFixtures.TlsType;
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
import static nixi.leafchecker.testkit.ProfileFixtures.*;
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
        LintEngine real = TestEngines.realEngineOrNull();
        if (real != null) {
            // warm up the external linters (first request loads their rule sets) so the first case does not time out
            TestEngines.engine(real, Clock.systemUTC()).evaluate(new LintRequest(der(ArtifactType.PRECERTIFICATE, Form.TBS,
                    fx.tlsServer(Keys.p256().getPublic(), now(), true, 0).buildTbs()), Phase.PRE_SIGN, SD + "tls-server-dv", null, null, null, null, null, null, null, false), CA);
        }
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

    /** A Precertificate Signing CA certificate per BR 7.1.2.4 (structure valid; the profile is retired). */
    static TbsCertBuilder pscCert() {
        KeyPair k = Keys.p256();
        Instant nb = now().minusSeconds(60);
        return new TbsCertBuilder().issuer(SyntheticPki.ISSUING).subject(SyntheticPki.ORG + ",CN=NIXI-SYNTHETIC Demo PSC 2")
                .publicKey(k.getPublic()).signatureAlgorithm(Keys.sigAlgFor(fx.g2Key)).validity(nb, nb.plus(Duration.ofDays(365)))
                .ext(Exts.AKI, false, Exts.aki(Exts.keyId(fx.g2Pub)))
                .ext(Exts.BC, true, Exts.basicConstraints(true, 0))
                .ext(Exts.CP, false, Exts.policies("2.23.140.1.2.1"))
                .ext(Exts.CDP, false, Exts.cdp(DemoFixtures.CRL_URL))
                .ext(Exts.KU, true, Exts.keyUsage(KeyUsage.keyCertSign | KeyUsage.digitalSignature))
                .ext(Exts.SKI, false, Exts.ski(Exts.keyId(k.getPublic())))
                .ext(Exts.EKU, false, Exts.eku("1.3.6.1.4.1.11129.2.4.4"));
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

    static final String SD = "synthetic-demo-";

    static Case pass(String p, ArtifactType t, Supplier<byte[]> a, String why) {
        return new Case(SD + p, t, Phase.PRE_SIGN, a, Verdict.PASS, why, Map.of());
    }

    static Case fail(String p, ArtifactType t, Supplier<byte[]> a, String why) {
        return new Case(SD + p, t, Phase.PRE_SIGN, a, Verdict.FAIL, why, Map.of());
    }

    static Case cert(String p, Verdict v, Supplier<TbsCertBuilder> b, String why) {
        return new Case(SD + p, ArtifactType.CERTIFICATE, Phase.PRE_SIGN, () -> b.get().buildTbs(), v, why, Map.of());
    }

    /** A signed precertificate and the matching final TBS with real SCTs from the pinned synthetic logs. */
    record CtPair(byte[] precert, byte[] finalTbs) {}

    static CtPair ctPair(TbsCertBuilder pre, java.util.function.UnaryOperator<TbsCertBuilder> finalEdit, int logs) {
        byte[] preSigned = DemoFixtures.signWith(fx.g2Key, pre.buildTbs());
        TbsCertBuilder f = finalEdit.apply(fx.finalWithRealScts(pre, fx.g2Pub, logs));
        return new CtPair(preSigned, f.buildTbs());
    }

    static Case finalCert(String p, Verdict v, Supplier<CtPair> pair, String why) {
        CtPair[] holder = new CtPair[1];
        Supplier<CtPair> once = () -> holder[0] != null ? holder[0] : (holder[0] = pair.get());
        return new Case(SD + p, ArtifactType.CERTIFICATE, Phase.PRE_SIGN, () -> once.get().finalTbs(), v, why,
                Map.of("precert", (Supplier<byte[]>) () -> once.get().precert()));
    }

    static org.bouncycastle.asn1.x509.AlgorithmIdentifier pssSalt(int salt) {
        var sha256 = new org.bouncycastle.asn1.x509.AlgorithmIdentifier(org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha256, DERNull.INSTANCE);
        return new org.bouncycastle.asn1.x509.AlgorithmIdentifier(org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers.id_RSASSA_PSS,
                new org.bouncycastle.asn1.pkcs.RSASSAPSSparams(sha256,
                        new org.bouncycastle.asn1.x509.AlgorithmIdentifier(org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers.id_mgf1, sha256),
                        new org.bouncycastle.asn1.ASN1Integer(salt), org.bouncycastle.asn1.pkcs.RSASSAPSSparams.DEFAULT_TRAILER_FIELD));
    }

    static TbsCertBuilder subject(TbsCertBuilder b, String... kv) {
        return b.subject(ProfileFixtures.name(kv));
    }

    static Stream<Arguments> cases() {
        ProfileFixtures pf = new ProfileFixtures(fx);
        List<Case> c = new ArrayList<>();
        String D = DemoFixtures.DOMAIN;
        // ---------------------------------------------------------------- TLS server: DV / OV / IV / EV
        for (TlsType t : TlsType.values()) {
            String p = ProfileFixtures.tlsProfile(t);
            c.add(pass(p, ArtifactType.PRECERTIFICATE, () -> pf.tls(t, Keys.p256().getPublic(), now(), true).buildTbs(), "valid " + t + " precert"));
            c.add(pass(p, ArtifactType.PRECERTIFICATE, () -> pf.tls(t, Keys.rsa(2048).getPublic(), now(), true).buildTbs(), "valid " + t + " precert, RSA-2048 subscriber key"));
            c.add(finalCert(p, Verdict.PASS, () -> ctPair(pf.tls(t, Keys.p256().getPublic(), now(), true), f -> f, 2), "valid " + t + " final cert with 2 verified SCTs"));
            c.add(fail(p, ArtifactType.PRECERTIFICATE, () -> pf.tls(t, Keys.p256().getPublic(), now(), true)
                    .validity(now().minusSeconds(60), now().plus(Duration.ofDays(201))).buildTbs(), t + " validity 201 days > 200 (BR 6.3.2 from 2026-03-15)"));
            c.add(fail(p, ArtifactType.PRECERTIFICATE, () -> pf.tls(t, Keys.p256().getPublic(), now(), true)
                    .replaceExt(Exts.EKU, false, Exts.eku(ProfileFixtures.SERVER_AUTH, ProfileFixtures.CODE_SIGNING)).buildTbs(), t + " codeSigning EKU in TLS cert"));
            TlsType other = t == TlsType.DV ? TlsType.OV : TlsType.DV;
            c.add(fail(p, ArtifactType.PRECERTIFICATE, () -> pf.tls(t, Keys.p256().getPublic(), now(), true)
                    .replaceExt(Exts.CP, false, Exts.policies(ProfileFixtures.tlsPolicyOid(other))).buildTbs(), other + " policy OID in " + t + " profile"));
        }
        c.add(fail("tls-server-dv", ArtifactType.PRECERTIFICATE, () -> subject(pf.tls(TlsType.DV, Keys.p256().getPublic(), now(), true), C, "IN", O, "Org", CN, D).buildTbs(),
                "organizationName in DV subject"));
        c.add(fail("tls-server-ov", ArtifactType.PRECERTIFICATE, () -> subject(pf.tls(TlsType.OV, Keys.p256().getPublic(), now(), true), C, "IN", L, "New Delhi", CN, D).buildTbs(),
                "OV subject without organizationName"));
        c.add(fail("tls-server-ov", ArtifactType.PRECERTIFICATE, () -> subject(pf.tls(TlsType.OV, Keys.p256().getPublic(), now(), true),
                C, "IN", L, "New Delhi", O, ProfileFixtures.ORG, OU, "IT", CN, D).buildTbs(), "organizationalUnitName in OV subject"));
        c.add(fail("tls-server-ov", ArtifactType.PRECERTIFICATE, () -> subject(pf.tls(TlsType.OV, Keys.p256().getPublic(), now(), true),
                C, "IN", O, ProfileFixtures.ORG, CN, D).buildTbs(), "OV subject without locality or state"));
        c.add(fail("tls-server-iv", ArtifactType.PRECERTIFICATE, () -> subject(pf.tls(TlsType.IV, Keys.p256().getPublic(), now(), true),
                C, "IN", L, "New Delhi", SURNAME, "Rao", CN, D).buildTbs(), "IV subject without givenName"));
        c.add(fail("tls-server-ev", ArtifactType.PRECERTIFICATE, () -> subject(pf.tls(TlsType.EV, Keys.p256().getPublic(), now(), true),
                C, "IN", L, "New Delhi", O, ProfileFixtures.ORG, CN, D, BUSINESS_CATEGORY, "Private Company", JUR_C, "IN", SERIAL, ProfileFixtures.ORG_REG).buildTbs(),
                "EV businessCategory not one of the four EVG values"));
        c.add(fail("tls-server-ev", ArtifactType.PRECERTIFICATE, () -> subject(pf.tls(TlsType.EV, Keys.p256().getPublic(), now(), true),
                C, "IN", L, "New Delhi", O, ProfileFixtures.ORG, CN, D, BUSINESS_CATEGORY, "Private Organization", JUR_C, "IN").buildTbs(),
                "EV subject without serialNumber"));
        c.add(fail("tls-server-ev", ArtifactType.PRECERTIFICATE, () -> pf.tls(TlsType.EV, Keys.p256().getPublic(), now(), true)
                .replaceExt(Exts.SAN, false, Exts.sanDns(D, "*.synthetic-demo-nixi.in")).buildTbs(), "wildcard dNSName in EV certificate"));
        c.add(pass("tls-server-ov", ArtifactType.PRECERTIFICATE, () -> pf.tls(TlsType.OV, Keys.p256().getPublic(), now(), true)
                .replaceExt(Exts.SAN, false, Exts.sanDns(D, "*.synthetic-demo-nixi.in")).buildTbs(), "wildcard dNSName in OV certificate"));
        // ---------------------------------------------------------------- Certificate Transparency
        String dv = "tls-server-dv";
        c.add(finalCert(dv, Verdict.FAIL, () -> ctPair(pf.tls(TlsType.DV, Keys.p256().getPublic(), now(), true), f -> f, 1), "only 1 SCT"));
        c.add(finalCert(dv, Verdict.FAIL, () -> ctPair(pf.tls(TlsType.DV, Keys.p256().getPublic(), now(), true),
                f -> f.replaceExt(Exts.SCT, false, Exts.sctList(2)), 2), "2 structurally valid but unsigned (forged) SCTs"));
        c.add(finalCert(dv, Verdict.FAIL, () -> ctPair(pf.tls(TlsType.DV, Keys.p256().getPublic(), now(), true),
                f -> f.replaceExt(Exts.SAN, false, Exts.sanDns("other.synthetic-demo-nixi.in")), 2), "SAN changed after SCTs were issued"));
        c.add(new Case(SD + dv, ArtifactType.CERTIFICATE, Phase.PRE_SIGN, () -> fx.finalWithRealScts(pf.tls(TlsType.DV, Keys.p256().getPublic(), now(), true), fx.g2Pub, 2).buildTbs(),
                Verdict.INDETERMINATE, "final cert without its precertificate", Map.of()));
        c.add(fail(dv, ArtifactType.CERTIFICATE, () -> pf.tls(TlsType.DV, Keys.p256().getPublic(), now(), false).buildTbs(), "final cert without SCTs"));
        // ---------------------------------------------------------------- RSASSA-PSS
        for (int bits : new int[]{256, 384, 512}) {
            c.add(pass("tls-server-ov", ArtifactType.PRECERTIFICATE, () -> pf.tlsRsaPss(TlsType.OV, Keys.p256().getPublic(), now(), true, bits).buildTbs(),
                    "RSASSA-PSS SHA-" + bits + " precert from RSA issuing CA"));
        }
        c.add(fail("tls-server-ov", ArtifactType.PRECERTIFICATE, () -> pf.tlsRsaPss(TlsType.OV, Keys.p256().getPublic(), now(), true, 256)
                .signatureAlgorithm(pssSalt(20)).buildTbs(), "RSASSA-PSS with salt 20 (not a BR 7.1.3.2.1 encoding)"));
        c.add(fail("tls-server-ov", ArtifactType.PRECERTIFICATE, () -> pf.tls(TlsType.OV, Keys.p256().getPublic(), now(), true)
                .signatureAlgorithm(Keys.pss(256)).buildTbs(), "RSASSA-PSS declared for an ECDSA issuing CA"));
        // ---------------------------------------------------------------- Precertificate Signing CA (BR 7.1.2.4, retired 2026-03-15)
        c.add(cert("precert-signing-ca", Verdict.FAIL, ProfileMatrixTest::pscCert, "PSC profile MUST NOT be used from 2026-03-15"));
        c.add(fail(dv, ArtifactType.PRECERTIFICATE, () -> pf.tls(TlsType.DV, Keys.p256().getPublic(), now(), true).issuer(SyntheticPki.PSC)
                .replaceExt(Exts.AKI, false, Exts.aki(Exts.keyId(fx.pscPub))).signatureAlgorithm(Keys.sigAlgFor(fx.pscKey)).buildTbs(),
                "precertificate from a Precertificate Signing CA after 2026-03-15"));
        // ---------------------------------------------------------------- Code signing (CSBR)
        for (boolean ev : new boolean[]{false, true}) {
            String p = ev ? "code-signing-ev" : "code-signing-ov";
            c.add(cert(p, Verdict.PASS, () -> pf.codeSigning(ev, Keys.rsa(3072), now()), "valid " + p + " RSA-3072"));
            c.add(cert(p, Verdict.PASS, () -> pf.codeSigning(ev, Keys.p256(), now()), "valid " + p + " P-256"));
            c.add(cert(p, Verdict.FAIL, () -> pf.codeSigning(ev, Keys.rsa(2048), now()), "RSA-2048 below CSBR 3072"));
            c.add(cert(p, Verdict.FAIL, () -> pf.codeSigning(ev, Keys.p256(), now()).validity(now().minusSeconds(60), now().plus(Duration.ofDays(461))), "validity 461 days > 460"));
            c.add(cert(p, Verdict.FAIL, () -> pf.codeSigning(ev, Keys.p256(), now()).replaceExt(Exts.EKU, false, Exts.eku(ProfileFixtures.CODE_SIGNING, ProfileFixtures.SERVER_AUTH)), "serverAuth EKU"));
            c.add(cert(p, Verdict.FAIL, () -> pf.codeSigning(ev, Keys.p256(), now()).removeExt(Exts.AIA), "missing authorityInformationAccess"));
            c.add(cert(p, Verdict.FAIL, () -> pf.codeSigning(ev, Keys.p256(), now()).removeExt(Exts.CDP), "missing cRLDistributionPoints"));
            c.add(cert(p, Verdict.FAIL, () -> pf.codeSigning(ev, Keys.p256(), now()).replaceExt(Exts.KU, false, Exts.keyUsage(KeyUsage.digitalSignature)), "keyUsage not critical"));
            c.add(cert(p, Verdict.FAIL, () -> pf.codeSigning(ev, Keys.p256(), now()).replaceExt(Exts.CP, false, Exts.policies(ev ? "2.23.140.1.4.1" : "2.23.140.1.3")),
                    (ev ? "non-EV" : "EV") + " policy OID in " + p));
        }
        c.add(cert("code-signing-ev", Verdict.FAIL, () -> subject(pf.codeSigning(true, Keys.p256(), now()), C, "IN", L, "New Delhi", O, ProfileFixtures.ORG, CN, ProfileFixtures.ORG,
                BUSINESS_CATEGORY, "Private Organization", JUR_C, "IN"), "EV code signing subject without serialNumber"));
        c.add(cert("code-signing-ov", Verdict.FAIL, () -> subject(pf.codeSigning(false, Keys.p256(), now()), C, "IN", L, "New Delhi", CN, ProfileFixtures.ORG),
                "code signing subject without organizationName"));
        // ---------------------------------------------------------------- Timestamping
        c.add(cert("tsa", Verdict.PASS, () -> pf.tsa(Keys.rsa(3072), now()), "valid TSA"));
        c.add(cert("tsa", Verdict.FAIL, () -> pf.tsa(Keys.rsa(3072), now()).replaceExt(Exts.EKU, false, Exts.eku(ProfileFixtures.TIME_STAMPING)), "timeStamping EKU not critical"));
        c.add(cert("tsa", Verdict.FAIL, () -> pf.tsa(Keys.rsa(3072), now()).replaceExt(Exts.EKU, true, Exts.eku(ProfileFixtures.TIME_STAMPING, ProfileFixtures.SERVER_AUTH)), "serverAuth in TSA EKU"));
        // ---------------------------------------------------------------- S/MIME: 4 validation types x 3 generations
        for (SmimeType t : SmimeType.values()) {
            for (Generation g : Generation.values()) {
                String p = ProfileFixtures.smimeProfile(t, g);
                c.add(cert(p, Verdict.PASS, () -> pf.smime(t, g, Keys.p256(), now()), "valid " + p));
                c.add(cert(p, Verdict.FAIL, () -> pf.smime(t, g, Keys.p256(), now()).replaceExt(Exts.EKU, false, Exts.eku(ProfileFixtures.EMAIL_PROTECTION, ProfileFixtures.SERVER_AUTH)),
                        "serverAuth EKU in S/MIME"));
                Generation og = g == Generation.STRICT ? Generation.LEGACY : Generation.STRICT;
                c.add(cert(p, Verdict.FAIL, () -> pf.smime(t, g, Keys.p256(), now()).replaceExt(Exts.CP, false, Exts.policies(ProfileFixtures.smimePolicyOid(t, og))),
                        og + " policy OID in " + p));
                c.add(cert(p, Verdict.FAIL, () -> pf.smime(t, g, Keys.p256(), now()).replaceExt(Exts.SAN, false, Exts.sanDns(D)), "dNSName instead of a mailbox"));
                c.add(cert(p, g == Generation.STRICT ? Verdict.FAIL : Verdict.PASS,
                        () -> pf.smime(t, g, Keys.p256(), now()).replaceExt(Exts.EKU, false, Exts.eku(ProfileFixtures.EMAIL_PROTECTION, "1.3.6.1.5.5.7.3.2")),
                        "emailProtection + clientAuth (" + (g == Generation.STRICT ? "Strict: forbidden" : "permitted") + ")"));
                c.add(cert(p, g == Generation.LEGACY ? Verdict.PASS : Verdict.FAIL,
                        () -> pf.smime(t, g, Keys.p256(), now()).validity(now().minusSeconds(60), now().plus(Duration.ofDays(1000))),
                        "1000-day validity (" + (g == Generation.LEGACY ? "Legacy max 1185" : "max 825") + ")"));
                c.add(cert(p, Verdict.PASS, () -> {
                    KeyPair k = Keys.rsa(2048);
                    return pf.smime(t, g, k, now()).replaceExt(Exts.KU, true, Exts.keyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));
                }, "RSA dual-use keyUsage"));
                c.add(cert(p, g == Generation.STRICT ? Verdict.FAIL : Verdict.PASS, () -> {
                    KeyPair k = Keys.rsa(2048);
                    return pf.smime(t, g, k, now()).replaceExt(Exts.KU, true, Exts.keyUsage(KeyUsage.keyEncipherment | KeyUsage.dataEncipherment));
                }, "RSA keyEncipherment + dataEncipherment (" + (g == Generation.STRICT ? "Strict: forbidden" : "permitted") + ")"));
            }
        }
        for (Generation g : Generation.values()) {
            String gen = g.name().toLowerCase(java.util.Locale.ROOT);
            c.add(cert("smime-mv-" + gen, Verdict.FAIL, () -> subject(pf.smime(SmimeType.MV, g, Keys.p256(), now()), O, ProfileFixtures.ORG, CN, ProfileFixtures.MAILBOX),
                    "organizationName in mailbox-validated subject"));
            c.add(cert("smime-mv-" + gen, Verdict.FAIL, () -> subject(pf.smime(SmimeType.MV, g, Keys.p256(), now()), CN, "Asha Rao"), "mailbox-validated commonName is not the mailbox"));
            c.add(cert("smime-ov-" + gen, Verdict.FAIL, () -> subject(pf.smime(SmimeType.OV, g, Keys.p256(), now()), C, "IN", O, ProfileFixtures.ORG, CN, ProfileFixtures.ORG),
                    "organization-validated subject without organizationIdentifier"));
            c.add(cert("smime-iv-" + gen, Verdict.FAIL, () -> subject(pf.smime(SmimeType.IV, g, Keys.p256(), now()), C, "IN", O, ProfileFixtures.ORG, GIVEN, "Asha", SURNAME, "Rao", CN, "Asha Rao"),
                    "organizationName in individual-validated subject"));
            c.add(cert("smime-sv-" + gen, g == Generation.LEGACY ? Verdict.PASS : Verdict.FAIL,
                    () -> subject(pf.smime(SmimeType.SV, g, Keys.p256(), now()), C, "IN", O, ProfileFixtures.ORG, ORG_ID, "NTRIN-" + ProfileFixtures.ORG_REG, CN, ProfileFixtures.MAILBOX),
                    "sponsor-validated subject without personal name or pseudonym"));
        }
        // ---------------------------------------------------------------- other profiles
        String cl = SD + "tls-client";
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
        // SBR 7.1.6.1: Legacy Generation issuance is prohibited from 2025-07-15, so every Legacy issuance today must FAIL.
        List<Case> out = c.stream().map(x -> x.profile().contains("smime-") && x.profile().endsWith("-legacy") && x.expected() != Verdict.FAIL
                ? new Case(x.profile(), x.type(), x.phase(), x.artifact(), Verdict.FAIL, x.why() + " [Legacy issuance prohibited since 2025-07-15]", x.ctx()) : x).toList();
        return out.stream().map(x -> Arguments.of(x.profile() + ": " + x.why(), x));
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
        @SuppressWarnings("unchecked")
        Supplier<byte[]> pre = (Supplier<byte[]>) c.ctx().get("precert");
        var preIn = pre == null ? null : der(ArtifactType.PRECERTIFICATE, Form.SIGNED, pre.get());
        return new LintRequest(der(c.type(), form, a), c.phase(), c.profile(), null, null, preIn, targetIn, prev, null, null, true);
    }

    /** Appends case, verdict and blocking rule ids to target/profile-matrix-{engine}.tsv (evidence for the verification report). */
    static synchronized void report(String engine, String name, LintDecision d) {
        try {
            java.nio.file.Path f = java.nio.file.Path.of("target", "profile-matrix-" + engine + ".tsv");
            String blocking = d.findings().stream().filter(x -> x.blocking())
                    .map(x -> x.ruleId() + (x.engineFindingId() == null ? "" : "#" + x.engineFindingId())).distinct().sorted()
                    .collect(java.util.stream.Collectors.joining(","));
            java.nio.file.Files.writeString(f, name + "\t" + d.verdict() + "\t" + blocking + "\t" + String.join("; ", d.indeterminateReasons()) + "\n",
                    java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("cases")
    void stubEngine(String name, Case c) {
        LintDecision d = TestEngines.engine(new StubEngine(), Clock.systemUTC()).evaluate(request(c), CA);
        Verdict expected = c.expected();
        report("stub", name, d);
        if (c.profile().contains("smime-") && c.profile().endsWith("-legacy")) {
            assertThat(d.findings()).as(name).anyMatch(f -> f.blocking() && f.ruleId().equals("POLICY-PROFILE-RETIRED"));
        }
        assertThat(d.verdict()).as(name + " " + d.findings().stream().filter(f -> f.blocking()).toList() + d.indeterminateReasons()).isEqualTo(expected);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("cases")
    void realEngine(String name, Case c) {
        LintEngine pk = TestEngines.realEngineOrNull();
        org.junit.jupiter.api.Assumptions.assumeTrue(pk != null, "set -Dengine.url");
        LintDecision d = TestEngines.engine(pk, Clock.systemUTC()).evaluate(request(c), CA);
        Verdict expected = c.expected();
        report("real", name, d);
        assertThat(d.engines()).as(name).allMatch(LintDecision.EngineSummary::completed);
        assertThat(d.verdict()).as(name + " " + d.findings().stream().filter(f -> f.blocking()).map(f -> f.ruleId() + "#" + f.engineFindingId() + ":" + f.message()).toList()
                + d.indeterminateReasons()).isEqualTo(expected);
    }
}
