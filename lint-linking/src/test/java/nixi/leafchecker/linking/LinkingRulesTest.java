package nixi.leafchecker.linking;

import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Form;
import nixi.leafchecker.model.Hashes;
import nixi.leafchecker.model.ParsedArtifact;
import nixi.leafchecker.model.ParsedCertificate;
import nixi.leafchecker.model.Phase;
import nixi.leafchecker.rules.ContextKey;
import nixi.leafchecker.rules.IssuerContext;
import nixi.leafchecker.rules.Rule;
import nixi.leafchecker.rules.RuleContext;
import nixi.leafchecker.rules.RuleParams;
import nixi.leafchecker.rules.RuleStatus;
import nixi.leafchecker.testkit.DemoFixtures;
import nixi.leafchecker.testkit.Exts;
import nixi.leafchecker.testkit.Keys;
import nixi.leafchecker.testkit.OcspBuilder;
import nixi.leafchecker.testkit.Parse;
import nixi.leafchecker.testkit.SyntheticPki;
import nixi.leafchecker.testkit.TbsCertBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.math.BigInteger;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static nixi.leafchecker.linking.LinkingRules.*;
import static org.assertj.core.api.Assertions.assertThat;

class LinkingRulesTest {
    static SyntheticPki pki;
    static IssuerBundle bundle;
    static final String PROFILE = "p-tls";
    static final Instant NOW = Instant.parse("2026-11-20T10:00:00Z");
    static final Instant OVERLAP = Instant.parse("2026-10-20T10:00:00Z");
    final IssuerResolver resolver = new IssuerResolver();

    static IssuerBundle.Entry entry(String name, byte[] der, IssuerBundle.Role role, Set<String> profiles, Instant from, Instant until) throws Exception {
        return new IssuerBundle.Entry(name, Hashes.sha256Hex(der), role, DemoFixtures.x509(der), Parse.cert(der, Form.SIGNED), profiles, from, until);
    }

    @BeforeAll
    static void init() throws Exception {
        pki = new SyntheticPki();
        bundle = new IssuerBundle("t", "1", "d", true, List.of(
                entry("R1", pki.r1Cert, IssuerBundle.Role.ROOT, Set.of(), null, null),
                entry("R0", pki.r0Cert, IssuerBundle.Role.ROOT, Set.of(), null, null),
                entry("G1", pki.g1Cert, IssuerBundle.Role.INTERMEDIATE, Set.of(PROFILE), Instant.parse("2026-01-01T00:00:00Z"), SyntheticPki.G1_WINDOW_END),
                entry("G2", pki.g2Cert, IssuerBundle.Role.INTERMEDIATE, Set.of(PROFILE), SyntheticPki.G2_WINDOW_START, null),
                entry("G2x", pki.g2CrossCert, IssuerBundle.Role.CROSS, Set.of(PROFILE), SyntheticPki.G2_WINDOW_START, null),
                entry("RSP", pki.responderCert, IssuerBundle.Role.OCSP_RESPONDER, Set.of(), null, null)));
    }

    @Test
    void everyDeclaredTestExists() throws Exception {
        for (Rule r : LinkingRules.all()) {
            for (String t : r.descriptor().tests()) {
                String[] parts = t.split("#");
                assertThat(Arrays.stream(Class.forName(parts[0]).getDeclaredMethods()).map(Method::getName)).as(t).contains(parts[1]);
            }
        }
    }

    static TbsCertBuilder leaf(KeyPair issuer, Instant now) {
        Instant nb = now.minusSeconds(60);
        return new TbsCertBuilder().issuer(SyntheticPki.ISSUING).subject("CN=www.synthetic-demo-nixi.in").publicKey(Keys.p256().getPublic())
                .signatureAlgorithm(Keys.sigAlgFor(issuer.getPrivate())).validity(nb, nb.plus(Duration.ofDays(90)))
                .ext(Exts.AKI, false, Exts.aki(Exts.keyId(issuer.getPublic())))
                .ext(Exts.SAN, false, Exts.sanDns("www.synthetic-demo-nixi.in"))
                .ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.1"));
    }

    IssuerResolution resolve(ParsedArtifact a, Instant t, String declared) {
        return resolver.resolve(bundle, a, PROFILE, t, Optional.ofNullable(declared), Optional.empty());
    }

    static RuleContext ctx(ParsedArtifact a, Phase phase, Instant t, IssuerResolution res, Map<ContextKey, Object> extra, Object... params) {
        Map<ContextKey, Object> c = new EnumMap<>(ContextKey.class);
        c.put(ContextKey.ISSUER_RESOLUTION, res);
        if (res.issuer() != null) {
            c.put(ContextKey.ISSUER, res.issuer());
        }
        c.putAll(extra);
        Map<String, Object> p = new java.util.HashMap<>();
        for (int i = 0; i < params.length; i += 2) {
            p.put((String) params[i], params[i + 1]);
        }
        return new RuleContext(a, phase, t, new RuleParams(p), PROFILE, c);
    }

    RuleStatus run(Rule r, ParsedArtifact a, Phase phase, Instant t, Object... params) {
        return r.evaluate(ctx(a, phase, t, resolve(a, t, null), Map.of(), params)).status();
    }

    @Test
    void unknownIssuerFails() {
        ParsedCertificate c = Parse.tbs(leaf(pki.g2, NOW).issuer("CN=Some Other CA,C=IN").buildTbs());
        IssuerResolution r = resolve(c, NOW, null);
        assertThat(r.status()).isEqualTo(IssuerResolution.Status.NOT_FOUND);
        assertThat(ISSUER_RESOLVED.evaluate(ctx(c, Phase.PRE_SIGN, NOW, r, Map.of())).status()).isEqualTo(RuleStatus.FAIL);
        // right name, unknown key
        ParsedCertificate k = Parse.tbs(leaf(Keys.p256(), NOW).buildTbs());
        assertThat(resolve(k, NOW, null).status()).isEqualTo(IssuerResolution.Status.NOT_FOUND);
    }

    @Test
    void ambiguousIssuerIndeterminate() {
        // No AKI during the G1/G2 overlap window: two distinct keys are eligible -> cannot decide.
        ParsedCertificate c = Parse.tbs(leaf(pki.g2, OVERLAP).removeExt(Exts.AKI).buildTbs());
        IssuerResolution r = resolve(c, OVERLAP, null);
        assertThat(r.status()).isEqualTo(IssuerResolution.Status.AMBIGUOUS);
        assertThat(ISSUER_RESOLVED.evaluate(ctx(c, Phase.PRE_SIGN, OVERLAP, r, Map.of())).status()).isEqualTo(RuleStatus.INDETERMINATE);
        // A declared signer disambiguates.
        assertThat(resolve(c, OVERLAP, Hashes.sha256Hex(pki.g2Cert)).status()).isEqualTo(IssuerResolution.Status.RESOLVED);
        // Outside the overlap only G2 is eligible -> resolved even without AKI.
        assertThat(resolve(c, NOW, null).status()).isEqualTo(IssuerResolution.Status.RESOLVED);
    }

    @Test
    void rolloverWindow() {
        ParsedCertificate g1 = Parse.tbs(leaf(pki.g1, NOW).buildTbs());
        assertThat(resolve(g1, NOW, null).status()).isEqualTo(IssuerResolution.Status.OUTSIDE_WINDOW);
        assertThat(resolve(g1, OVERLAP, null).status()).isEqualTo(IssuerResolution.Status.RESOLVED);
        ParsedCertificate g2 = Parse.tbs(leaf(pki.g2, NOW).buildTbs());
        IssuerResolution r = resolve(g2, NOW, null);
        assertThat(r.status()).isEqualTo(IssuerResolution.Status.RESOLVED);
        assertThat(r.issuer().sha256()).isEqualTo(Hashes.sha256Hex(pki.g2Cert)); // primary, not the cross cert
        assertThat(r.issuer().crossCertificates()).hasSize(1);
        assertThat(resolver.resolve(bundle, g2, "other-profile", NOW, Optional.empty(), Optional.empty()).status())
                .isEqualTo(IssuerResolution.Status.NOT_AUTHORIZED);
    }

    @Test
    void declaredSignerMismatch() {
        ParsedCertificate g2 = Parse.tbs(leaf(pki.g2, NOW).buildTbs());
        assertThat(resolve(g2, NOW, Hashes.sha256Hex(pki.g1Cert)).status()).isEqualTo(IssuerResolution.Status.SIGNER_MISMATCH);
        assertThat(resolve(g2, NOW, Hashes.sha256Hex(pki.r1Cert)).status()).isEqualTo(IssuerResolution.Status.SIGNER_MISMATCH);
        assertThat(resolve(g2, NOW, "00".repeat(32)).status()).isEqualTo(IssuerResolution.Status.SIGNER_MISMATCH);
        // the cross-certificate has the same key: a valid declaration of the same signer
        assertThat(resolve(g2, NOW, Hashes.sha256Hex(pki.g2CrossCert)).status()).isEqualTo(IssuerResolution.Status.RESOLVED);
    }

    @Test
    void issuerNameBytes() throws Exception {
        ParsedCertificate ok = Parse.tbs(leaf(pki.g2, NOW).buildTbs());
        assertThat(run(ISSUER_NAME, ok, Phase.PRE_SIGN, NOW)).isEqualTo(RuleStatus.PASS);
        // Same DN, different string type (UTF8String vs PrintableString) -> not byte-identical
        org.bouncycastle.asn1.x500.X500NameBuilder nb = new org.bouncycastle.asn1.x500.X500NameBuilder();
        nb.addRDN(org.bouncycastle.asn1.x500.style.BCStyle.CN, new org.bouncycastle.asn1.DERPrintableString("NIXI-SYNTHETIC Demo Issuing CA"));
        nb.addRDN(org.bouncycastle.asn1.x500.style.BCStyle.O, new org.bouncycastle.asn1.DERUTF8String("SYNTHETIC DEMO - NOT TRUSTED"));
        nb.addRDN(org.bouncycastle.asn1.x500.style.BCStyle.C, new org.bouncycastle.asn1.DERPrintableString("IN"));
        ParsedCertificate other = Parse.tbs(leaf(pki.g2, NOW).issuer(nb.build()).buildTbs());
        IssuerResolution r = resolver.resolve(bundle, ok, PROFILE, NOW, Optional.empty(), Optional.empty());
        assertThat(ISSUER_NAME.evaluate(ctx(other, Phase.PRE_SIGN, NOW, r, Map.of())).status()).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void akiMismatch() {
        ParsedCertificate ok = Parse.tbs(leaf(pki.g2, NOW).buildTbs());
        assertThat(run(AKI_MATCH, ok, Phase.PRE_SIGN, NOW)).isEqualTo(RuleStatus.PASS);
        ParsedCertificate bad = Parse.tbs(leaf(pki.g2, NOW).removeExt(Exts.AKI).ext(Exts.AKI, false, Exts.aki(new byte[]{9, 9})).buildTbs());
        IssuerResolution r = resolve(ok, NOW, null);
        assertThat(AKI_MATCH.evaluate(ctx(bad, Phase.PRE_SIGN, NOW, r, Map.of())).status()).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void signatureVerifies() {
        byte[] cert = leaf(pki.g2, NOW).sign(pki.g2.getPrivate());
        assertThat(run(SIGNATURE, Parse.cert(cert, Form.SIGNED), Phase.POST_SIGN, NOW)).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void signatureWrongKey() {
        byte[] tbs = leaf(pki.g2, NOW).buildTbs();
        byte[] forged = TbsCertBuilder.assemble(tbs, Keys.sigAlgFor(pki.g2.getPrivate()), Keys.sign(Keys.p256().getPrivate(), tbs));
        assertThat(run(SIGNATURE, Parse.cert(forged, Form.SIGNED), Phase.POST_SIGN, NOW)).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void sigAlgKeyMismatch() {
        ParsedCertificate ok = Parse.tbs(leaf(pki.g2, NOW).buildTbs());
        assertThat(run(SIGALG_KEY, ok, Phase.PRE_SIGN, NOW)).isEqualTo(RuleStatus.PASS);
        ParsedCertificate bad = Parse.tbs(leaf(pki.g2, NOW).signatureAlgorithm(
                new org.bouncycastle.asn1.x509.AlgorithmIdentifier(org.bouncycastle.asn1.x9.X9ObjectIdentifiers.ecdsa_with_SHA384)).buildTbs());
        assertThat(run(SIGALG_KEY, bad, Phase.PRE_SIGN, NOW)).isEqualTo(RuleStatus.FAIL);
        ParsedCertificate rsa = Parse.tbs(leaf(pki.g2, NOW).signatureAlgorithm(Keys.sigAlgFor(Keys.rsa(2048).getPrivate())).buildTbs());
        assertThat(run(SIGALG_KEY, rsa, Phase.PRE_SIGN, NOW)).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void issuerNotCa() throws Exception {
        // Bundle CA lacking keyCertSign (synthetic): signer is not capable of issuing.
        KeyPair k = Keys.p256();
        byte[] notCa = new TbsCertBuilder().issuer(SyntheticPki.ROOT_R1).subject("CN=Not A CA,C=IN").publicKey(k.getPublic())
                .validity(Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2030-01-01T00:00:00Z"))
                .ext(Exts.BC, true, Exts.basicConstraints(false, null)).ext(Exts.KU, true, Exts.keyUsage(org.bouncycastle.asn1.x509.KeyUsage.digitalSignature))
                .ext(Exts.SKI, false, Exts.ski(Exts.keyId(k.getPublic()))).ext(Exts.AKI, false, Exts.aki(Exts.keyId(pki.r1.getPublic())))
                .sign(pki.r1.getPrivate());
        IssuerBundle b = new IssuerBundle("t2", "1", "d", true, List.of(entry("R1", pki.r1Cert, IssuerBundle.Role.ROOT, Set.of(), null, null),
                entry("NC", notCa, IssuerBundle.Role.INTERMEDIATE, Set.of(PROFILE), null, null)));
        ParsedCertificate leafc = Parse.tbs(leaf(k, NOW).issuer("CN=Not A CA,C=IN").buildTbs());
        IssuerResolution r = resolver.resolve(b, leafc, PROFILE, NOW, Optional.empty(), Optional.empty());
        assertThat(r.status()).isEqualTo(IssuerResolution.Status.RESOLVED);
        assertThat(ISSUER_CAPABLE.evaluate(ctx(leafc, Phase.PRE_SIGN, NOW, r, Map.of())).status()).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void ekuChaining() throws Exception {
        KeyPair k = Keys.p256();
        byte[] tlsOnlyCa = new TbsCertBuilder().issuer(SyntheticPki.ROOT_R1).subject("CN=TLS Only CA,C=IN").publicKey(k.getPublic())
                .validity(Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2030-01-01T00:00:00Z"))
                .ext(Exts.BC, true, Exts.basicConstraints(true, 0)).ext(Exts.KU, true, Exts.keyUsage(org.bouncycastle.asn1.x509.KeyUsage.keyCertSign | org.bouncycastle.asn1.x509.KeyUsage.cRLSign))
                .ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.1"))
                .ext(Exts.SKI, false, Exts.ski(Exts.keyId(k.getPublic()))).ext(Exts.AKI, false, Exts.aki(Exts.keyId(pki.r1.getPublic())))
                .sign(pki.r1.getPrivate());
        IssuerBundle b = new IssuerBundle("t3", "1", "d", true, List.of(entry("R1", pki.r1Cert, IssuerBundle.Role.ROOT, Set.of(), null, null),
                entry("TLS", tlsOnlyCa, IssuerBundle.Role.INTERMEDIATE, Set.of(PROFILE), null, null)));
        ParsedCertificate ok = Parse.tbs(leaf(k, NOW).issuer("CN=TLS Only CA,C=IN").buildTbs());
        ParsedCertificate email = Parse.tbs(leaf(k, NOW).issuer("CN=TLS Only CA,C=IN").removeExt(Exts.EKU).ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.4")).buildTbs());
        IssuerResolution r = resolver.resolve(b, ok, PROFILE, NOW, Optional.empty(), Optional.empty());
        assertThat(ISSUER_CAPABLE.evaluate(ctx(ok, Phase.PRE_SIGN, NOW, r, Map.of())).status()).isEqualTo(RuleStatus.PASS);
        assertThat(ISSUER_CAPABLE.evaluate(ctx(email, Phase.PRE_SIGN, NOW, r, Map.of())).status()).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void nameConstraintsViolation() throws Exception {
        KeyPair k = Keys.p256();
        byte[] constrained = new TbsCertBuilder().issuer(SyntheticPki.ROOT_R1).subject("CN=Constrained CA,C=IN").publicKey(k.getPublic())
                .validity(Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2030-01-01T00:00:00Z"))
                .ext(Exts.BC, true, Exts.basicConstraints(true, 0)).ext(Exts.KU, true, Exts.keyUsage(org.bouncycastle.asn1.x509.KeyUsage.keyCertSign))
                .ext(Exts.NC, true, Exts.nameConstraintsPermittedDns("synthetic-demo-nixi.in"))
                .ext(Exts.SKI, false, Exts.ski(Exts.keyId(k.getPublic()))).ext(Exts.AKI, false, Exts.aki(Exts.keyId(pki.r1.getPublic())))
                .sign(pki.r1.getPrivate());
        IssuerBundle b = new IssuerBundle("t4", "1", "d", true, List.of(entry("R1", pki.r1Cert, IssuerBundle.Role.ROOT, Set.of(), null, null),
                entry("NC", constrained, IssuerBundle.Role.INTERMEDIATE, Set.of(PROFILE), null, null)));
        ParsedCertificate inside = Parse.tbs(leaf(k, NOW).issuer("CN=Constrained CA,C=IN").subject("C=IN").buildTbs());
        ParsedCertificate outside = Parse.tbs(leaf(k, NOW).issuer("CN=Constrained CA,C=IN").subject("C=IN").removeExt(Exts.SAN)
                .ext(Exts.SAN, false, Exts.sanDns("www.elsewhere.in")).buildTbs());
        IssuerResolution r = resolver.resolve(b, inside, PROFILE, NOW, Optional.empty(), Optional.empty());
        assertThat(NAME_CONSTRAINTS.evaluate(ctx(inside, Phase.PRE_SIGN, NOW, r, Map.of())).status()).isEqualTo(RuleStatus.PASS);
        assertThat(NAME_CONSTRAINTS.evaluate(ctx(outside, Phase.PRE_SIGN, NOW, r, Map.of())).status()).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void pathValid() {
        ParsedCertificate c = Parse.tbs(leaf(pki.g2, NOW).buildTbs());
        assertThat(run(PATH, c, Phase.PRE_SIGN, NOW)).isEqualTo(RuleStatus.PASS);
        byte[] signed = leaf(pki.g2, NOW).sign(pki.g2.getPrivate());
        assertThat(run(PATH, Parse.cert(signed, Form.SIGNED), Phase.POST_SIGN, NOW)).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void pathExpiredIssuer() {
        // At 2032 the issuing CA certificates have expired: no valid path.
        Instant later = Instant.parse("2032-01-01T00:00:00Z");
        ParsedCertificate c = Parse.tbs(leaf(pki.g2, later).buildTbs());
        IssuerResolution r = resolve(c, later, null);
        assertThat(r.status()).isEqualTo(IssuerResolution.Status.RESOLVED);
        assertThat(PATH.evaluate(ctx(c, Phase.PRE_SIGN, later, r, Map.of())).status()).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void validityBeyondIssuer() {
        TbsCertBuilder b = leaf(pki.g2, NOW).validity(NOW, Instant.parse("2032-01-01T00:00:00Z"));
        assertThat(run(VALIDITY_NESTING, Parse.tbs(b.buildTbs()), Phase.PRE_SIGN, NOW)).isEqualTo(RuleStatus.FAIL);
        assertThat(run(VALIDITY_NESTING, Parse.tbs(leaf(pki.g2, NOW).buildTbs()), Phase.PRE_SIGN, NOW)).isEqualTo(RuleStatus.PASS);
    }

    RuleStatus precert(ParsedCertificate fin, ParsedCertificate pre, boolean required) {
        Map<ContextKey, Object> e = new EnumMap<>(ContextKey.class);
        if (pre != null) {
            e.put(ContextKey.PRECERTIFICATE, pre);
        }
        return PRECERT_MATCH.evaluate(ctx(fin, Phase.PRE_SIGN, NOW, resolve(fin, NOW, null), e, "required", required)).status();
    }

    @Test
    void precertMatches() {
        TbsCertBuilder pre = leaf(pki.g2, NOW).ext(Exts.POISON, true, Exts.poison());
        ParsedCertificate preSigned = Parse.cert(pre.sign(pki.g2.getPrivate()), Form.SIGNED);
        ParsedCertificate fin = Parse.tbs(DemoFixtures.finalFromPrecert(pre, 2).buildTbs());
        assertThat(precert(fin, preSigned, true)).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void precertMismatch() {
        TbsCertBuilder pre = leaf(pki.g2, NOW).ext(Exts.POISON, true, Exts.poison());
        ParsedCertificate preSigned = Parse.cert(pre.sign(pki.g2.getPrivate()), Form.SIGNED);
        TbsCertBuilder changed = DemoFixtures.finalFromPrecert(pre, 2);
        changed.removeExt(Exts.SAN).ext(Exts.SAN, false, Exts.sanDns("evil.synthetic-demo-nixi.in"));
        assertThat(precert(Parse.tbs(changed.buildTbs()), preSigned, true)).isEqualTo(RuleStatus.FAIL);
        TbsCertBuilder serial = DemoFixtures.finalFromPrecert(pre, 2).serial(BigInteger.ONE.shiftLeft(100));
        assertThat(precert(Parse.tbs(serial.buildTbs()), preSigned, true)).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void precertMissingIndeterminate() {
        ParsedCertificate fin = Parse.tbs(leaf(pki.g2, NOW).buildTbs());
        assertThat(precert(fin, null, true)).isEqualTo(RuleStatus.INDETERMINATE);
        assertThat(precert(fin, null, false)).isEqualTo(RuleStatus.NOT_APPLICABLE);
    }

    Map<ContextKey, Object> approval(Map<String, Object> claims) {
        Map<ContextKey, Object> e = new EnumMap<>(ContextKey.class);
        e.put(ContextKey.APPROVAL, claims);
        return e;
    }

    @Test
    void approvalBinding() {
        byte[] signed = leaf(pki.g2, NOW).sign(pki.g2.getPrivate());
        ParsedCertificate c = Parse.cert(signed, Form.SIGNED);
        Map<String, Object> claims = Map.of("tbsSha256", c.tbsSha256(), "artifactType", "CERTIFICATE", "profileId", PROFILE,
                "signerCertSha256", Hashes.sha256Hex(pki.g2Cert), "phase", "PRE_SIGN");
        assertThat(APPROVAL_BINDING.evaluate(ctx(c, Phase.POST_SIGN, NOW, resolve(c, NOW, null), approval(claims), "required", true)).status()).isEqualTo(RuleStatus.PASS);
        assertThat(APPROVAL_BINDING.evaluate(ctx(c, Phase.POST_SIGN, NOW, resolve(c, NOW, null), Map.of(), "required", true)).status()).isEqualTo(RuleStatus.INDETERMINATE);
        assertThat(APPROVAL_BINDING.evaluate(ctx(c, Phase.POST_SIGN, NOW, resolve(c, NOW, null), approval(Map.of("invalid", "bad sig")), "required", true)).status()).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void approvalTbsMismatch() {
        ParsedCertificate c = Parse.cert(leaf(pki.g2, NOW).sign(pki.g2.getPrivate()), Form.SIGNED);
        Map<String, Object> claims = Map.of("tbsSha256", "00".repeat(32), "artifactType", "CERTIFICATE", "profileId", PROFILE,
                "signerCertSha256", Hashes.sha256Hex(pki.g2Cert), "phase", "PRE_SIGN");
        assertThat(APPROVAL_BINDING.evaluate(ctx(c, Phase.POST_SIGN, NOW, resolve(c, NOW, null), approval(claims), "required", true)).status()).isEqualTo(RuleStatus.FAIL);
        Map<String, Object> wrongSigner = new java.util.HashMap<>(claims);
        wrongSigner.put("tbsSha256", c.tbsSha256());
        wrongSigner.put("signerCertSha256", Hashes.sha256Hex(pki.g1Cert));
        assertThat(APPROVAL_BINDING.evaluate(ctx(c, Phase.POST_SIGN, NOW, resolve(c, NOW, null), approval(wrongSigner), "required", true)).status()).isEqualTo(RuleStatus.FAIL);
    }

    // ------------------------------------------------------------------ OCSP

    static ParsedCertificate target() {
        return Parse.cert(leaf(pki.g2, NOW).serial(BigInteger.valueOf(0x1234567890L).shiftLeft(40)).sign(pki.g2.getPrivate()), Form.SIGNED);
    }

    RuleStatus ocspRule(Rule rule, byte[] ocsp, Form form, ParsedCertificate tgt) {
        var o = Parse.ocsp(ocsp, form);
        IssuerResolution r = resolver.resolve(bundle, o, PROFILE, NOW, Optional.empty(), Optional.ofNullable(tgt));
        Map<ContextKey, Object> e = new EnumMap<>(ContextKey.class);
        if (tgt != null) {
            e.put(ContextKey.TARGET_CERTIFICATE, tgt);
        }
        return rule.evaluate(ctx(o, form == Form.TBS ? Phase.PRE_SIGN : Phase.POST_SIGN, NOW, r, e, "requireNoCheck", true)).status();
    }

    @Test
    void ocspSignedByCa() {
        ParsedCertificate t = target();
        byte[] resp = new OcspBuilder().issuer(pki.g2Cert).serial(t.serial()).times(NOW, NOW, NOW.plus(Duration.ofDays(3))).sign(pki.g2.getPrivate());
        assertThat(ocspRule(OCSP_RESPONDER, resp, Form.SIGNED, t)).isEqualTo(RuleStatus.PASS);
        byte[] wrongKey = new OcspBuilder().issuer(pki.g2Cert).serial(t.serial()).times(NOW, NOW, NOW.plus(Duration.ofDays(3))).sign(Keys.p256().getPrivate());
        assertThat(ocspRule(OCSP_RESPONDER, wrongKey, Form.SIGNED, t)).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void ocspDelegatedResponder() {
        ParsedCertificate t = target();
        OcspBuilder b = new OcspBuilder().issuer(pki.g2Cert).serial(t.serial()).times(NOW, NOW, NOW.plus(Duration.ofDays(3))).delegatedResponder(pki.responderCert);
        assertThat(ocspRule(OCSP_RESPONDER, b.sign(pki.responder.getPrivate()), Form.SIGNED, t)).isEqualTo(RuleStatus.PASS);
        // TBS form: the responder certificate comes from the approved bundle
        assertThat(ocspRule(OCSP_RESPONDER, b.buildTbs(), Form.TBS, t)).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void ocspUnauthorizedResponder() {
        ParsedCertificate t = target();
        KeyPair rogue = Keys.p256();
        // responder cert lacking OCSPSigning / nocheck, issued by G2
        byte[] rogueCert = new TbsCertBuilder().issuer(SyntheticPki.ISSUING).subject("CN=Rogue Responder,C=IN").publicKey(rogue.getPublic())
                .validity(NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30))).ext(Exts.AKI, false, Exts.aki(Exts.keyId(pki.g2.getPublic())))
                .ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.1")).sign(pki.g2.getPrivate());
        OcspBuilder b = new OcspBuilder().issuer(pki.g2Cert).serial(t.serial()).times(NOW, NOW, NOW.plus(Duration.ofDays(3))).delegatedResponder(rogueCert);
        assertThat(ocspRule(OCSP_RESPONDER, b.sign(rogue.getPrivate()), Form.SIGNED, t)).isEqualTo(RuleStatus.FAIL);
        // responder cert issued by a different CA (G1)
        byte[] otherIssued = new TbsCertBuilder().issuer(SyntheticPki.ISSUING).subject("CN=G1 Responder,C=IN").publicKey(rogue.getPublic())
                .validity(NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30))).ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.9"))
                .ext(Exts.OCSP_NOCHECK, false, Exts.poison()).sign(pki.g1.getPrivate());
        OcspBuilder b2 = new OcspBuilder().issuer(pki.g2Cert).serial(t.serial()).times(NOW, NOW, NOW.plus(Duration.ofDays(3))).delegatedResponder(otherIssued);
        assertThat(ocspRule(OCSP_RESPONDER, b2.sign(rogue.getPrivate()), Form.SIGNED, t)).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void ocspCertIdMatch() {
        ParsedCertificate t = target();
        byte[] tbs = new OcspBuilder().issuer(pki.g2Cert).serial(t.serial()).times(NOW, NOW, NOW.plus(Duration.ofDays(3))).buildTbs();
        assertThat(ocspRule(OCSP_CERTID, tbs, Form.TBS, t)).isEqualTo(RuleStatus.PASS);
        // CertID computed over the wrong issuer (G1 key)
        byte[] wrongIssuer = new OcspBuilder().issuer(pki.g1Cert).serial(t.serial()).times(NOW, NOW, NOW.plus(Duration.ofDays(3))).buildTbs();
        assertThat(ocspRule(OCSP_CERTID, wrongIssuer, Form.TBS, t)).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void ocspCertIdWrongSerial() {
        ParsedCertificate t = target();
        byte[] tbs = new OcspBuilder().issuer(pki.g2Cert).serial(BigInteger.valueOf(42)).times(NOW, NOW, NOW.plus(Duration.ofDays(3))).buildTbs();
        assertThat(ocspRule(OCSP_CERTID, tbs, Form.TBS, t)).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void ocspMissingTargetIndeterminate() {
        // Declared required context (TARGET_CERTIFICATE) is enforced by the engine: the descriptor must say so.
        assertThat(OCSP_CERTID.descriptor().requiredContext()).contains(ContextKey.TARGET_CERTIFICATE);
        byte[] tbs = new OcspBuilder().issuer(pki.g2Cert).serial(BigInteger.TEN).times(NOW, NOW, NOW.plus(Duration.ofDays(3))).buildTbs();
        var o = Parse.ocsp(tbs, Form.TBS);
        IssuerResolution r = resolver.resolve(bundle, o, PROFILE, NOW, Optional.empty(), Optional.empty());
        assertThat(r.status()).isEqualTo(IssuerResolution.Status.RESOLVED); // via responderID byKey = G2
    }

    static List<IssuerContext> unused() {
        return new ArrayList<>();
    }

    static IssuerContext ictx(byte[] der, List<ParsedCertificate> pscs) throws Exception {
        return new IssuerContext(Parse.cert(der, Form.SIGNED), DemoFixtures.x509(der), Hashes.sha256Hex(der), "t", Set.of(PROFILE),
                List.of(DemoFixtures.x509(der)), List.of(), List.of(), pscs);
    }

    static RuleStatus withIssuer(nixi.leafchecker.rules.Rule r, ParsedArtifact a, Phase phase, IssuerContext ic, Map<ContextKey, Object> extra, Object... params) {
        Map<ContextKey, Object> c = new EnumMap<>(ContextKey.class);
        c.put(ContextKey.ISSUER, ic);
        c.putAll(extra);
        Map<String, Object> p = new java.util.HashMap<>();
        for (int i = 0; i < params.length; i += 2) {
            p.put((String) params[i], params[i + 1]);
        }
        return r.evaluate(new RuleContext(a, phase, NOW, new RuleParams(p), PROFILE, c)).status();
    }

    @Test
    void rsaPssSignature() throws Exception {
        IssuerContext ic = ictx(pki.rsaIssuingCert, List.of());
        for (int bits : new int[]{256, 384, 512}) {
            TbsCertBuilder b = leaf(pki.rsaIssuing, NOW).issuer(SyntheticPki.RSA_ISSUING).signatureAlgorithm(Keys.pss(bits));
            byte[] tbs = b.buildTbs();
            byte[] der = TbsCertBuilder.assemble(tbs, Keys.pss(bits), Keys.signPss(pki.rsaIssuing.getPrivate(), bits, tbs));
            ParsedCertificate c = Parse.cert(der, Form.SIGNED);
            assertThat(withIssuer(SIGNATURE, c, Phase.POST_SIGN, ic, Map.of())).as("PSS SHA-" + bits).isEqualTo(RuleStatus.PASS);
            assertThat(withIssuer(SIGALG_KEY, c, Phase.POST_SIGN, ic, Map.of())).isEqualTo(RuleStatus.PASS);
            // also accepted by the JDK as a real X.509 certificate signed with PSS
            DemoFixtures.x509(der).verify(DemoFixtures.x509(pki.rsaIssuingCert).getPublicKey());
        }
        // signed with SHA-256 parameters but declaring SHA-384 parameters: does not verify
        TbsCertBuilder b = leaf(pki.rsaIssuing, NOW).issuer(SyntheticPki.RSA_ISSUING).signatureAlgorithm(Keys.pss(384));
        byte[] tbs = b.buildTbs();
        ParsedCertificate wrong = Parse.cert(TbsCertBuilder.assemble(tbs, Keys.pss(384), Keys.signPss(pki.rsaIssuing.getPrivate(), 256, tbs)), Form.SIGNED);
        assertThat(withIssuer(SIGNATURE, wrong, Phase.POST_SIGN, ic, Map.of())).isEqualTo(RuleStatus.FAIL);
        // PSS from an EC issuer is inconsistent
        ParsedCertificate ecPss = Parse.tbs(leaf(pki.g2, NOW).signatureAlgorithm(Keys.pss(256)).buildTbs());
        assertThat(withIssuer(SIGALG_KEY, ecPss, Phase.PRE_SIGN, ictx(pki.g2Cert, List.of()), Map.of())).isEqualTo(RuleStatus.FAIL);
    }

    static TbsCertBuilder pscPrecert() {
        return leaf(pki.g1, Instant.parse("2026-03-01T10:00:00Z")).issuer(SyntheticPki.PSC)
                .removeExt(Exts.AKI).ext(Exts.AKI, false, Exts.aki(Exts.keyId(pki.psc.getPublic()))).ext(Exts.POISON, true, Exts.poison());
    }

    /** Final certificate for a PSC-issued precertificate: issuer name and AKI replaced by the final issuer (RFC 6962 3.1). */
    static TbsCertBuilder pscFinal(TbsCertBuilder pre) {
        return DemoFixtures.finalFromPrecert(pre, 2).issuer(SyntheticPki.ISSUING)
                .removeExt(Exts.AKI).ext(Exts.AKI, false, Exts.aki(Exts.keyId(pki.g1.getPublic())));
    }

    @Test
    void precertSigningCertificate() throws Exception {
        ParsedCertificate psc = Parse.cert(pki.pscCert, Form.SIGNED);
        IssuerContext g1 = ictx(pki.g1Cert, List.of(psc));
        TbsCertBuilder pre = pscPrecert();
        ParsedCertificate preSigned = Parse.cert(pre.sign(pki.psc.getPrivate()), Form.SIGNED);
        // AKI is re-added last in both, so extension order is identical after rewriting
        ParsedCertificate fin = Parse.tbs(pscFinal(pre).buildTbs());
        Map<ContextKey, Object> e = Map.of(ContextKey.PRECERTIFICATE, preSigned);
        assertThat(withIssuer(PRECERT_MATCH, fin, Phase.PRE_SIGN, g1, e, "required", true, "allowPrecertSigningCert", true)).isEqualTo(RuleStatus.PASS);
        // not allowed by the profile
        assertThat(withIssuer(PRECERT_MATCH, fin, Phase.PRE_SIGN, g1, e, "required", true)).isEqualTo(RuleStatus.FAIL);
        // PSC not approved for this issuer
        assertThat(withIssuer(PRECERT_MATCH, fin, Phase.PRE_SIGN, ictx(pki.g1Cert, List.of()), e, "required", true, "allowPrecertSigningCert", true)).isEqualTo(RuleStatus.FAIL);
        // precert AKI does not identify the PSC
        TbsCertBuilder badAki = pscPrecert().removeExt(Exts.AKI).ext(Exts.AKI, false, Exts.aki(Exts.keyId(pki.g1.getPublic())));
        Map<ContextKey, Object> e2 = Map.of(ContextKey.PRECERTIFICATE, Parse.cert(badAki.sign(pki.psc.getPrivate()), Form.SIGNED));
        assertThat(withIssuer(PRECERT_MATCH, Parse.tbs(pscFinal(badAki).buildTbs()), Phase.PRE_SIGN, g1, e2, "required", true, "allowPrecertSigningCert", true)).isEqualTo(RuleStatus.FAIL);
        // content change between precert and final
        TbsCertBuilder changed = pscFinal(pre);
        changed.removeExt(Exts.SAN).ext(Exts.SAN, false, Exts.sanDns("evil.synthetic-demo-nixi.in"));
        assertThat(withIssuer(PRECERT_MATCH, Parse.tbs(changed.buildTbs()), Phase.PRE_SIGN, g1, e, "required", true, "allowPrecertSigningCert", true)).isEqualTo(RuleStatus.FAIL);
        // no issuer context
        Map<ContextKey, Object> noIssuer = new EnumMap<>(ContextKey.class);
        noIssuer.put(ContextKey.PRECERTIFICATE, preSigned);
        assertThat(PRECERT_MATCH.evaluate(new RuleContext(fin, Phase.PRE_SIGN, NOW, new RuleParams(Map.of("required", true, "allowPrecertSigningCert", true)), PROFILE, noIssuer)).status())
                .isEqualTo(RuleStatus.INDETERMINATE);
    }

    @Test
    void pscOnlySignsPrecerts() throws Exception {
        IssuerContext psc = new IssuerContext(Parse.cert(pki.pscCert, Form.SIGNED), DemoFixtures.x509(pki.pscCert), Hashes.sha256Hex(pki.pscCert), "t", Set.of(PROFILE),
                List.of(DemoFixtures.x509(pki.pscCert), DemoFixtures.x509(pki.g1Cert)), List.of(), List.of(), List.of());
        ParsedCertificate pre = Parse.tbs(pscPrecert().buildTbs());
        assertThat(withIssuer(ISSUER_CAPABLE, pre, Phase.PRE_SIGN, psc, Map.of())).isEqualTo(RuleStatus.PASS);
        ParsedCertificate notPre = Parse.tbs(pscPrecert().removeExt(Exts.POISON).buildTbs());
        assertThat(withIssuer(ISSUER_CAPABLE, notPre, Phase.PRE_SIGN, psc, Map.of())).isEqualTo(RuleStatus.FAIL);
    }
}
