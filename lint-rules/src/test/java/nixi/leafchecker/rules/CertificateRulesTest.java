package nixi.leafchecker.rules;

import nixi.leafchecker.model.ParsedCertificate;
import nixi.leafchecker.model.Phase;
import nixi.leafchecker.rules.x509.CertificateRules;
import nixi.leafchecker.testkit.DemoFixtures;
import nixi.leafchecker.testkit.Exts;
import nixi.leafchecker.testkit.Keys;
import nixi.leafchecker.testkit.Parse;
import nixi.leafchecker.testkit.TbsCertBuilder;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.math.BigInteger;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static nixi.leafchecker.rules.x509.CertificateRules.*;
import static org.assertj.core.api.Assertions.assertThat;

class CertificateRulesTest {
    static DemoFixtures fx;
    static final Instant NOW = Instant.parse("2026-11-20T10:00:00Z");
    static final List<String> SIG = List.of("300d06092a864886f70d01010b0500", "300a06082a8648ce3d040302", "300a06082a8648ce3d040303");
    static final List<String> SPKI = List.of("300d06092a864886f70d0101010500", "301306072a8648ce3d020106082a8648ce3d030107", "301006072a8648ce3d020106052b81040022");

    @BeforeAll
    static void init() {
        fx = new DemoFixtures(DemoFixtures.locateKeys());
    }

    static TbsCertBuilder base() {
        return fx.tlsServer(Keys.p256().getPublic(), NOW, false, 0);
    }

    static ParsedCertificate p(TbsCertBuilder b) {
        return Parse.tbs(b.buildTbs());
    }

    static RuleStatus st(Rule r, TbsCertBuilder b, Object... kv) {
        return R.eval(r, p(b), kv).status();
    }

    @Test
    void everyDeclaredTestExists() throws Exception {
        for (Rule r : NativeRules.all()) {
            assertThat(r.descriptor().tests()).as("rule " + r.id() + " declares tests").isNotEmpty();
            for (String t : r.descriptor().tests()) {
                String[] parts = t.split("#");
                Class<?> c = Class.forName(parts[0]);
                assertThat(Arrays.stream(c.getDeclaredMethods()).map(Method::getName)).as(t).contains(parts[1]);
            }
            assertThat(r.descriptor().sources()).as(r.id() + " cites a source").isNotEmpty();
        }
    }

    @Test
    void versionV3() {
        assertThat(st(VERSION, base())).isEqualTo(RuleStatus.PASS);
        assertThat(st(VERSION, base().version(1))).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void duplicateExtension() {
        assertThat(st(EXT_DUPLICATE, base())).isEqualTo(RuleStatus.PASS);
        RuleResult r = R.eval(EXT_DUPLICATE, p(base().ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.1"))));
        assertThat(r.status()).isEqualTo(RuleStatus.FAIL);
        assertThat(r.messages().get(0)).contains("2.5.29.37").contains("2 times");
    }

    @Test
    void extensionValueNotDer() {
        assertThat(st(EXT_DER_VALUES, base())).isEqualTo(RuleStatus.PASS);
        // BOOLEAN TRUE encoded as 0x01 (BER allows any non-zero; DER requires 0xFF)
        assertThat(st(EXT_DER_VALUES, base().ext("1.2.3.4", false, new byte[]{0x01, 0x01, 0x01}))).isEqualTo(RuleStatus.FAIL);
        // trailing bytes inside extnValue
        assertThat(st(EXT_DER_VALUES, base().ext("1.2.3.5", false, new byte[]{0x05, 0x00, 0x00}))).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void explicitCriticalFalse() throws Exception {
        assertThat(st(EXT_CRITICAL_DEFAULT, base())).isEqualTo(RuleStatus.PASS);
        // Hand-build a TBS whose extension encodes critical FALSE explicitly.
        byte[] tbs = base().buildTbs();
        org.bouncycastle.asn1.ASN1Sequence s = org.bouncycastle.asn1.ASN1Sequence.getInstance(tbs);
        org.bouncycastle.asn1.ASN1EncodableVector v = new org.bouncycastle.asn1.ASN1EncodableVector();
        for (var e : s) {
            if (e instanceof org.bouncycastle.asn1.ASN1TaggedObject t && t.getTagNo() == 3) {
                org.bouncycastle.asn1.ASN1EncodableVector ev = new org.bouncycastle.asn1.ASN1EncodableVector();
                for (var x : org.bouncycastle.asn1.ASN1Sequence.getInstance(t.getExplicitBaseObject())) {
                    ev.add(x);
                }
                ev.add(new DERSequence(new org.bouncycastle.asn1.ASN1Encodable[]{new ASN1ObjectIdentifier("1.2.3.6"),
                        org.bouncycastle.asn1.ASN1Boolean.FALSE, new DEROctetString(Exts.poison())}));
                v.add(new DERTaggedObject(true, 3, new DERSequence(ev)));
            } else {
                v.add(e);
            }
        }
        ParsedCertificate c = Parse.tbs(new DERSequence(v).getEncoded("DER"));
        assertThat(R.eval(EXT_CRITICAL_DEFAULT, c).status()).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void unknownCriticalExtension() {
        assertThat(st(EXT_UNKNOWN_CRITICAL, base())).isEqualTo(RuleStatus.PASS);
        TbsCertBuilder b = base().ext("1.2.3.7", true, Exts.poison());
        assertThat(st(EXT_UNKNOWN_CRITICAL, b)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(EXT_UNKNOWN_CRITICAL, b, "additionalCriticalOids", List.of("1.2.3.7"))).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void requiredExtension() {
        assertThat(st(EXT_REQUIRED, base(), "oids", List.of(Exts.AKI))).isEqualTo(RuleStatus.PASS);
        assertThat(st(EXT_REQUIRED, base(), "oids", List.of(Exts.OCSP_NOCHECK))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(EXT_REQUIRED, base(), "criticalOids", List.of(Exts.EKU))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(EXT_REQUIRED, base(), "nonCriticalOids", List.of(Exts.KU))).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void forbiddenExtension() {
        assertThat(st(EXT_FORBIDDEN, base(), "oids", List.of(Exts.NC))).isEqualTo(RuleStatus.PASS);
        assertThat(st(EXT_FORBIDDEN, base(), "oids", List.of(Exts.SAN))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(EXT_FORBIDDEN, base(), "allowOnly", List.of(Exts.SAN))).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void emptyExtensions() {
        assertThat(st(EXT_EMPTY_SEQUENCE, base())).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void serialNumber() {
        assertThat(st(SERIAL_RFC5280, base())).isEqualTo(RuleStatus.PASS);
        assertThat(st(SERIAL_RFC5280, base().serial(BigInteger.ZERO))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SERIAL_RFC5280, base().serial(BigInteger.valueOf(-5)))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SERIAL_RFC5280, base().serial(BigInteger.ONE.shiftLeft(160)))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SERIAL_RFC5280, base().serial(BigInteger.ONE.shiftLeft(158)))).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void serialEntropy() {
        assertThat(st(SERIAL_ENTROPY, base())).isEqualTo(RuleStatus.PASS);
        assertThat(st(SERIAL_ENTROPY, base().serial(BigInteger.valueOf(12345)))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SERIAL_ENTROPY, base().serial(BigInteger.ONE.shiftLeft(63)))).isEqualTo(RuleStatus.PASS);
        assertThat(st(SERIAL_ENTROPY, base().serial(BigInteger.ONE.shiftLeft(62)))).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void validityOrder() {
        assertThat(st(VALIDITY_ORDER, base())).isEqualTo(RuleStatus.PASS);
        assertThat(st(VALIDITY_ORDER, base().validity(NOW, NOW.minusSeconds(1)))).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void validityEncoding() {
        assertThat(st(VALIDITY_ENCODING, base())).isEqualTo(RuleStatus.PASS);
        // 2050+ correctly GeneralizedTime via builder
        assertThat(st(VALIDITY_ENCODING, base().validity(NOW, Instant.parse("2051-01-01T00:00:00Z")))).isEqualTo(RuleStatus.PASS);
    }

    /** Independently computed: BR 6.3.2 counts notBefore..notAfter inclusive; day = 86,400 s. */
    @Test
    void validityMaximum() {
        Instant nb = Instant.parse("2026-11-20T00:00:00Z");
        // exactly 200 days: notAfter = nb + 200*86400 - 1 s
        assertThat(st(VALIDITY_MAX, base().validity(nb, nb.plusSeconds(200L * 86400 - 1)), "maxDays", 200)).isEqualTo(RuleStatus.PASS);
        assertThat(st(VALIDITY_MAX, base().validity(nb, nb.plusSeconds(200L * 86400)), "maxDays", 200)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(VALIDITY_MAX, base().validity(nb, nb.plusSeconds(1799)), "maxSeconds", 1800)).isEqualTo(RuleStatus.PASS);
        assertThat(st(VALIDITY_MAX, base().validity(nb, nb.plusSeconds(1800)), "maxSeconds", 1800)).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void validityMaximumEffectiveDateBoundary() {
        // Rule itself is date-agnostic; overlay selection by notBefore is covered in EffectiveDateTest (lint-engine).
        Instant nb = Instant.parse("2026-03-14T23:59:59Z");
        assertThat(st(VALIDITY_MAX, base().validity(nb, nb.plusSeconds(398L * 86400 - 1)), "maxDays", 398)).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void notBeforeSkew() {
        TbsCertBuilder b = base().validity(NOW.minus(Duration.ofHours(49)), NOW.plus(Duration.ofDays(30)));
        assertThat(R.evalAt(NOTBEFORE_SKEW, p(b), Phase.PRE_SIGN, NOW, "maxBackdateSeconds", 172800, "maxFutureSeconds", 172800).status()).isEqualTo(RuleStatus.FAIL);
        b = base().validity(NOW.minus(Duration.ofHours(47)), NOW.plus(Duration.ofDays(30)));
        assertThat(R.evalAt(NOTBEFORE_SKEW, p(b), Phase.PRE_SIGN, NOW, "maxBackdateSeconds", 172800, "maxFutureSeconds", 172800).status()).isEqualTo(RuleStatus.PASS);
        b = base().validity(NOW.plusSeconds(10), NOW.plus(Duration.ofDays(30)));
        assertThat(R.evalAt(NOTBEFORE_SKEW, p(b), Phase.PRE_SIGN, NOW, "maxBackdateSeconds", 86400, "maxFutureSeconds", 0).status()).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void uniqueIds() {
        assertThat(st(UNIQUE_IDS, base())).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void signatureAlgorithmMismatch() {
        byte[] tbs = base().buildTbs();
        byte[] cert = TbsCertBuilder.assemble(tbs, Keys.sigAlgFor(Keys.rsa(2048).getPrivate()), new byte[64]);
        ParsedCertificate c = Parse.cert(cert, nixi.leafchecker.model.Form.SIGNED);
        assertThat(R.evalAt(SIG_ALG_MATCH, c, Phase.POST_SIGN, NOW).status()).isEqualTo(RuleStatus.FAIL);
        byte[] ok = DemoFixtures.signWith(fx.g2Key, tbs);
        assertThat(R.evalAt(SIG_ALG_MATCH, Parse.cert(ok, nixi.leafchecker.model.Form.SIGNED), Phase.POST_SIGN, NOW).status()).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void signatureAlgorithmEncoding() {
        assertThat(st(SIG_ALG_ALLOWED, base(), "allowedDerHex", SIG)).isEqualTo(RuleStatus.PASS);
        // ecdsa-with-SHA256 with explicit NULL parameters is a forbidden encoding (BR 7.1.3.2.2)
        TbsCertBuilder b = base().signatureAlgorithm(new org.bouncycastle.asn1.x509.AlgorithmIdentifier(
                org.bouncycastle.asn1.x9.X9ObjectIdentifiers.ecdsa_with_SHA256, org.bouncycastle.asn1.DERNull.INSTANCE));
        assertThat(st(SIG_ALG_ALLOWED, b, "allowedDerHex", SIG)).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void publicKeyRsaSize() {
        assertThat(st(SPKI_ALLOWED, base().publicKey(Keys.rsa(2048).getPublic()), "allowedDerHex", SPKI, "minRsaBits", 2048)).isEqualTo(RuleStatus.PASS);
        assertThat(st(SPKI_ALLOWED, base().publicKey(Keys.rsa(1024).getPublic()), "allowedDerHex", SPKI, "minRsaBits", 2048)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SPKI_ALLOWED, base().publicKey(Keys.rsa(2048).getPublic()), "allowedDerHex", SPKI, "minRsaBits", 3072)).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void publicKeyEcParams() {
        assertThat(st(SPKI_ALLOWED, base(), "allowedDerHex", SPKI)).isEqualTo(RuleStatus.PASS);
        assertThat(st(SPKI_ALLOWED, base().publicKey(Keys.ec("secp256k1").getPublic()), "allowedDerHex", SPKI)).isEqualTo(RuleStatus.FAIL);
    }

    static Object[] tlsKu() {
        return new Object[]{"presence", "MAY", "critical", true, "rsaPermitted", List.of("digitalSignature", "keyEncipherment"),
                "rsaRequireOneOf", List.of("digitalSignature", "keyEncipherment"), "ecPermitted", List.of("digitalSignature", "keyAgreement"),
                "ecRequired", List.of("digitalSignature")};
    }

    @Test
    void keyUsage() {
        assertThat(st(KU, base(), tlsKu())).isEqualTo(RuleStatus.PASS);
        assertThat(st(KU, base().removeExt(Exts.KU).ext(Exts.KU, false, Exts.keyUsage(KeyUsage.digitalSignature)), tlsKu())).isEqualTo(RuleStatus.FAIL);
        assertThat(st(KU, base().removeExt(Exts.KU).ext(Exts.KU, true, Exts.keyUsage(KeyUsage.digitalSignature | KeyUsage.keyCertSign)), tlsKu())).isEqualTo(RuleStatus.FAIL);
        // non-minimal named BIT STRING (trailing zero byte)
        assertThat(st(KU, base().removeExt(Exts.KU).ext(Exts.KU, true, new byte[]{0x03, 0x03, 0x07, (byte) 0x80, 0x00}), tlsKu())).isEqualTo(RuleStatus.FAIL);
        assertThat(st(KU, base().removeExt(Exts.KU), tlsKu())).isEqualTo(RuleStatus.PASS); // SHOULD, not MUST
    }

    @Test
    void keyUsageEcEncipherment() {
        assertThat(st(KU, base().removeExt(Exts.KU).ext(Exts.KU, true, Exts.keyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment)), tlsKu()))
                .isEqualTo(RuleStatus.FAIL);
        assertThat(st(KU, base().publicKey(Keys.rsa(2048).getPublic()).removeExt(Exts.KU).ext(Exts.KU, true, Exts.keyUsage(KeyUsage.keyEncipherment)), tlsKu()))
                .isEqualTo(RuleStatus.PASS);
    }

    @Test
    void extendedKeyUsage() {
        Object[] p = {"presence", "MUST", "required", List.of("1.3.6.1.5.5.7.3.1"), "permitted", List.of("1.3.6.1.5.5.7.3.2"),
                "forbidden", List.of("1.3.6.1.5.5.7.3.4", "2.5.29.37.0"), "allowOthers", false};
        assertThat(st(EKU, base(), p)).isEqualTo(RuleStatus.PASS);
        assertThat(st(EKU, base().removeExt(Exts.EKU).ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.4")), p)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(EKU, base().removeExt(Exts.EKU).ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.2")), p)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(EKU, base().removeExt(Exts.EKU), p)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(EKU, base().removeExt(Exts.EKU).ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.1", "1.2.3.4")), p)).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void basicConstraints() {
        Object[] leaf = {"presence", "MAY", "ca", false, "critical", true, "pathLen", "absent"};
        assertThat(st(BASIC_CONSTRAINTS, base(), leaf)).isEqualTo(RuleStatus.PASS);
        assertThat(st(BASIC_CONSTRAINTS, base().ext(Exts.BC, true, Exts.basicConstraints(true, null)), leaf)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(BASIC_CONSTRAINTS, base().ext(Exts.BC, false, Exts.basicConstraints(false, null)), leaf)).isEqualTo(RuleStatus.FAIL);
        Object[] ca = {"presence", "MUST", "ca", true, "critical", true, "pathLen", "0"};
        assertThat(st(BASIC_CONSTRAINTS, base().ext(Exts.BC, true, Exts.basicConstraints(true, 0)), ca)).isEqualTo(RuleStatus.PASS);
        assertThat(st(BASIC_CONSTRAINTS, base().ext(Exts.BC, true, Exts.basicConstraints(true, 1)), ca)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(BASIC_CONSTRAINTS, base(), ca)).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void subjectKeyIdentifier() {
        var k = Keys.p256();
        TbsCertBuilder b = base().publicKey(k.getPublic()).ext(Exts.SKI, false, Exts.ski(Exts.keyId(k.getPublic())));
        assertThat(st(SKI, b, "presence", "MUST", "requireMethod1", true)).isEqualTo(RuleStatus.PASS);
        assertThat(st(SKI, base(), "presence", "MUST")).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SKI, base().ext(Exts.SKI, false, Exts.ski(new byte[]{1, 2, 3})), "presence", "MUST", "requireMethod1", true)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SKI, b, "presence", "MUST_NOT")).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void authorityKeyIdentifier() {
        assertThat(st(AKI, base(), "presence", "MUST")).isEqualTo(RuleStatus.PASS);
        assertThat(st(AKI, base().removeExt(Exts.AKI), "presence", "MUST")).isEqualTo(RuleStatus.FAIL);
        assertThat(st(AKI, base().removeExt(Exts.AKI).ext(Exts.AKI, true, Exts.aki(new byte[]{1})), "presence", "MUST")).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void sanPresence() {
        assertThat(st(SAN_PRESENCE, base(), "presence", "MUST")).isEqualTo(RuleStatus.PASS);
        assertThat(st(SAN_PRESENCE, base().removeExt(Exts.SAN), "presence", "MUST")).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SAN_PRESENCE, base().removeExt(Exts.SAN).ext(Exts.SAN, true, Exts.sanDns(DemoFixtures.DOMAIN)), "presence", "MUST")).isEqualTo(RuleStatus.FAIL);
        TbsCertBuilder empty = base().subject(new org.bouncycastle.asn1.x500.X500Name(new org.bouncycastle.asn1.x500.RDN[0]));
        assertThat(st(SAN_PRESENCE, empty, "presence", "MUST")).isEqualTo(RuleStatus.FAIL); // must be critical
        assertThat(st(SAN_PRESENCE, empty.removeExt(Exts.SAN).ext(Exts.SAN, true, Exts.sanDns(DemoFixtures.DOMAIN)), "presence", "MUST")).isEqualTo(RuleStatus.PASS);
    }

    static TbsCertBuilder san(String... dns) {
        return base().subject("O=x").removeExt(Exts.SAN).ext(Exts.SAN, false, Exts.sanDns(dns));
    }

    @Test
    void tlsSanIdentities() {
        assertThat(st(SAN_TLS, base())).isEqualTo(RuleStatus.PASS);
        assertThat(st(SAN_TLS, base().removeExt(Exts.SAN).ext(Exts.SAN, false, Exts.sanEmail("a@b.in")))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SAN_TLS, san("localhost"))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SAN_TLS, san("printer.local"))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SAN_TLS, san("bad_label.example.in"))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SAN_TLS, san("trailing.dot.in."))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SAN_TLS, san("a.in", "a.in"))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SAN_TLS, san("-lead.in"))).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void tlsSanWildcardAndIdn() {
        assertThat(st(SAN_TLS, san("*.synthetic-demo-nixi.in"))).isEqualTo(RuleStatus.PASS);
        assertThat(st(SAN_TLS, san("*.in"))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SAN_TLS, san("foo.*.synthetic-demo-nixi.in"))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SAN_TLS, san("f*o.synthetic-demo-nixi.in"))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SAN_TLS, san("*.synthetic-demo-nixi.in"), "allowWildcard", false)).isEqualTo(RuleStatus.FAIL);
        // valid A-label (punycode of "भारत" = xn--h2brj9c) and an invalid xn-- label
        assertThat(st(SAN_TLS, san("www.xn--h2brj9c"))).isEqualTo(RuleStatus.PASS);
        // undecodable Punycode; IDNA2008 code-point validity is delegated to engines (Java IDN implements IDNA2003)
        assertThat(st(SAN_TLS, san("xn--a.synthetic-demo-nixi.in"))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SAN_TLS, san("ab--cd.synthetic-demo-nixi.in"))).isEqualTo(RuleStatus.FAIL);
        // U-label must not appear in dNSName
        assertThat(st(SAN_TLS, san("www.भारत"))).isEqualTo(RuleStatus.FAIL);
    }

    static TbsCertBuilder ip(String addr) throws Exception {
        return base().subject("O=x").removeExt(Exts.SAN).ext(Exts.SAN, false,
                Exts.san(new GeneralName(GeneralName.iPAddress, new DEROctetString(java.net.InetAddress.getByName(addr).getAddress()))));
    }

    @Test
    void tlsSanReservedIp() throws Exception {
        assertThat(st(SAN_TLS, ip("203.0.114.10"))).isEqualTo(RuleStatus.PASS);
        for (String r : List.of("10.1.2.3", "192.168.1.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "203.0.113.5", "::1", "fd00::1", "fe80::1", "2001:db8::1")) {
            assertThat(st(SAN_TLS, ip(r))).as(r).isEqualTo(RuleStatus.FAIL);
        }
        assertThat(st(SAN_TLS, ip("2606:4700::1111"))).isEqualTo(RuleStatus.PASS);
        assertThat(st(SAN_TLS, ip("203.0.114.10"), "allowIp", false)).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void commonNameNotInSan() {
        assertThat(st(SUBJECT_CN_IN_SAN, base())).isEqualTo(RuleStatus.PASS);
        assertThat(st(SUBJECT_CN_IN_SAN, base().subject("CN=other.synthetic-demo-nixi.in"))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SUBJECT_CN_IN_SAN, base().subject("O=Only Org"))).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void subjectAttributes() {
        Object[] dv = {"allowed", List.of("2.5.4.6", "2.5.4.3"), "atMostOnce", List.of("2.5.4.3")};
        assertThat(st(SUBJECT_ATTRIBUTES, base(), dv)).isEqualTo(RuleStatus.PASS);
        assertThat(st(SUBJECT_ATTRIBUTES, base().subject("CN=" + DemoFixtures.DOMAIN + ",O=Not Allowed In DV"), dv)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SUBJECT_ATTRIBUTES, base().subject("CN=a.in,CN=b.in"), dv)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SUBJECT_ATTRIBUTES, base(), "required", List.of("2.5.4.10"))).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void subjectEncoding() {
        assertThat(st(SUBJECT_ENCODING, base())).isEqualTo(RuleStatus.PASS);
        org.bouncycastle.asn1.x500.X500NameBuilder c = new org.bouncycastle.asn1.x500.X500NameBuilder();
        c.addRDN(org.bouncycastle.asn1.x500.style.BCStyle.C, new org.bouncycastle.asn1.DERPrintableString("India"));
        assertThat(st(SUBJECT_ENCODING, base().subject(c.build()))).isEqualTo(RuleStatus.FAIL);
        org.bouncycastle.asn1.x500.X500NameBuilder nb = new org.bouncycastle.asn1.x500.X500NameBuilder();
        nb.addRDN(org.bouncycastle.asn1.x500.style.BCStyle.O, new DERIA5String("ia5 org"));
        assertThat(st(SUBJECT_ENCODING, base().subject(nb.build()))).isEqualTo(RuleStatus.FAIL);
        org.bouncycastle.asn1.x500.X500NameBuilder ws = new org.bouncycastle.asn1.x500.X500NameBuilder();
        ws.addRDN(org.bouncycastle.asn1.x500.style.BCStyle.O, new DERUTF8String(" padded "));
        assertThat(st(SUBJECT_ENCODING, base().subject(ws.build()))).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void certificatePolicies() {
        Object[] dv = {"presence", "MUST", "requiredOneOf", List.of("2.23.140.1.2.1"), "allowedOther", List.of("*"), "allowedQualifiers", List.of("1.3.6.1.5.5.7.2.1")};
        assertThat(st(POLICIES, base(), dv)).isEqualTo(RuleStatus.PASS);
        assertThat(st(POLICIES, base().removeExt(Exts.CP).ext(Exts.CP, false, Exts.policies("2.23.140.1.2.2")), dv)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(POLICIES, base().removeExt(Exts.CP).ext(Exts.CP, false, Exts.policies("2.23.140.1.2.1", "2.5.29.32.0")), dv)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(POLICIES, base().removeExt(Exts.CP), dv)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(POLICIES, base().removeExt(Exts.CP).ext(Exts.CP, false, Exts.policies("2.23.140.1.2.1", "2.23.140.1.2.1")), dv)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(POLICIES, base().removeExt(Exts.CP).ext(Exts.CP, false, Exts.policies("2.23.140.1.2.1", "1.2.3")), "requiredOneOf",
                List.of("2.23.140.1.2.1"), "allowedOther", List.of())).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void authorityInformationAccess() {
        assertThat(st(AIA, base(), "requireCaIssuers", true)).isEqualTo(RuleStatus.PASS);
        assertThat(st(AIA, base().removeExt(Exts.AIA).ext(Exts.AIA, false, Exts.aia("https://ocsp.x.in", null)))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(AIA, base().removeExt(Exts.AIA).ext(Exts.AIA, false, Exts.aia("http://ocsp.x.in", null)), "requireCaIssuers", true)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(AIA, base().removeExt(Exts.AIA), "requireOcsp", true)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(AIA, base().removeExt(Exts.AIA))).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void crlDistributionPoints() {
        Object[] br = {"presence", "BR_SUBSCRIBER", "shortLivedMaxSeconds", 604800};
        assertThat(st(CDP, base(), br)).isEqualTo(RuleStatus.PASS);
        // OCSP AIA present -> CDP optional
        assertThat(st(CDP, base().removeExt(Exts.CDP), br)).isEqualTo(RuleStatus.PASS);
        // no OCSP AIA, not short-lived -> CDP required
        assertThat(st(CDP, base().removeExt(Exts.CDP).removeExt(Exts.AIA), br)).isEqualTo(RuleStatus.FAIL);
        // short-lived (<= 7 days) -> optional
        TbsCertBuilder sl = base().removeExt(Exts.CDP).removeExt(Exts.AIA).validity(NOW, NOW.plusSeconds(604800 - 1));
        assertThat(st(CDP, sl, br)).isEqualTo(RuleStatus.PASS);
        assertThat(st(CDP, base().removeExt(Exts.CDP).ext(Exts.CDP, false, Exts.cdp("ldap://crl.x.in/c")), br)).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void nameConstraints() {
        assertThat(st(NAME_CONSTRAINTS, base(), "presence", "MUST_NOT")).isEqualTo(RuleStatus.PASS);
        assertThat(st(NAME_CONSTRAINTS, base().ext(Exts.NC, true, Exts.nameConstraintsPermittedDns("x.in")), "presence", "MUST_NOT")).isEqualTo(RuleStatus.FAIL);
        assertThat(st(NAME_CONSTRAINTS, base().ext(Exts.NC, true, Exts.nameConstraintsPermittedDns("x.in")), "presence", "MAY")).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void precertPoison() {
        ParsedCertificate pre = Parse.tbs(fx.tlsServer(Keys.p256().getPublic(), NOW, true, 0).buildTbs());
        assertThat(R.eval(CT_POISON, pre).status()).isEqualTo(RuleStatus.PASS);
        TbsCertBuilder bad = fx.tlsServer(Keys.p256().getPublic(), NOW, false, 0).ext(Exts.POISON, false, Exts.poison());
        assertThat(R.eval(CT_POISON, Parse.tbs(bad.buildTbs())).status()).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void embeddedScts() {
        Object[] p = {"required", true, "minSctsShortLived", 2, "minSctsLongLived", 3, "shortLivedMaxDays", 180};
        assertThat(R.eval(CT_SCT_LIST, Parse.tbs(fx.tlsServer(Keys.p256().getPublic(), NOW, false, 2).buildTbs()), p).status()).isEqualTo(RuleStatus.PASS);
        assertThat(R.eval(CT_SCT_LIST, Parse.tbs(fx.tlsServer(Keys.p256().getPublic(), NOW, false, 1).buildTbs()), p).status()).isEqualTo(RuleStatus.FAIL);
        assertThat(R.eval(CT_SCT_LIST, Parse.tbs(fx.tlsServer(Keys.p256().getPublic(), NOW, false, 0).buildTbs()), p).status()).isEqualTo(RuleStatus.FAIL);
        TbsCertBuilder longLived = fx.tlsServer(Keys.p256().getPublic(), NOW, false, 2).validity(NOW, NOW.plus(Duration.ofDays(181)));
        assertThat(R.eval(CT_SCT_LIST, Parse.tbs(longLived.buildTbs()), p).status()).isEqualTo(RuleStatus.FAIL);
        TbsCertBuilder malformed = fx.tlsServer(Keys.p256().getPublic(), NOW, false, 0).ext(Exts.SCT, false, Exts.der(new DEROctetString(new byte[]{0, 5, 1})));
        assertThat(R.eval(CT_SCT_LIST, Parse.tbs(malformed.buildTbs()), p).status()).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void smimeMailbox() throws Exception {
        TbsCertBuilder ok = fx.smimeStrictSigning(Keys.p256().getPublic(), NOW, "alice@synthetic-demo-nixi.in");
        assertThat(st(SMIME_MAILBOX, ok)).isEqualTo(RuleStatus.PASS);
        assertThat(st(SMIME_MAILBOX, ok.copy().removeExt(Exts.SAN).ext(Exts.SAN, false, Exts.sanEmail("not-an-address")))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SMIME_MAILBOX, ok.copy().removeExt(Exts.SAN).ext(Exts.SAN, false, Exts.sanEmail("अनु@synthetic-demo-nixi.in")))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SMIME_MAILBOX, ok.copy().removeExt(Exts.SAN).ext(Exts.SAN, false, smtpUtf8("अनु@synthetic-demo-nixi.in")))).isEqualTo(RuleStatus.PASS);
        assertThat(st(SMIME_MAILBOX, ok.copy().removeExt(Exts.SAN).ext(Exts.SAN, false, smtpUtf8("ascii@synthetic-demo-nixi.in")))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SMIME_MAILBOX, ok.copy().removeExt(Exts.SAN).ext(Exts.SAN, false, smtpUtf8("अनु@उदाहरण.भारत")))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SMIME_MAILBOX, ok.copy().removeExt(Exts.SAN).ext(Exts.SAN, false, Exts.sanDns("x.in")))).isEqualTo(RuleStatus.FAIL);
    }

    static byte[] smtpUtf8(String mbox) {
        org.bouncycastle.asn1.ASN1EncodableVector v = new org.bouncycastle.asn1.ASN1EncodableVector();
        v.add(new ASN1ObjectIdentifier("1.3.6.1.5.5.7.8.9"));
        v.add(new DERTaggedObject(true, 0, new DERUTF8String(mbox)));
        return Exts.san(new GeneralName(GeneralName.otherName, new DERSequence(v)));
    }

    static Map<String, Object> unused() {
        return Map.of();
    }

    static TbsCertBuilder ku(java.security.PublicKey k, int bits) {
        return fx.smimeStrictSigning(k, NOW, "alice@synthetic-demo-nixi.in").removeExt(Exts.KU).ext(Exts.KU, true, Exts.keyUsage(bits));
    }

    @Test
    void smimeKeyUsage() {
        var ec = Keys.p256().getPublic();
        var rsa = Keys.rsa(2048).getPublic();
        // signing-only: digitalSignature (+ nonRepudiation)
        assertThat(st(SMIME_KEY_USAGE, ku(ec, KeyUsage.digitalSignature), "generation", "STRICT")).isEqualTo(RuleStatus.PASS);
        assertThat(st(SMIME_KEY_USAGE, ku(ec, KeyUsage.digitalSignature | KeyUsage.nonRepudiation), "generation", "STRICT", "usage", "SIGNING")).isEqualTo(RuleStatus.PASS);
        // RSA key management: keyEncipherment; dataEncipherment only outside Strict
        assertThat(st(SMIME_KEY_USAGE, ku(rsa, KeyUsage.keyEncipherment), "generation", "STRICT", "usage", "KEY_MANAGEMENT")).isEqualTo(RuleStatus.PASS);
        assertThat(st(SMIME_KEY_USAGE, ku(rsa, KeyUsage.keyEncipherment | KeyUsage.dataEncipherment), "generation", "STRICT")).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SMIME_KEY_USAGE, ku(rsa, KeyUsage.keyEncipherment | KeyUsage.dataEncipherment), "generation", "LEGACY")).isEqualTo(RuleStatus.PASS);
        // RSA dual use
        assertThat(st(SMIME_KEY_USAGE, ku(rsa, KeyUsage.digitalSignature | KeyUsage.keyEncipherment), "generation", "MULTIPURPOSE", "usage", "DUAL")).isEqualTo(RuleStatus.PASS);
        // EC key management: keyAgreement; encipherOnly and decipherOnly together are forbidden
        assertThat(st(SMIME_KEY_USAGE, ku(ec, KeyUsage.keyAgreement | KeyUsage.encipherOnly), "generation", "STRICT", "usage", "KEY_MANAGEMENT")).isEqualTo(RuleStatus.PASS);
        assertThat(st(SMIME_KEY_USAGE, ku(ec, KeyUsage.keyAgreement | KeyUsage.encipherOnly | KeyUsage.decipherOnly), "generation", "STRICT")).isEqualTo(RuleStatus.FAIL);
        // keyEncipherment is not an EC pattern; CA bits are never permitted
        assertThat(st(SMIME_KEY_USAGE, ku(ec, KeyUsage.keyEncipherment), "generation", "LEGACY")).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SMIME_KEY_USAGE, ku(ec, KeyUsage.digitalSignature | KeyUsage.keyCertSign), "generation", "LEGACY")).isEqualTo(RuleStatus.FAIL);
        // usage mismatch, absence
        assertThat(st(SMIME_KEY_USAGE, ku(ec, KeyUsage.digitalSignature), "generation", "STRICT", "usage", "KEY_MANAGEMENT")).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SMIME_KEY_USAGE, ku(ec, KeyUsage.digitalSignature).removeExt(Exts.KU), "generation", "STRICT")).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void profileRetired() {
        RuleResult r = R.eval(PROFILE_RETIRED, p(base()), "reason", "BR 7.1.2.4 retired");
        assertThat(r.status()).isEqualTo(RuleStatus.FAIL);
        assertThat(r.messages()).containsExactly("BR 7.1.2.4 retired");
    }
}
