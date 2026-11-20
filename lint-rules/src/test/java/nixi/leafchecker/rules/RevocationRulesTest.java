package nixi.leafchecker.rules;

import nixi.leafchecker.model.Form;
import nixi.leafchecker.model.ParsedCrl;
import nixi.leafchecker.model.ParsedOcspResponse;
import nixi.leafchecker.model.Phase;
import nixi.leafchecker.testkit.CrlBuilder;
import nixi.leafchecker.testkit.DemoFixtures;
import nixi.leafchecker.testkit.Exts;
import nixi.leafchecker.testkit.Keys;
import nixi.leafchecker.testkit.Parse;
import nixi.leafchecker.testkit.SyntheticPki;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

import static nixi.leafchecker.rules.revocation.RevocationRules.*;
import static org.assertj.core.api.Assertions.assertThat;

class RevocationRulesTest {
    static DemoFixtures fx;
    static final Instant NOW = Instant.parse("2026-11-20T10:00:00Z");
    static final List<String> SIG = List.of("300a06082a8648ce3d040302");

    @BeforeAll
    static void init() {
        fx = new DemoFixtures(DemoFixtures.locateKeys());
    }

    static CrlBuilder crl() {
        return fx.subscriberCrl(NOW, 10);
    }

    static ParsedCrl tbs(CrlBuilder b) {
        return Parse.crl(b.buildTbs(), Form.TBS);
    }

    static RuleStatus st(Rule r, CrlBuilder b, Object... kv) {
        return R.evalAt(r, tbs(b), Phase.PRE_SIGN, NOW, kv).status();
    }

    @Test
    void crlVersion() {
        assertThat(st(CRL_VERSION, crl())).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void crlSigAlgMismatch() {
        byte[] tbs = crl().buildTbs();
        byte[] signed = nixi.leafchecker.testkit.TbsCertBuilder.assemble(tbs, Keys.sigAlgFor(Keys.rsa(2048).getPrivate()), new byte[8]);
        assertThat(R.evalAt(CRL_SIGALG_MATCH, Parse.crl(signed, Form.SIGNED), Phase.POST_SIGN, NOW).status()).isEqualTo(RuleStatus.FAIL);
        assertThat(R.evalAt(CRL_SIGALG_MATCH, Parse.crl(DemoFixtures.signWith(fx.g2Key, tbs), Form.SIGNED), Phase.POST_SIGN, NOW).status()).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void crlSigAlgAllowed() {
        assertThat(st(CRL_SIGALG_ALLOWED, crl(), "allowedDerHex", SIG)).isEqualTo(RuleStatus.PASS);
        assertThat(st(CRL_SIGALG_ALLOWED, crl(), "allowedDerHex", List.of("300d06092a864886f70d01010b0500"))).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void crlTimeEncoding() {
        assertThat(st(CRL_TIME_ENCODING, crl())).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void crlNextUpdateInterval() {
        assertThat(st(CRL_UPDATE_INTERVAL, crl(), "maxIntervalSeconds", 864000)).isEqualTo(RuleStatus.PASS);
        assertThat(st(CRL_UPDATE_INTERVAL, crl().times(NOW, NOW.plus(Duration.ofDays(11))), "maxIntervalSeconds", 864000)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(CRL_UPDATE_INTERVAL, crl().times(NOW, NOW.plusSeconds(864000)), "maxIntervalSeconds", 864000)).isEqualTo(RuleStatus.PASS);
        assertThat(st(CRL_UPDATE_INTERVAL, crl().times(NOW, null), "maxIntervalSeconds", 864000)).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void crlFreshness() {
        Object[] p = {"maxFutureSkewSeconds", 300, "maxAgeSeconds", 604800};
        assertThat(st(CRL_FRESHNESS, crl(), p)).isEqualTo(RuleStatus.PASS);
        assertThat(st(CRL_FRESHNESS, crl().times(NOW.plusSeconds(3600), NOW.plus(Duration.ofDays(5))), p)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(CRL_FRESHNESS, crl().times(NOW.minus(Duration.ofDays(8)), NOW.plus(Duration.ofDays(1))), p)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(CRL_FRESHNESS, crl().times(NOW.minus(Duration.ofDays(3)), NOW.minusSeconds(1)), p)).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void crlNumber() {
        assertThat(st(CRL_NUMBER_RULE, crl())).isEqualTo(RuleStatus.PASS);
        CrlBuilder none = new CrlBuilder().issuer(SyntheticPki.ISSUING).sigAlg(Keys.sigAlgFor(fx.g2Key)).times(NOW, NOW.plus(Duration.ofDays(1)))
                .ext(Exts.AKI, false, Exts.aki(Exts.keyId(fx.g2Pub)));
        assertThat(st(CRL_NUMBER_RULE, none)).isEqualTo(RuleStatus.FAIL);
        CrlBuilder crit = new CrlBuilder().issuer(SyntheticPki.ISSUING).sigAlg(Keys.sigAlgFor(fx.g2Key)).times(NOW, NOW.plus(Duration.ofDays(1)))
                .ext(Exts.AKI, false, Exts.aki(Exts.keyId(fx.g2Pub))).ext(Exts.CRL_NUMBER, true, Exts.crlNumber(4));
        assertThat(st(CRL_NUMBER_RULE, crit)).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void crlNumberMonotonic() {
        Map<ContextKey, Object> prev = new EnumMap<>(ContextKey.class);
        prev.put(ContextKey.PREVIOUS_CRL_NUMBER, BigInteger.valueOf(10));
        assertThat(R.eval(CRL_NUMBER_RULE, tbs(crl()), Phase.PRE_SIGN, NOW, prev).status()).isEqualTo(RuleStatus.FAIL);
        prev.put(ContextKey.PREVIOUS_CRL_NUMBER, BigInteger.valueOf(9));
        assertThat(R.eval(CRL_NUMBER_RULE, tbs(crl()), Phase.PRE_SIGN, NOW, prev).status()).isEqualTo(RuleStatus.PASS);
        assertThat(st(CRL_NUMBER_RULE, crl(), "requirePrevious", true)).isEqualTo(RuleStatus.INDETERMINATE);
    }

    @Test
    void crlAki() {
        assertThat(st(CRL_AKI, crl())).isEqualTo(RuleStatus.PASS);
        CrlBuilder none = new CrlBuilder().issuer(SyntheticPki.ISSUING).sigAlg(Keys.sigAlgFor(fx.g2Key)).times(NOW, NOW.plus(Duration.ofDays(1)))
                .ext(Exts.CRL_NUMBER, false, Exts.crlNumber(1));
        assertThat(st(CRL_AKI, none)).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void crlExtensions() {
        Object[] p = {"allowed", List.of(Exts.AKI, Exts.CRL_NUMBER, Exts.IDP)};
        assertThat(st(CRL_EXTENSIONS, crl(), p)).isEqualTo(RuleStatus.PASS);
        assertThat(st(CRL_EXTENSIONS, crl().ext(Exts.CRL_NUMBER, false, Exts.crlNumber(11)), p)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(CRL_EXTENSIONS, crl().ext("2.5.29.27", true, Exts.crlNumber(9)), p)).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void crlEntryReason() {
        Object[] p = {"allowedReasons", List.of("1", "3", "4", "5", "9")};
        assertThat(st(CRL_ENTRY_REASONS, crl().revoke(BigInteger.TEN, NOW.minusSeconds(3600), 1), p)).isEqualTo(RuleStatus.PASS);
        assertThat(st(CRL_ENTRY_REASONS, crl().revoke(BigInteger.TEN, NOW.minusSeconds(3600), 6), p)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(CRL_ENTRY_REASONS, crl().revoke(BigInteger.TEN, NOW.minusSeconds(3600), 0), p)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(CRL_ENTRY_REASONS, crl().revoke(BigInteger.TEN, NOW.minusSeconds(3600), null), p)).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void crlDuplicateSerial() {
        assertThat(st(CRL_ENTRY_UNIQUE, crl().revoke(BigInteger.TEN, NOW.minusSeconds(3600), 1).revoke(BigInteger.TWO, NOW.minusSeconds(3600), 1))).isEqualTo(RuleStatus.PASS);
        assertThat(st(CRL_ENTRY_UNIQUE, crl().revoke(BigInteger.TEN, NOW.minusSeconds(3600), 1).revoke(BigInteger.TEN, NOW.minusSeconds(60), 4))).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void crlRevocationAfterThisUpdate() {
        // thisUpdate = NOW - 60 s
        assertThat(st(CRL_ENTRY_DATE, crl().revoke(BigInteger.TEN, NOW.minusSeconds(61), 1))).isEqualTo(RuleStatus.PASS);
        assertThat(st(CRL_ENTRY_DATE, crl().revoke(BigInteger.TEN, NOW.minusSeconds(30), 1))).isEqualTo(RuleStatus.FAIL);
    }

    static byte[] idp(boolean user, boolean ca, String uri) {
        org.bouncycastle.asn1.x509.DistributionPointName dpn = uri == null ? null : new org.bouncycastle.asn1.x509.DistributionPointName(
                new org.bouncycastle.asn1.x509.GeneralNames(new org.bouncycastle.asn1.x509.GeneralName(org.bouncycastle.asn1.x509.GeneralName.uniformResourceIdentifier, uri)));
        return Exts.der(new org.bouncycastle.asn1.x509.IssuingDistributionPoint(dpn, user, ca, null, false, false));
    }

    @Test
    void crlScope() {
        assertThat(st(CRL_SCOPE, crl(), "scope", "FULL")).isEqualTo(RuleStatus.PASS);
        assertThat(st(CRL_SCOPE, crl().ext(Exts.IDP, true, idp(true, false, null)), "scope", "FULL")).isEqualTo(RuleStatus.FAIL);
        assertThat(st(CRL_SCOPE, crl().ext(Exts.IDP, true, idp(true, false, null)), "scope", "USER_ONLY")).isEqualTo(RuleStatus.PASS);
        assertThat(st(CRL_SCOPE, crl().ext(Exts.IDP, false, idp(true, false, null)), "scope", "USER_ONLY")).isEqualTo(RuleStatus.FAIL);
        assertThat(st(CRL_SCOPE, crl(), "scope", "PARTITIONED")).isEqualTo(RuleStatus.FAIL);
        assertThat(st(CRL_SCOPE, crl().ext(Exts.IDP, true, idp(false, false, "http://crl.x.in/p1.crl")), "scope", "PARTITIONED",
                "expectedUris", List.of("http://crl.x.in/p1.crl"))).isEqualTo(RuleStatus.PASS);
        assertThat(st(CRL_SCOPE, crl().ext(Exts.IDP, true, idp(false, false, "http://crl.x.in/p2.crl")), "scope", "PARTITIONED",
                "expectedUris", List.of("http://crl.x.in/p1.crl"))).isEqualTo(RuleStatus.FAIL);
        // both onlyContainsUserCerts and onlyContainsCACerts asserted (hand-encoded; BC refuses to build it): FAIL, or malformed (engine maps to FAIL)
        byte[] both = {0x30, 0x06, (byte) 0x81, 0x01, (byte) 0xFF, (byte) 0x82, 0x01, (byte) 0xFF};
        try {
            assertThat(st(CRL_SCOPE, crl().ext(Exts.IDP, true, both), "scope", "CA_ONLY")).isEqualTo(RuleStatus.FAIL);
        } catch (IllegalArgumentException malformed) {
            assertThat(malformed).hasMessageContaining("only one");
        }
    }

    // ------------------------------------------------------------------ OCSP

    static ParsedOcspResponse ocspTbs(nixi.leafchecker.testkit.OcspBuilder b) {
        return Parse.ocsp(b.buildTbs(), Form.TBS);
    }

    @Test
    void ocspStatus() {
        ParsedOcspResponse ok = Parse.ocsp(fx.ocspGood(BigInteger.TEN, NOW, false).sign(fx.g2Key), Form.SIGNED);
        assertThat(R.evalAt(OCSP_STATUS, ok, Phase.POST_SIGN, NOW).status()).isEqualTo(RuleStatus.PASS);
        byte[] unauthorized = Exts.der(new DERSequence(new org.bouncycastle.asn1.ASN1Encodable[]{new org.bouncycastle.asn1.ASN1Enumerated(6)}));
        assertThat(R.evalAt(OCSP_STATUS, Parse.ocsp(unauthorized, Form.SIGNED), Phase.POST_SIGN, NOW).status()).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void ocspSigAlg() {
        ParsedOcspResponse ok = Parse.ocsp(fx.ocspGood(BigInteger.TEN, NOW, false).sign(fx.g2Key), Form.SIGNED);
        assertThat(R.evalAt(OCSP_SIGALG_ALLOWED, ok, Phase.POST_SIGN, NOW, "allowedDerHex", SIG).status()).isEqualTo(RuleStatus.PASS);
        assertThat(R.evalAt(OCSP_SIGALG_ALLOWED, ok, Phase.POST_SIGN, NOW, "allowedDerHex", List.of("00")).status()).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void ocspValidityInterval() {
        Object[] p = {"minSeconds", 28800, "maxSeconds", 864000};
        assertThat(R.evalAt(OCSP_VALIDITY_INTERVAL, ocspTbs(fx.ocspGood(BigInteger.TEN, NOW, false)), Phase.PRE_SIGN, NOW, p).status()).isEqualTo(RuleStatus.PASS);
        // exactly 8 hours inclusive: nextUpdate - thisUpdate + 1 s = 28800
        var exact = fx.ocspGood(BigInteger.TEN, NOW, false).times(NOW, NOW, NOW.plusSeconds(28799));
        assertThat(R.evalAt(OCSP_VALIDITY_INTERVAL, ocspTbs(exact), Phase.PRE_SIGN, NOW, p).status()).isEqualTo(RuleStatus.PASS);
        var shortr = fx.ocspGood(BigInteger.TEN, NOW, false).times(NOW, NOW, NOW.plusSeconds(28798));
        assertThat(R.evalAt(OCSP_VALIDITY_INTERVAL, ocspTbs(shortr), Phase.PRE_SIGN, NOW, p).status()).isEqualTo(RuleStatus.FAIL);
        var longr = fx.ocspGood(BigInteger.TEN, NOW, false).times(NOW, NOW, NOW.plus(Duration.ofDays(10)));
        assertThat(R.evalAt(OCSP_VALIDITY_INTERVAL, ocspTbs(longr), Phase.PRE_SIGN, NOW, p).status()).isEqualTo(RuleStatus.FAIL);
        var none = fx.ocspGood(BigInteger.TEN, NOW, false).times(NOW, NOW, null);
        assertThat(R.evalAt(OCSP_VALIDITY_INTERVAL, ocspTbs(none), Phase.PRE_SIGN, NOW, p).status()).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void ocspFreshness() {
        Object[] p = {"maxFutureSkewSeconds", 300, "maxAgeSeconds", 345600};
        assertThat(R.evalAt(OCSP_FRESHNESS, ocspTbs(fx.ocspGood(BigInteger.TEN, NOW, false)), Phase.PRE_SIGN, NOW, p).status()).isEqualTo(RuleStatus.PASS);
        var future = fx.ocspGood(BigInteger.TEN, NOW, false).times(NOW.plusSeconds(600), NOW.plusSeconds(600), NOW.plus(Duration.ofDays(2)));
        assertThat(R.evalAt(OCSP_FRESHNESS, ocspTbs(future), Phase.PRE_SIGN, NOW, p).status()).isEqualTo(RuleStatus.FAIL);
        var stale = fx.ocspGood(BigInteger.TEN, NOW, false).times(NOW.minus(Duration.ofDays(5)), NOW.minus(Duration.ofDays(5)), NOW.plus(Duration.ofDays(2)));
        assertThat(R.evalAt(OCSP_FRESHNESS, ocspTbs(stale), Phase.PRE_SIGN, NOW, p).status()).isEqualTo(RuleStatus.FAIL);
        var expired = fx.ocspGood(BigInteger.TEN, NOW, false).times(NOW.minus(Duration.ofDays(1)), NOW.minus(Duration.ofDays(1)), NOW.minusSeconds(1));
        assertThat(R.evalAt(OCSP_FRESHNESS, ocspTbs(expired), Phase.PRE_SIGN, NOW, p).status()).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void ocspSingleResponses() {
        assertThat(R.evalAt(OCSP_SINGLE_RESPONSES, ocspTbs(fx.ocspGood(BigInteger.TEN, NOW, false)), Phase.PRE_SIGN, NOW, "maxResponses", 1).status()).isEqualTo(RuleStatus.PASS);
    }

    static Object unused() {
        return new DERTaggedObject(true, 0, ASN1Boolean.TRUE);
    }
}
