package nixi.leafchecker.linking;

import nixi.leafchecker.model.Form;
import nixi.leafchecker.model.Hashes;
import nixi.leafchecker.model.ParsedCertificate;
import nixi.leafchecker.model.Phase;
import nixi.leafchecker.rules.ContextKey;
import nixi.leafchecker.rules.CtLogList;
import nixi.leafchecker.rules.IssuerContext;
import nixi.leafchecker.rules.RuleContext;
import nixi.leafchecker.rules.RuleParams;
import nixi.leafchecker.rules.RuleResult;
import nixi.leafchecker.rules.RuleStatus;
import nixi.leafchecker.testkit.DemoFixtures;
import nixi.leafchecker.testkit.Exts;
import nixi.leafchecker.testkit.Keys;
import nixi.leafchecker.testkit.Parse;
import nixi.leafchecker.testkit.SyntheticCtLog;
import nixi.leafchecker.testkit.SyntheticPki;
import nixi.leafchecker.testkit.TbsCertBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class CtRulesTest {
    static SyntheticPki pki;
    static final Instant NOW = Instant.parse("2026-11-20T10:00:00Z");
    static final Instant RETIRED_AT = Instant.parse("2026-06-01T00:00:00Z");
    static CtLogList logs;
    static SyntheticCtLog unknown;

    @BeforeAll
    static void init() {
        pki = new SyntheticPki();
        unknown = new SyntheticCtLog("Unlisted log", "Operator Z", Keys.p256());
        logs = new CtLogList("test", "1", NOW, List.of(
                log(pki.ctA1, "usable", null), log(pki.ctB1, "qualified", null), log(pki.ctA2, "retired", RETIRED_AT)));
    }

    static CtLogList.Log log(SyntheticCtLog l, String state, Instant since) {
        return new CtLogList.Log(l.logId, l.publicKey, l.description, l.operator, state, since, null, null);
    }

    static IssuerContext issuer(byte[] der) throws Exception {
        return new IssuerContext(Parse.cert(der, Form.SIGNED), DemoFixtures.x509(der), Hashes.sha256Hex(der), "t", Set.of("p"), List.of(), List.of());
    }

    static TbsCertBuilder precert(int days) {
        Instant nb = NOW.minusSeconds(60);
        return new TbsCertBuilder().issuer(SyntheticPki.ISSUING).subject("CN=www.synthetic-demo-nixi.in").publicKey(Keys.p256().getPublic())
                .signatureAlgorithm(Keys.sigAlgFor(pki.g2.getPrivate())).validity(nb, nb.plus(Duration.ofDays(days)).minusSeconds(1))
                .ext(Exts.AKI, false, Exts.aki(Exts.keyId(pki.g2.getPublic())))
                .ext(Exts.SAN, false, Exts.sanDns("www.synthetic-demo-nixi.in"))
                .ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.1"))
                .ext(Exts.POISON, true, Exts.poison());
    }

    static byte[] g2Spki() {
        return pki.g2.getPublic().getEncoded();
    }

    static RuleResult eval(ParsedCertificate c, byte[] issuerCert, CtLogList list, Object... params) throws Exception {
        Map<ContextKey, Object> m = new EnumMap<>(ContextKey.class);
        m.put(ContextKey.ISSUER, issuer(issuerCert));
        m.put(ContextKey.CT_LOG_LIST, list);
        Map<String, Object> p = new java.util.HashMap<>();
        for (int i = 0; i < params.length; i += 2) {
            p.put((String) params[i], params[i + 1]);
        }
        return CtRules.SCT_VERIFIED.evaluate(new RuleContext(c, Phase.POST_SIGN, NOW, new RuleParams(p), "p", m));
    }

    static ParsedCertificate fin(TbsCertBuilder pre, long ts, SyntheticCtLog... l) {
        return Parse.tbs(SyntheticCtLog.finalWithScts(pre, g2Spki(), ts, l).buildTbs());
    }

    @Test
    void validSctsSatisfyPolicy() throws Exception {
        long ts = NOW.minusSeconds(30).toEpochMilli();
        assertThat(eval(fin(precert(90), ts, pki.ctA1, pki.ctB1), pki.g2Cert, logs).status()).isEqualTo(RuleStatus.PASS);
        // > 180 days needs 3 SCTs
        RuleResult r = eval(fin(precert(181), ts, pki.ctA1, pki.ctB1), pki.g2Cert, logs);
        assertThat(r.status()).isEqualTo(RuleStatus.FAIL);
        assertThat(r.messages()).anyMatch(m -> m.contains("3 required"));
        // a retired log's SCT issued before retirement still counts toward the total
        long before = RETIRED_AT.minusSeconds(3600).toEpochMilli();
        TbsCertBuilder old = precert(181);
        ParsedCertificate mixed = Parse.tbs(SyntheticCtLog.finalWithScts(old, g2Spki(), before, pki.ctA1, pki.ctB1, pki.ctA2).buildTbs());
        assertThat(eval(mixed, pki.g2Cert, logs).status()).isEqualTo(RuleStatus.PASS);
        // after retirement it does not
        assertThat(eval(fin(precert(181), ts, pki.ctA1, pki.ctB1, pki.ctA2), pki.g2Cert, logs).status()).isEqualTo(RuleStatus.FAIL);
        // no SCT list at all
        assertThat(eval(Parse.tbs(precert(90).removeExt(Exts.POISON).buildTbs()), pki.g2Cert, logs).status()).isEqualTo(RuleStatus.FAIL);
        // future timestamp beyond skew
        assertThat(eval(fin(precert(90), NOW.plusSeconds(3600).toEpochMilli(), pki.ctA1, pki.ctB1), pki.g2Cert, logs).status()).isEqualTo(RuleStatus.FAIL);
        // a log state outside countableStates
        CtLogList pending = new CtLogList("t", "1", NOW, List.of(log(pki.ctA1, "pending", null), log(pki.ctB1, "qualified", null)));
        assertThat(eval(fin(precert(90), ts, pki.ctA1, pki.ctB1), pki.g2Cert, pending).status()).isEqualTo(RuleStatus.FAIL);
        // temporal interval excludes this notAfter
        CtLogList shard = new CtLogList("t", "1", NOW, List.of(
                new CtLogList.Log(pki.ctA1.logId, pki.ctA1.publicKey, "A1 2025 shard", pki.ctA1.operator, "usable", null,
                        Instant.parse("2025-01-01T00:00:00Z"), Instant.parse("2026-01-01T00:00:00Z")), log(pki.ctB1, "qualified", null)));
        assertThat(eval(fin(precert(90), ts, pki.ctA1, pki.ctB1), pki.g2Cert, shard).status()).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void forgedSctFails() throws Exception {
        long ts = NOW.minusSeconds(30).toEpochMilli();
        TbsCertBuilder pre = precert(90);
        // SCT signed over a different TBS (SAN changed after logging)
        TbsCertBuilder f = SyntheticCtLog.finalWithScts(pre, g2Spki(), ts, pki.ctA1, pki.ctB1);
        f.removeExt(Exts.SAN).ext(Exts.SAN, false, Exts.sanDns("evil.synthetic-demo-nixi.in"));
        RuleResult r = eval(Parse.tbs(f.buildTbs()), pki.g2Cert, logs);
        assertThat(r.status()).isEqualTo(RuleStatus.FAIL);
        assertThat(r.messages()).anyMatch(m -> m.contains("does not verify"));
        // SCT computed with the wrong issuer key hash
        ParsedCertificate wrongIssuer = Parse.tbs(SyntheticCtLog.finalWithScts(pre, pki.g1.getPublic().getEncoded(), ts, pki.ctA1, pki.ctB1).buildTbs());
        assertThat(eval(wrongIssuer, pki.g2Cert, logs).status()).isEqualTo(RuleStatus.FAIL);
        // log id of A1 but signed with another key
        SyntheticCtLog impostor = new SyntheticCtLog(pki.ctA1.description, pki.ctA1.operator, pki.ctA1.publicKey, Keys.p256().getPrivate());
        assertThat(eval(fin(pre, ts, impostor, pki.ctB1), pki.g2Cert, logs).status()).isEqualTo(RuleStatus.FAIL);
        // malformed SCT list
        TbsCertBuilder bad = precert(90).removeExt(Exts.POISON).ext(Exts.SCT, false, Exts.der(new org.bouncycastle.asn1.DEROctetString(new byte[]{0, 5, 1, 2})));
        assertThat(eval(Parse.tbs(bad.buildTbs()), pki.g2Cert, logs).messages()).anyMatch(m -> m.contains("malformed"));
    }

    @Test
    void unknownLogsDoNotCount() throws Exception {
        long ts = NOW.minusSeconds(30).toEpochMilli();
        RuleResult r = eval(fin(precert(90), ts, pki.ctA1, unknown), pki.g2Cert, logs);
        assertThat(r.status()).isEqualTo(RuleStatus.FAIL);
        assertThat(r.messages()).anyMatch(m -> m.contains("not in the pinned log list"));
        // two SCTs from the same log count once
        assertThat(eval(fin(precert(90), ts, pki.ctA1, pki.ctA1), pki.g2Cert, logs, "minOperators", 1).status()).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void operatorDiversity() throws Exception {
        long before = RETIRED_AT.minusSeconds(3600).toEpochMilli();
        // A1 and A2 share operator A
        RuleResult r = eval(fin(precert(90), before, pki.ctA1, pki.ctA2), pki.g2Cert, logs);
        assertThat(r.status()).isEqualTo(RuleStatus.FAIL);
        assertThat(r.messages()).anyMatch(m -> m.contains("1 log operator"));
        assertThat(eval(fin(precert(90), before, pki.ctA1, pki.ctA2), pki.g2Cert, logs, "minOperators", 1).status()).isEqualTo(RuleStatus.PASS);
        // only retired logs: no currently usable log
        CtLogList allRetired = new CtLogList("t", "1", NOW, List.of(log(pki.ctA1, "retired", RETIRED_AT), log(pki.ctB1, "retired", RETIRED_AT)));
        assertThat(eval(fin(precert(90), before, pki.ctA1, pki.ctB1), pki.g2Cert, allRetired).messages()).anyMatch(m -> m.contains("currently"));
    }

    @Test
    void sctAfterPrecertSigningCa() throws Exception {
        // The precertificate was signed by the PSC; SCTs bind the final issuer's key hash and the final issuer name/AKI.
        long ts = NOW.minusSeconds(30).toEpochMilli();
        TbsCertBuilder pre = precert(90).issuer(SyntheticPki.PSC).removeExt(Exts.AKI).ext(Exts.AKI, false, Exts.aki(Exts.keyId(pki.psc.getPublic())));
        TbsCertBuilder asFinal = pre.copy().issuer(SyntheticPki.ISSUING).removeExt(Exts.AKI).ext(Exts.AKI, false, Exts.aki(Exts.keyId(pki.g2.getPublic())));
        // Exts are ordered; rebuild with the AKI first as in the precert, so TBS reconstruction is exact.
        assertThat(eval(fin(asFinal, ts, pki.ctA1, pki.ctB1), pki.g2Cert, logs).status()).isEqualTo(RuleStatus.PASS);
        // SCTs computed over the PSC-issued form or the PSC key hash do not verify for the final certificate
        ParsedCertificate wrong = Parse.tbs(SyntheticCtLog.finalWithScts(asFinal, pki.psc.getPublic().getEncoded(), ts, pki.ctA1, pki.ctB1).buildTbs());
        assertThat(eval(wrong, pki.g2Cert, logs).status()).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void precertSigningCaProhibited() throws Exception {
        TbsCertBuilder pre = precert(90).issuer(SyntheticPki.PSC);
        Map<ContextKey, Object> m = new EnumMap<>(ContextKey.class);
        m.put(ContextKey.ISSUER, issuer(pki.pscCert));
        ParsedCertificate p = Parse.tbs(pre.buildTbs());
        assertThat(CtRules.PRECERT_SIGNING_CA_PROHIBITED.evaluate(new RuleContext(p, Phase.PRE_SIGN, NOW, new RuleParams(Map.of()), "p", m)).status())
                .isEqualTo(RuleStatus.FAIL);
        m.put(ContextKey.ISSUER, issuer(pki.g2Cert));
        assertThat(CtRules.PRECERT_SIGNING_CA_PROHIBITED.evaluate(new RuleContext(Parse.tbs(precert(90).buildTbs()), Phase.PRE_SIGN, NOW, new RuleParams(Map.of()), "p", m)).status())
                .isEqualTo(RuleStatus.PASS);
    }
}
