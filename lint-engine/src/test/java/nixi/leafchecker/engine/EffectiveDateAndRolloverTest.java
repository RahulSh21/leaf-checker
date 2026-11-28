package nixi.leafchecker.engine;

import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Form;
import nixi.leafchecker.model.Hashes;
import nixi.leafchecker.model.Phase;
import nixi.leafchecker.testkit.DemoFixtures;
import nixi.leafchecker.testkit.Exts;
import nixi.leafchecker.testkit.Keys;
import nixi.leafchecker.testkit.TbsCertBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static nixi.leafchecker.engine.TestEngines.*;
import static org.assertj.core.api.Assertions.assertThat;

/** Effective-date boundaries (BR 6.3.2 at 2026-03-15, basis notBefore) and issuer rollover / signer context. */
class EffectiveDateAndRolloverTest {
    static DemoFixtures fx;
    static final String TLS = "synthetic-demo-tls-server-dv";

    @BeforeAll
    static void init() {
        fx = new DemoFixtures(DemoFixtures.locateKeys());
    }

    static DecisionEngine at(Instant t) {
        return TestEngines.engine(new StubEngine(), Clock.fixed(t, ZoneOffset.UTC));
    }

    /** Precert TBS signed (in TBS) by G1 or G2 with explicit validity. */
    static byte[] tbs(PublicKey issuerPub, PrivateKey issuerKey, Instant nb, long validitySeconds) {
        TbsCertBuilder b = fx.tlsServer(Keys.p256().getPublic(), nb.plusSeconds(60), true, 0);
        b.removeExt(Exts.AKI).ext(Exts.AKI, false, Exts.aki(Exts.keyId(issuerPub))).signatureAlgorithm(Keys.sigAlgFor(issuerKey));
        b.validity(nb, nb.plusSeconds(validitySeconds - 1)); // BR validity period = notAfter - notBefore + 1 s
        return b.buildTbs();
    }

    static LintDecision lint(DecisionEngine e, byte[] tbs, String signer) {
        return e.evaluate(new LintRequest(der(ArtifactType.PRECERTIFICATE, Form.TBS, tbs), Phase.PRE_SIGN, TLS, null, signer, null, null, null, null, null, true), CA);
    }

    static String validityCheck(LintDecision d) {
        return d.checks().stream().filter(c -> c.ruleId().equals("VALIDITY-MAX") && !c.status().equals("NOT_APPLICABLE"))
                .map(c -> c.status() + "@" + c.section()).findFirst().orElse("none");
    }

    @Test
    void brValidityReductionAppliesByNotBefore() {
        Instant boundary = Instant.parse("2026-03-15T00:00:00Z");
        DecisionEngine e = at(boundary.plusSeconds(120));
        long d398 = 398L * 86400, d200 = 200L * 86400;
        // notBefore one second before the boundary: 398-day limit
        LintDecision before = lint(e, tbs(fx.g1Pub, fx.g1Key, boundary.minusSeconds(1), d398), null);
        assertThat(before.verdict()).as(before.findings().toString()).isEqualTo(Verdict.PASS);
        assertThat(validityCheck(before)).isEqualTo("PASS@6.3.2");
        assertThat(before.checks()).anyMatch(c -> c.ruleId().equals("VALIDITY-MAX") && c.basisTime().equals("2026-03-14T23:59:59Z"));
        // 398 days + 1 s before the boundary: FAIL
        assertThat(lint(e, tbs(fx.g1Pub, fx.g1Key, boundary.minusSeconds(1), d398 + 1), null).verdict()).isEqualTo(Verdict.FAIL);
        // notBefore exactly at the boundary: 200-day limit applies
        assertThat(lint(e, tbs(fx.g1Pub, fx.g1Key, boundary, d398), null).verdict()).isEqualTo(Verdict.FAIL);
        assertThat(lint(e, tbs(fx.g1Pub, fx.g1Key, boundary, d200), null).verdict()).isEqualTo(Verdict.PASS);
        assertThat(lint(e, tbs(fx.g1Pub, fx.g1Key, boundary, d200 + 1), null).verdict()).isEqualTo(Verdict.FAIL);
    }

    @Test
    void backdatingAcrossABoundaryIsCaught() {
        // notBefore set before 2026-03-15 to claim the 398-day limit, but signing happens three days later.
        Instant t = Instant.parse("2026-03-17T00:00:00Z");
        LintDecision d = lint(at(t), tbs(fx.g1Pub, fx.g1Key, Instant.parse("2026-03-14T00:00:00Z"), 398L * 86400), null);
        assertThat(d.verdict()).isEqualTo(Verdict.FAIL);
        assertThat(d.findings()).anyMatch(f -> f.ruleId().equals("VALIDITY-NOTBEFORE-SIGNING-TIME"));
    }

    @Test
    void issuerRollover() {
        Instant now = Instant.parse("2026-11-20T10:00:00Z");
        Instant overlap = Instant.parse("2026-10-20T10:00:00Z");
        long d90 = 90L * 86400;
        // After G1's window closed, a G1-keyed TBS is rejected; G2 passes.
        LintDecision g1Late = lint(at(now), tbs(fx.g1Pub, fx.g1Key, now.minusSeconds(60), d90), null);
        assertThat(g1Late.verdict()).isEqualTo(Verdict.FAIL);
        assertThat(g1Late.signer().resolution()).isEqualTo("OUTSIDE_WINDOW");
        LintDecision g2 = lint(at(now), tbs(fx.g2Pub, fx.g2Key, now.minusSeconds(60), d90), null);
        assertThat(g2.verdict()).isEqualTo(Verdict.PASS);
        assertThat(g2.signer().certSha256()).isEqualTo(Hashes.sha256Hex(fx.g2Cert));
        // During the overlap both keys are valid signers.
        assertThat(lint(at(overlap), tbs(fx.g1Pub, fx.g1Key, overlap.minusSeconds(60), d90), null).verdict()).isEqualTo(Verdict.PASS);
        assertThat(lint(at(overlap), tbs(fx.g2Pub, fx.g2Key, overlap.minusSeconds(60), d90), null).verdict()).isEqualTo(Verdict.PASS);
    }

    @Test
    void incorrectSignerContextFails() {
        Instant now = Instant.parse("2026-11-20T10:00:00Z");
        byte[] g2tbs = tbs(fx.g2Pub, fx.g2Key, now.minusSeconds(60), 90L * 86400);
        DecisionEngine e = at(now);
        assertThat(lint(e, g2tbs, Hashes.sha256Hex(fx.g2Cert)).verdict()).isEqualTo(Verdict.PASS);
        LintDecision wrong = lint(e, g2tbs, Hashes.sha256Hex(fx.g1Cert));
        assertThat(wrong.verdict()).isEqualTo(Verdict.FAIL);
        assertThat(wrong.signer().resolution()).isEqualTo("SIGNER_MISMATCH");
        assertThat(wrong.approval()).isNull();
        assertThat(lint(e, g2tbs, Hashes.sha256Hex(fx.rootCert)).verdict()).isEqualTo(Verdict.FAIL);
        // Unknown issuer name
        TbsCertBuilder b = fx.tlsServer(Keys.p256().getPublic(), now, true, 0).issuer("CN=Unapproved CA,C=IN");
        LintDecision unknown = lint(e, b.buildTbs(), null);
        assertThat(unknown.verdict()).isEqualTo(Verdict.FAIL);
        assertThat(unknown.signer().resolution()).isEqualTo("NOT_FOUND");
    }

    static byte[] pscPrecert(Instant t) {
        return fx.tlsServer(Keys.p256().getPublic(), t, true, 0).issuer(nixi.leafchecker.testkit.SyntheticPki.PSC)
                .replaceExt(Exts.AKI, false, Exts.aki(Exts.keyId(fx.pscPub))).signatureAlgorithm(Keys.sigAlgFor(fx.pscKey)).buildTbs();
    }

    static String status(LintDecision d, String rule) {
        return d.checks().stream().filter(c -> c.ruleId().equals(rule)).map(c -> c.status()).findFirst().orElse("none");
    }

    @Test
    void precertSigningCaRetiredAt20260315() {
        Instant boundary = Instant.parse("2026-03-15T00:00:00Z");
        Instant before = boundary.minusSeconds(1);
        LintDecision ok = lint(at(before), pscPrecert(before), null);
        assertThat(ok.verdict()).as(ok.findings().stream().filter(f -> f.blocking()).toList().toString()).isEqualTo(Verdict.PASS);
        assertThat(status(ok, "BR-NO-PRECERT-SIGNING-CA")).isEqualTo("NOT_APPLICABLE");
        LintDecision after = lint(at(boundary), pscPrecert(boundary), null);
        assertThat(after.verdict()).isEqualTo(Verdict.FAIL);
        assertThat(after.signingPermitted()).isFalse();
    }
}
