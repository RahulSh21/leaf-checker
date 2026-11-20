package nixi.leafchecker.engine;

import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Finding;
import nixi.leafchecker.testkit.DemoFixtures;
import nixi.leafchecker.testkit.Exts;
import nixi.leafchecker.testkit.Keys;
import nixi.leafchecker.testkit.TbsCertBuilder;
import nixi.leafchecker.upstream.LintEngine;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

import static nixi.leafchecker.engine.TestEngines.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Integration test against the real, pinned lint engine (run with -Dengine.url=http://host:8080). Records, per case,
 * the blocking native rules and blocking engine findings, so agreement and disagreement are visible in
 * target/real-engine-agreement.json.
 */
class RealEngineIT {
    static DemoFixtures fx;
    static DecisionEngine engine;
    static final Map<String, Object> report = new LinkedHashMap<>();

    @BeforeAll
    static void init() {
        LintEngine pk = TestEngines.realEngineOrNull();
        assumeTrue(pk != null, "set -Dengine.url to run");
        fx = new DemoFixtures(DemoFixtures.locateKeys());
        engine = TestEngines.engine(pk, Clock.systemUTC());
    }

    @AfterAll
    static void write() throws Exception {
        if (!report.isEmpty()) {
            Files.createDirectories(Path.of("target"));
            Files.writeString(Path.of("target/real-engine-agreement.json"), JsonMapper.builder().build().writerWithDefaultPrettyPrinter().writeValueAsString(report));
        }
    }

    static LintDecision run(String name, String profile, ArtifactType t, byte[] tbs, Map<String, Object> extra) {
        LintDecision d = engine.evaluate(preSign(profile, t, tbs), CA);
        TreeSet<String> nativeIds = new TreeSet<>();
        TreeSet<String> engineIds = new TreeSet<>();
        for (Finding f : d.findings()) {
            if (!f.blocking()) {
                continue;
            }
            if (f.engine().equals("native")) {
                nativeIds.add(f.ruleId());
            } else {
                engineIds.add(f.engine() + "#" + f.engineFindingId());
            }
        }
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("verdict", d.verdict().name());
        r.put("nativeBlocking", nativeIds);
        r.put("engineBlocking", engineIds);
        r.put("agreement", nativeIds.isEmpty() == engineIds.isEmpty() ? "AGREE" : nativeIds.isEmpty() ? "ENGINE_ONLY" : "NATIVE_ONLY");
        r.put("engines", d.engines().stream().map(e -> e.engine() + " " + e.version() + " completed=" + e.completed() + " " + e.linterVersions()).toList());
        r.putAll(extra);
        report.put(name, r);
        assertThat(d.engines()).allMatch(LintDecision.EngineSummary::completed);
        return d;
    }

    static TbsCertBuilder base() {
        return fx.tlsServer(Keys.p256().getPublic(), DemoFixtures.nowSeconds(), true, 0);
    }

    @Test
    void validPrecertificatePassesBothEngines() {
        LintDecision d = run("valid-precert", "synthetic-demo-tls-server-dv", ArtifactType.PRECERTIFICATE, base().buildTbs(), Map.of());
        assertThat(d.verdict()).isEqualTo(Verdict.PASS);
        assertThat(d.approval()).isNotNull();
    }

    @Test
    void excessiveValidityAgreement() {
        Instant now = DemoFixtures.nowSeconds();
        LintDecision d = run("validity-400-days", "synthetic-demo-tls-server-dv", ArtifactType.PRECERTIFICATE,
                base().validity(now.minusSeconds(60), now.plus(Duration.ofDays(400))).buildTbs(), Map.of());
        assertThat(d.verdict()).isEqualTo(Verdict.FAIL);
        assertThat(d.findings()).anyMatch(f -> f.blocking() && f.ruleId().equals("VALIDITY-MAX"));
        assertThat(d.findings()).anyMatch(f -> f.blocking() && "e_tls_server_cert_valid_time_longer_than_398_days".equals(f.engineFindingId()));
    }

    @Test
    void missingSanAgreement() {
        LintDecision d = run("no-san", "synthetic-demo-tls-server-dv", ArtifactType.PRECERTIFICATE, base().removeExt(Exts.SAN).buildTbs(), Map.of());
        assertThat(d.verdict()).isEqualTo(Verdict.FAIL);
        assertThat(d.findings()).anyMatch(f -> f.blocking() && f.engine().equals("native"));
        assertThat(d.findings()).anyMatch(f -> f.blocking() && !f.engine().equals("native"));
    }

    @Test
    void unknownTldIsEngineOnlyDetection() {
        // Native checks do not carry the IANA TLD list; linter-a does. Disagreement is expected and the engine's FAIL holds.
        TbsCertBuilder b = base().subject("C=IN").removeExt(Exts.SAN).ext(Exts.SAN, false, Exts.sanDns("www.synthetic-demo.notarealtld"));
        LintDecision d = run("unknown-tld", "synthetic-demo-tls-server-dv", ArtifactType.PRECERTIFICATE, b.buildTbs(),
                Map.of("note", "expected ENGINE_ONLY: native has no IANA TLD list"));
        assertThat(d.verdict()).isEqualTo(Verdict.FAIL);
    }

    @Test
    void issuerLinkageIsNativeOnlyDetection() {
        // Engines lint one artifact without issuer context: a wrong AKI is caught only by native linking.
        TbsCertBuilder b = base().removeExt(Exts.AKI).ext(Exts.AKI, false, Exts.aki(new byte[]{1, 2, 3, 4}));
        LintDecision d = run("wrong-aki", "synthetic-demo-tls-server-dv", ArtifactType.PRECERTIFICATE, b.buildTbs(),
                Map.of("note", "expected NATIVE_ONLY: linking requires the issuer bundle"));
        assertThat(d.verdict()).isEqualTo(Verdict.FAIL);
        assertThat(d.signer().resolution()).isEqualTo("NOT_FOUND");
    }

    @Test
    void crlRevocationAfterThisUpdateAgreement() {
        Instant now = DemoFixtures.nowSeconds();
        byte[] crl = fx.subscriberCrl(now, 5).revoke(BigInteger.valueOf(77777777777L), now.minusSeconds(10), 1).buildTbs();
        LintDecision d = run("crl-revocation-after-thisupdate", "synthetic-demo-subscriber-crl", ArtifactType.CRL, crl, Map.of());
        assertThat(d.verdict()).isEqualTo(Verdict.FAIL);
        assertThat(d.findings()).anyMatch(f -> f.blocking() && f.ruleId().equals("CRL-ENTRY-REVOCATION-DATE"));
        assertThat(d.findings()).anyMatch(f -> f.blocking() && f.engine().equals("external-engine/linter-a"));
    }

    @Test
    void ocspResponseTbs() {
        LintDecision d = run("ocsp-tbs-no-target", "synthetic-demo-ocsp-response", ArtifactType.OCSP_RESPONSE,
                fx.ocspGood(BigInteger.valueOf(123456789123L), DemoFixtures.nowSeconds(), true).buildTbs(), Map.of());
        // target certificate context missing: required CertID check cannot complete
        assertThat(d.verdict()).isEqualTo(Verdict.INDETERMINATE);
        assertThat(d.approval()).isNull();
    }

    static List<String> unused() {
        return List.of();
    }
}
