package nixi.leafchecker.engine;

import nixi.leafchecker.engine.approval.ApprovalClaims;
import nixi.leafchecker.engine.approval.ApprovalVerifier;
import nixi.leafchecker.engine.audit.AuditSink;
import nixi.leafchecker.engine.policy.Profile;
import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Encoding;
import nixi.leafchecker.model.Finding;
import nixi.leafchecker.model.Form;
import nixi.leafchecker.model.Hashes;
import nixi.leafchecker.model.Phase;
import nixi.leafchecker.model.ArtifactInput;
import nixi.leafchecker.model.Severity;
import nixi.leafchecker.testkit.DemoFixtures;
import nixi.leafchecker.testkit.Keys;
import nixi.leafchecker.testkit.TbsCertBuilder;
import nixi.leafchecker.upstream.EngineRequest;
import nixi.leafchecker.upstream.EngineResult;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;

import static nixi.leafchecker.engine.TestEngines.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DecisionModelTest {
    static DemoFixtures fx;
    static final Instant NOW = Instant.parse("2026-11-20T10:00:00Z");
    static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    static final String TLS = "synthetic-demo-tls-server-dv";
    StubEngine stub;
    DecisionEngine engine;

    @BeforeAll
    static void init() {
        fx = new DemoFixtures(DemoFixtures.locateKeys());
    }

    @BeforeEach
    void setUp() {
        stub = new StubEngine();
        engine = TestEngines.engine(stub, CLOCK);
    }

    static byte[] precertTbs() {
        return fx.tlsServer(Keys.p256().getPublic(), NOW, true, 0).buildTbs();
    }

    LintDecision pre(byte[] tbs) {
        return engine.evaluate(preSign(TLS, ArtifactType.PRECERTIFICATE, tbs), CA);
    }

    @Test
    void passIssuesApprovalBoundToExactTbs() throws Exception {
        byte[] tbs = precertTbs();
        LintDecision d = pre(tbs);
        assertThat(d.verdict()).as(d.findings().toString() + d.indeterminateReasons()).isEqualTo(Verdict.PASS);
        assertThat(d.signingPermitted()).isTrue();
        ApprovalClaims c = ApprovalVerifier.of(APPROVAL.getPublic()).verify(d.approval().token(), NOW, 0);
        assertThat(c.str("tbsSha256")).isEqualTo(Hashes.sha256Hex(tbs));
        assertThat(c.str("artifactType")).isEqualTo("PRECERTIFICATE");
        assertThat(c.str("signerCertSha256")).isEqualTo(Hashes.sha256Hex(fx.g2Cert));
        assertThat(c.str("phase")).isEqualTo("PRE_SIGN");
        assertThat(c.str("profileRevision")).isEqualTo(d.profile().revision());
        assertThat(c.str("policySha256")).isEqualTo(d.policy().sha256());
        assertThat(c.num("exp") - c.num("nbf")).isEqualTo(300);
        assertThat(d.time().source()).isEqualTo("TRUSTED_CLOCK");
        assertThat(stub.calls).hasSize(1);
        assertThat(stub.calls.get(0).engineProfile()).isEqualTo("tbr_leaf_tlsserver_dv_precertificate");
        assertThat(stub.calls.get(0).der()).isEqualTo(tbs);
    }

    @Test
    void nativeViolationFails() {
        TbsCertBuilder b = fx.tlsServer(Keys.p256().getPublic(), NOW, true, 0).validity(NOW.minusSeconds(60), NOW.plus(Duration.ofDays(400)));
        LintDecision d = pre(b.buildTbs());
        assertThat(d.verdict()).isEqualTo(Verdict.FAIL);
        assertThat(d.signingPermitted()).isFalse();
        assertThat(d.approval()).isNull();
        assertThat(d.findings()).anyMatch(f -> f.ruleId().equals("VALIDITY-MAX") && f.blocking());
    }

    static Function<EngineRequest, EngineResult> withFinding(Severity s, boolean blocking) {
        return req -> {
            EngineResult ok = StubEngine.clean(req);
            return new EngineResult(ok.engine(), ok.engineVersion(), ok.requestedProfile(), ok.selectedProfile(), true, List.of(), ok.linters(),
                    List.of(new Finding("ENGINE:external-engine/linter-a", "external-engine/linter-a", "v3.7.3", "e_example", s, blocking, "example", null)), 1);
        };
    }

    @Test
    void engineBlockingFindingFailsAndKeepsOriginalId() {
        stub.behaviour = withFinding(Severity.ERROR, true);
        LintDecision d = pre(precertTbs());
        assertThat(d.verdict()).isEqualTo(Verdict.FAIL);
        assertThat(d.findings()).anyMatch(f -> "e_example".equals(f.engineFindingId()) && "v3.7.3".equals(f.engineVersion()));
        stub.behaviour = withFinding(Severity.WARNING, false);
        assertThat(pre(precertTbs()).verdict()).isEqualTo(Verdict.PASS);
    }

    /** Every way an engine result can fail to prove completion. */
    static List<Function<EngineRequest, EngineResult>> brokenEngines() {
        return List.of(
                req -> EngineResult.unavailable("external-engine", req.engineProfile(), "external-engine unreachable: ConnectException", 1),
                req -> EngineResult.unavailable("external-engine", req.engineProfile(), "external-engine request timed out", 1),
                req -> {
                    EngineResult ok = StubEngine.clean(req);
                    Map<String, EngineResult.LinterStatus> l = new TreeMap<>(ok.linters());
                    l.put("linter-a", new EngineResult.LinterStatus("linter-a", null, true, false, true, "no completion marker"));
                    return new EngineResult("external-engine", "v1.54.0", req.engineProfile(), req.engineProfile(), false,
                            List.of("required linter linter-a did not complete"), l, List.of(), 1);
                },
                req -> new EngineResult("external-engine", "v1.54.0", req.engineProfile(), "rfc5280_leaf", false, List.of("wrong profile selected"), Map.of(), List.of(), 1),
                req -> {
                    throw new IllegalStateException("engine adapter crashed");
                },
                req -> {
                    try {
                        Thread.sleep(5000);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    return StubEngine.clean(req);
                });
    }

    @Test
    void missingOrInvalidRequiredEngineResultsNeverPermitSigning() {
        EngineSettings fast = new EngineSettings(Set.of(Profile.Activation.SYNTHETIC_DEMO, Profile.Activation.PRODUCTION), Duration.ofMinutes(5),
                Duration.ofMinutes(5), Duration.ofMillis(800), Duration.ofMillis(500), 65536, Duration.ofMinutes(10), "t");
        DecisionEngine e = TestEngines.engine(stub, CLOCK, fast, DemoFixtures.locatePolicy());
        int i = 0;
        for (var broken : brokenEngines()) {
            stub.behaviour = broken;
            LintDecision d = e.evaluate(preSign(TLS, ArtifactType.PRECERTIFICATE, precertTbs()), CA);
            assertThat(d.verdict()).as("case " + i).isEqualTo(Verdict.INDETERMINATE);
            assertThat(d.signingPermitted()).as("case " + i).isFalse();
            assertThat(d.approval()).as("case " + i).isNull();
            assertThat(d.engines()).as("case " + i).allMatch(x -> !x.completed());
            i++;
        }
    }

    @Test
    void failTakesPrecedenceOverIndeterminate() {
        stub.behaviour = brokenEngines().get(0);
        TbsCertBuilder b = fx.tlsServer(Keys.p256().getPublic(), NOW, true, 0).validity(NOW.minusSeconds(60), NOW.plus(Duration.ofDays(400)));
        LintDecision d = pre(b.buildTbs());
        assertThat(d.verdict()).isEqualTo(Verdict.FAIL);
        assertThat(d.indeterminateReasons()).isNotEmpty();
    }

    @Test
    void malformedArtifactIsFailNotRequestError() {
        for (byte[] bad : List.of("garbage".getBytes(), new byte[]{0x30, (byte) 0x84, 0, 0, 0, 1, 5})) {
            LintDecision d = pre(bad);
            assertThat(d.verdict()).isEqualTo(Verdict.FAIL);
            assertThat(d.checks().get(0).ruleId()).isEqualTo(DecisionEngine.DECODE_RULE);
            assertThat(d.artifact().originalSha256()).isEqualTo(Hashes.sha256Hex(bad));
        }
        assertThat(stub.calls).isEmpty(); // never sent to engines
        // declared type mismatch: precert declared as CERTIFICATE
        LintDecision m = engine.evaluate(preSign(TLS, ArtifactType.CERTIFICATE, precertTbs()), CA);
        assertThat(m.verdict()).isEqualTo(Verdict.FAIL);
        assertThat(m.findings().get(0).message()).contains("TYPE_MISMATCH");
    }

    @Test
    void invalidRequestsAreRequestErrors() {
        byte[] tbs = precertTbs();
        assertThatThrownBy(() -> engine.evaluate(preSign("no-such-profile", ArtifactType.PRECERTIFICATE, tbs), CA))
                .isInstanceOf(RequestException.class).extracting(e -> ((RequestException) e).httpStatus()).isEqualTo(404);
        LintRequest wrongRev = new LintRequest(der(ArtifactType.PRECERTIFICATE, Form.TBS, tbs), Phase.PRE_SIGN, TLS, "1999.1", null, null, null, null, null, null, true);
        assertThatThrownBy(() -> engine.evaluate(wrongRev, CA)).extracting(e -> ((RequestException) e).code()).isEqualTo("PROFILE_REVISION_MISMATCH");
        LintRequest formPhase = new LintRequest(der(ArtifactType.PRECERTIFICATE, Form.SIGNED, tbs), Phase.PRE_SIGN, TLS, null, null, null, null, null, null, null, true);
        assertThatThrownBy(() -> engine.evaluate(formPhase, CA)).extracting(e -> ((RequestException) e).code()).isEqualTo("FORM_PHASE_MISMATCH");
        assertThatThrownBy(() -> engine.evaluate(preSign(TLS, ArtifactType.CRL, tbs), CA)).extracting(e -> ((RequestException) e).code()).isEqualTo("TYPE_NOT_IN_PROFILE");
        assertThatThrownBy(() -> engine.evaluate(preSign(TLS, ArtifactType.PRECERTIFICATE, tbs), new Caller("x", Set.of())))
                .extracting(e -> ((RequestException) e).httpStatus()).isEqualTo(403);
        LintRequest badSigner = new LintRequest(der(ArtifactType.PRECERTIFICATE, Form.TBS, tbs), Phase.PRE_SIGN, TLS, null, "abc", null, null, null, null, null, true);
        assertThatThrownBy(() -> engine.evaluate(badSigner, CA)).extracting(e -> ((RequestException) e).code()).isEqualTo("BAD_SIGNER");
    }

    @Test
    void productionDeploymentHoldsSyntheticProfiles() {
        DecisionEngine prod = TestEngines.engine(stub, CLOCK, EngineSettings.productionDefaults("prod"), DemoFixtures.locatePolicy());
        LintDecision d = prod.evaluate(preSign(TLS, ArtifactType.PRECERTIFICATE, precertTbs()), CA);
        assertThat(d.verdict()).isEqualTo(Verdict.PASS);
        assertThat(d.signingPermitted()).isFalse();
        assertThat(d.approval()).isNull();
        assertThat(d.holdReasons()).anyMatch(h -> h.contains("SYNTHETIC_DEMO"));
    }

    @Test
    void nixiCandidateProfilesAreUnavailable() {
        LintDecision d = engine.evaluate(preSign("nixi-tls-server-dv-public", ArtifactType.PRECERTIFICATE, precertTbs()), CA);
        assertThat(d.profile().activation()).isEqualTo("UNAVAILABLE");
        assertThat(d.verdict()).isEqualTo(Verdict.INDETERMINATE); // issuer authorization evidence missing
        assertThat(d.signingPermitted()).isFalse();
        assertThat(d.indeterminateReasons()).anyMatch(r -> r.contains("issuer authorization evidence missing"));
        assertThat(engine.policies().current().profiles().values()).filteredOn(p -> p.id().startsWith("nixi-"))
                .allMatch(p -> p.activation() == Profile.Activation.UNAVAILABLE);
    }

    @Test
    void evaluationTimeTrust() {
        byte[] tbs = precertTbs();
        LintRequest skewed = new LintRequest(der(ArtifactType.PRECERTIFICATE, Form.TBS, tbs), Phase.PRE_SIGN, TLS, null, null, null, null, null, null,
                NOW.plus(Duration.ofMinutes(2)), true);
        assertThat(engine.evaluate(skewed, CA).time().source()).isEqualTo("WORKFLOW_ASSERTED");
        LintRequest historic = new LintRequest(der(ArtifactType.PRECERTIFICATE, Form.TBS, tbs), Phase.PRE_SIGN, TLS, null, null, null, null, null, null,
                NOW.minus(Duration.ofDays(30)), true);
        assertThatThrownBy(() -> engine.evaluate(historic, CA)).extracting(e -> ((RequestException) e).code()).isEqualTo("EVALUATION_TIME_UNTRUSTED");
        LintDecision replay = engine.evaluate(historic, REPLAYER);
        assertThat(replay.time().source()).isEqualTo("REPLAY");
        assertThat(replay.time().resolvedTime()).isEqualTo(NOW.minus(Duration.ofDays(30)).toString());
        assertThat(replay.signingPermitted()).isFalse();
        assertThat(replay.approval()).isNull();
    }

    @Test
    void approvalRequiresRoleAndRequest() {
        LintDecision noRole = engine.evaluate(preSign(TLS, ArtifactType.PRECERTIFICATE, precertTbs()), new Caller("lint-only", Set.of(Caller.LINT)));
        assertThat(noRole.verdict()).isEqualTo(Verdict.PASS);
        assertThat(noRole.approval()).isNull();
        assertThat(noRole.signingPermitted()).isFalse();
        LintRequest noAsk = new LintRequest(der(ArtifactType.PRECERTIFICATE, Form.TBS, precertTbs()), Phase.PRE_SIGN, TLS, null, null, null, null, null, null, null, false);
        assertThat(engine.evaluate(noAsk, CA).approval()).isNull();
    }

    LintDecision post(byte[] signed, String token) {
        return engine.evaluate(new LintRequest(der(ArtifactType.PRECERTIFICATE, Form.SIGNED, signed), Phase.POST_SIGN, TLS, null, null, null, null,
                null, token, null, false), CA);
    }

    @Test
    void postSignChecksAreBoundToTheApproval() {
        byte[] tbs = precertTbs();
        String token = pre(tbs).approval().token();
        byte[] signed = DemoFixtures.signWith(fx.g2Key, tbs);
        assertThat(post(signed, token).verdict()).isEqualTo(Verdict.PASS);
        // signed artifact differs from what was approved
        byte[] other = DemoFixtures.signWith(fx.g2Key, precertTbs());
        LintDecision mismatch = post(other, token);
        assertThat(mismatch.verdict()).isEqualTo(Verdict.FAIL);
        assertThat(mismatch.findings()).anyMatch(f -> f.ruleId().equals("LINK-APPROVAL-BINDING"));
        // no approval supplied
        assertThat(post(signed, null).verdict()).isEqualTo(Verdict.INDETERMINATE);
        // tampered token
        String tampered = token.substring(0, token.length() - 4) + (token.endsWith("AAAA") ? "BBBB" : "AAAA");
        assertThat(post(signed, tampered).verdict()).isEqualTo(Verdict.FAIL);
        // signed with the wrong key
        byte[] forged = TbsCertBuilder.assemble(tbs, Keys.sigAlgFor(fx.g2Key), Keys.sign(Keys.p256().getPrivate(), tbs));
        LintDecision f = post(forged, token);
        assertThat(f.verdict()).isEqualTo(Verdict.FAIL);
        assertThat(f.findings()).anyMatch(x -> x.ruleId().equals("LINK-SIGNATURE-VALID"));
    }

    @Test
    void auditFailureYieldsNoDecision() {
        DecisionEngine e = new DecisionEngine(TestEngines.policy(DemoFixtures.locatePolicy(), CLOCK), Map.of("external-engine", stub), demoSettings(), CLOCK,
                new nixi.leafchecker.engine.approval.ApprovalSigner(APPROVAL.getPrivate(), APPROVAL.getPublic()), ApprovalVerifier.of(APPROVAL.getPublic()),
                (c, d) -> {
                    throw new IllegalStateException("audit disk full");
                });
        assertThatThrownBy(() -> e.evaluate(preSign(TLS, ArtifactType.PRECERTIFICATE, precertTbs()), CA)).hasMessageContaining("audit");
    }

    @Test
    void pemInputIsAccepted() {
        byte[] tbs = precertTbs();
        String pem = "-----BEGIN TBS CERTIFICATE-----\n" + java.util.Base64.getMimeEncoder().encodeToString(tbs) + "\n-----END TBS CERTIFICATE-----\n";
        LintRequest r = new LintRequest(new ArtifactInput(ArtifactType.PRECERTIFICATE, Form.TBS, Encoding.PEM, pem.getBytes()), Phase.PRE_SIGN, TLS,
                null, null, null, null, null, null, null, true);
        LintDecision d = engine.evaluate(r, CA);
        assertThat(d.verdict()).isEqualTo(Verdict.PASS);
        assertThat(d.artifact().tbsSha256()).isEqualTo(Hashes.sha256Hex(tbs));
        assertThat(d.artifact().originalSha256()).isEqualTo(Hashes.sha256Hex(pem.getBytes()));
    }

    static AuditSink unused() {
        return AuditSink.NONE;
    }
}
