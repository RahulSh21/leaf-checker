package nixi.pkilint.engine;

import nixi.pkilint.engine.policy.Overlay;
import nixi.pkilint.engine.policy.PolicySnapshot;
import nixi.pkilint.engine.policy.Profile;
import nixi.pkilint.linking.LinkingRules;
import nixi.pkilint.model.Form;
import nixi.pkilint.model.Hashes;
import nixi.pkilint.model.ParsedCertificate;
import nixi.pkilint.model.Phase;
import nixi.pkilint.rules.ContextKey;
import nixi.pkilint.rules.IssuerContext;
import nixi.pkilint.rules.Rule;
import nixi.pkilint.rules.RuleContext;
import nixi.pkilint.rules.RuleParams;
import nixi.pkilint.rules.RuleStatus;
import nixi.pkilint.testkit.DemoFixtures;
import nixi.pkilint.testkit.Parse;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Compares native rule outcomes on OpenSSL-generated certificates against expectations written by hand from the
 * standards (fixtures/independent/expected.json), and LINK-SIGNATURE-VALID against `openssl verify`.
 */
class IndependentOracleTest {
    static Path dir() {
        return DemoFixtures.locatePolicy().getParent().getParent().resolve("fixtures/independent");
    }

    @Test
    void nativeRulesMatchHandWrittenExpectations() throws Exception {
        PolicySnapshot s = TestEngines.policy(DemoFixtures.locatePolicy(), Clock.systemUTC()).current();
        Profile p = s.profile("synthetic-demo-tls-server-dv").orElseThrow();
        JsonNode exp = JsonMapper.builder().build().readTree(Files.readAllBytes(dir().resolve("expected.json"))).get("cases");
        int compared = 0;
        for (String name : exp.propertyNames()) {
            ParsedCertificate c = Parse.cert(Files.readAllBytes(dir().resolve(name + ".der")), Form.SIGNED);
            Instant t = c.notBefore().instant().plusSeconds(60);
            JsonNode expect = exp.get(name).get("expect");
            for (String ruleId : expect.propertyNames()) {
                RuleStatus combined = RuleStatus.PASS;
                for (String ovId : p.overlays()) {
                    Overlay ov = s.overlays().get(ovId);
                    for (Overlay.Binding b : ov.bindings()) {
                        if (!b.rule().equals(ruleId) || b.severity() == nixi.pkilint.model.Severity.WARNING) {
                            continue;
                        }
                        Rule r = s.rules().get(ruleId).orElseThrow();
                        if (!b.activeAt(DecisionEngine.basisTime(b.basis() != null ? b.basis() : r.descriptor().basis(), c, t))) {
                            continue;
                        }
                        RuleStatus st = r.evaluate(new RuleContext(c, Phase.POST_SIGN, t, new RuleParams(b.params()), p.id(), new EnumMap<>(ContextKey.class))).status();
                        if (st == RuleStatus.FAIL) {
                            combined = RuleStatus.FAIL;
                        }
                    }
                }
                assertThat(combined.name()).as(name + " / " + ruleId + " (" + exp.get(name).get("why").asString() + ")").isEqualTo(expect.get(ruleId).asString());
                compared++;
            }
        }
        assertThat(compared).isGreaterThanOrEqualTo(19);
    }

    @Test
    void signatureCheckAgreesWithOpensslVerify() throws Exception {
        byte[] caDer = Files.readAllBytes(dir().resolve("ca.der"));
        ParsedCertificate ca = Parse.cert(caDer, Form.SIGNED);
        IssuerContext ic = new IssuerContext(ca, DemoFixtures.x509(caDer), Hashes.sha256Hex(caDer), "openssl", Set.of("p"), List.of(), List.of());
        for (String line : Files.readAllLines(dir().resolve("openssl-verify.txt"))) {
            String[] parts = line.split(" ");
            ParsedCertificate c = Parse.cert(Files.readAllBytes(dir().resolve(parts[0] + ".der")), Form.SIGNED);
            Map<ContextKey, Object> ctx = new EnumMap<>(ContextKey.class);
            ctx.put(ContextKey.ISSUER, ic);
            RuleStatus st = LinkingRules.SIGNATURE.evaluate(new RuleContext(c, Phase.POST_SIGN, Instant.now(), RuleParams.EMPTY, "p", ctx)).status();
            assertThat(st == RuleStatus.PASS ? "OK" : "FAIL").as(parts[0]).isEqualTo(parts[1]);
            // and a single flipped signature bit must fail
            byte[] der = c.der();
            der[der.length - 1] ^= 1;
            ParsedCertificate broken = Parse.cert(der, Form.SIGNED);
            assertThat(LinkingRules.SIGNATURE.evaluate(new RuleContext(broken, Phase.POST_SIGN, Instant.now(), RuleParams.EMPTY, "p", ctx)).status())
                    .as(parts[0] + " tampered").isEqualTo(RuleStatus.FAIL);
        }
    }
}
