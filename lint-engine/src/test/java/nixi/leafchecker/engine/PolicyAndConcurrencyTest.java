package nixi.leafchecker.engine;

import nixi.leafchecker.engine.approval.ApprovalClaims;
import nixi.leafchecker.engine.approval.ApprovalVerifier;
import nixi.leafchecker.engine.policy.PolicyException;
import nixi.leafchecker.engine.policy.PolicySnapshot;
import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Hashes;
import nixi.leafchecker.testkit.DemoFixtures;
import nixi.leafchecker.testkit.Keys;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static nixi.leafchecker.engine.TestEngines.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PolicyAndConcurrencyTest {
    static DemoFixtures fx;
    static final Instant NOW = Instant.parse("2026-11-20T10:00:00Z");
    static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    static final String TLS = "synthetic-demo-tls-server-dv";

    @BeforeAll
    static void init() {
        fx = new DemoFixtures(DemoFixtures.locateKeys());
    }

    static Path copyPolicy(Path to) throws Exception {
        Path src = DemoFixtures.locatePolicy();
        try (Stream<Path> s = Files.walk(src)) {
            for (Path p : s.toList()) {
                Path d = to.resolve(src.relativize(p).toString());
                if (Files.isDirectory(p)) {
                    Files.createDirectories(d);
                } else {
                    Files.copy(p, d);
                }
            }
        }
        return to;
    }

    static void edit(Path f, String from, String to) throws Exception {
        String s = Files.readString(f);
        assertThat(s).contains(from);
        Files.writeString(f, s.replace(from, to));
    }

    @Test
    void reloadSwapsAtomicallyAndRejectsInvalidPolicy(@TempDir Path tmp) throws Exception {
        Path dir = copyPolicy(tmp.resolve("policy"));
        var store = TestEngines.policy(dir, CLOCK);
        PolicySnapshot v1 = store.current();
        edit(dir.resolve("manifest.json"), "\"policyVersion\": \"2026.11.20-1\"", "\"policyVersion\": \"2026.11.20-2\"");
        edit(dir.resolve("overlays/cabf-tls-br-subscriber.json"), "\"maxDays\": 200", "\"maxDays\": 199");
        PolicySnapshot v2 = store.reload();
        assertThat(v2.version()).isEqualTo("2026.11.20-2");
        assertThat(v2.sha256()).isNotEqualTo(v1.sha256());
        // Tamper with a pinned bundle certificate -> reload rejected, v2 stays active.
        Path cert = dir.resolve("bundles/synthetic-demo/issuing-g2.der");
        byte[] b = Files.readAllBytes(cert);
        b[b.length - 1] ^= 1;
        Files.write(cert, b);
        assertThatThrownBy(store::reload).isInstanceOf(PolicyException.class).hasMessageContaining("does not match pinned");
        assertThat(store.current()).isSameAs(v2);
    }

    @Test
    void invalidOverlayReferencesAreRejected(@TempDir Path tmp) throws Exception {
        Path dir = copyPolicy(tmp.resolve("p1"));
        edit(dir.resolve("overlays/cabf-tls-br-dv.json"), "\"rule\": \"SUBJECT-ATTRIBUTES\"", "\"rule\": \"NO-SUCH-RULE\"");
        assertThatThrownBy(() -> TestEngines.policy(dir, CLOCK)).hasMessageContaining("unknown rule");
        Path dir2 = copyPolicy(tmp.resolve("p2"));
        // CA/B overlays must never attach to a CCA hierarchy profile
        edit(dir2.resolve("profiles/nixi-tls-server-cca-ssl.json"), "\"platform-linking-certificate\"", "\"platform-linking-certificate\", \"cabf-tls-br-subscriber\"");
        assertThatThrownBy(() -> TestEngines.policy(dir2, CLOCK)).hasMessageContaining("does not apply to trust program CCA_INDIA_SSL");
        Path dir3 = copyPolicy(tmp.resolve("p3"));
        edit(dir3.resolve("profiles/synthetic-demo-tls-server-dv.json"), "\"digest\": \"", "\"digest\": \"0");
        assertThatThrownBy(() -> TestEngines.policy(dir3, CLOCK)).hasMessageContaining("pins bundle digest");
    }

    @Test
    void inFlightRequestKeepsItsSnapshot(@TempDir Path tmp) throws Exception {
        Path dir = copyPolicy(tmp.resolve("policy"));
        StubEngine stub = new StubEngine();
        CountDownLatch inEngine = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        stub.behaviour = req -> {
            inEngine.countDown();
            try {
                release.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return StubEngine.clean(req);
        };
        DecisionEngine e = TestEngines.engine(stub, CLOCK, demoSettings(), dir);
        String before = e.policies().current().sha256();
        ExecutorService ex = Executors.newSingleThreadExecutor();
        Future<LintDecision> f = ex.submit(() -> e.evaluate(preSign(TLS, ArtifactType.PRECERTIFICATE, fx.tlsServer(Keys.p256().getPublic(), NOW, true, 0).buildTbs()), CA));
        assertThat(inEngine.await(5, TimeUnit.SECONDS)).isTrue();
        edit(dir.resolve("manifest.json"), "\"policyVersion\": \"2026.11.20-1\"", "\"policyVersion\": \"2026.11.20-9\"");
        e.policies().reload();
        release.countDown();
        LintDecision d = f.get(10, TimeUnit.SECONDS);
        assertThat(d.policy().sha256()).isEqualTo(before);
        assertThat(e.policies().current().version()).isEqualTo("2026.11.20-9");
        ex.shutdown();
    }

    @Test
    void concurrentRequestsAreIsolated() throws Exception {
        StubEngine stub = new StubEngine();
        DecisionEngine e = TestEngines.engine(stub, CLOCK);
        ExecutorService ex = Executors.newFixedThreadPool(32);
        List<byte[]> inputs = new ArrayList<>();
        List<Future<LintDecision>> fs = new ArrayList<>();
        for (int i = 0; i < 200; i++) {
            byte[] tbs = (i % 5 == 0)
                    ? fx.tlsServer(Keys.p256().getPublic(), NOW, true, 0).validity(NOW.minusSeconds(60), NOW.plusSeconds(500L * 86400)).buildTbs()
                    : fx.tlsServer(Keys.p256().getPublic(), NOW, true, 0).buildTbs();
            inputs.add(tbs);
            fs.add(ex.submit(() -> e.evaluate(preSign(TLS, ArtifactType.PRECERTIFICATE, tbs), CA)));
        }
        Set<String> ids = new HashSet<>();
        ApprovalVerifier v = ApprovalVerifier.of(APPROVAL.getPublic());
        for (int i = 0; i < fs.size(); i++) {
            LintDecision d = fs.get(i).get(30, TimeUnit.SECONDS);
            ids.add(d.decisionId());
            assertThat(d.artifact().tbsSha256()).isEqualTo(Hashes.sha256Hex(inputs.get(i)));
            if (i % 5 == 0) {
                assertThat(d.verdict()).isEqualTo(Verdict.FAIL);
                assertThat(d.approval()).isNull();
            } else {
                assertThat(d.verdict()).isEqualTo(Verdict.PASS);
                ApprovalClaims c = v.verify(d.approval().token(), NOW, 0);
                assertThat(c.str("tbsSha256")).isEqualTo(Hashes.sha256Hex(inputs.get(i)));
            }
        }
        assertThat(ids).hasSize(200);
        ex.shutdown();
    }
}
