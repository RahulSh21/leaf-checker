package nixi.leafchecker.refca;

import nixi.leafchecker.client.ApprovalReplayStore;
import nixi.leafchecker.client.JdbcApprovalReplayStore;
import nixi.leafchecker.client.LintClient;
import nixi.leafchecker.client.SigningGuard;
import nixi.leafchecker.engine.api.LintJson;
import nixi.leafchecker.engine.approval.ApprovalKeys;
import nixi.leafchecker.engine.approval.ApprovalVerifier;
import nixi.leafchecker.model.Hashes;
import nixi.leafchecker.testkit.DemoFixtures;
import nixi.leafchecker.testkit.Exts;
import nixi.leafchecker.testkit.Keys;
import nixi.leafchecker.testkit.TbsCertBuilder;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import java.math.BigInteger;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;

/**
 * Reference CA integration (SYNTHETIC keys only). Demonstrates the gated issuance workflow:
 * PRE_SIGN lint -> approval verified by the CA at signing time -> sign -> POST_SIGN lint -> release/publish,
 * for a precertificate, its final certificate, a CRL and an OCSP response.
 */
@Command(name = "reference-ca", mixinStandardHelpOptions = true, subcommands = {ReferenceCa.Demo.class, ReferenceCa.GenFixtures.class})
public final class ReferenceCa implements Callable<Integer> {
    public static void main(String[] args) {
        System.exit(new CommandLine(new ReferenceCa()).execute(args));
    }

    @Override
    public Integer call() {
        CommandLine.usage(this, System.err);
        return 2;
    }

    record Step(String name, String expected, String actual, boolean ok, String detail) {}

    @Command(name = "demo", description = "Run the full gated issuance flow against a running lint service")
    static final class Demo implements Callable<Integer> {
        @Option(names = "--server", defaultValue = "http://127.0.0.1:8443") String server;
        @Option(names = "--token", defaultValue = "${env:NIXI_LINT_TOKEN}") String token;
        @Option(names = "--keys", defaultValue = "deploy/demo/keys") Path keys;
        @Option(names = "--out", defaultValue = "build/reference-ca") Path out;
        @Option(names = "--replay-jdbc-url", description = "Shared approval replay store for a clustered CA, e.g. jdbc:postgresql://db/leafchecker (default: in-memory)") String replayUrl;
        @Option(names = "--replay-jdbc-user") String replayUser;
        @Option(names = "--replay-jdbc-password-file", description = "File holding the database password") Path replayPasswordFile;
        @Option(names = "--scts", defaultValue = "2", description = "SCTs embedded in the final certificate, signed by the pinned SYNTHETIC CT logs (1-3)") int scts;

        final List<Step> steps = new ArrayList<>();

        void step(String name, String expected, String actual, String detail) {
            boolean ok = expected.equals(actual);
            steps.add(new Step(name, expected, actual, ok, detail));
            System.err.printf("%-58s expected=%-14s actual=%-14s %s%n", name, expected, actual, ok ? "OK" : "UNEXPECTED " + detail);
        }

        static String blocking(LintClient.Response r) {
            List<String> b = new ArrayList<>();
            if (r.body().has("findings")) {
                r.body().get("findings").forEach(f -> {
                    if (f.get("blocking").asBoolean()) {
                        b.add(f.get("ruleId").asString() + ": " + f.get("message").asString());
                    }
                });
                r.body().get("indeterminateReasons").forEach(x -> b.add("INDETERMINATE " + x.asString()));
            } else {
                b.add(r.body().toString());
            }
            return String.join(" | ", b);
        }

        @Override
        public Integer call() throws Exception {
            DemoFixtures fx = new DemoFixtures(keys);
            LintClient lint = new LintClient(URI.create(server), token);
            ApprovalVerifier verifier = ApprovalVerifier.of(ApprovalKeys.readPublicPem(lint.approvalPublicKeyPem()));
            // A production CA would accept only PRODUCTION; this demo CA accepts SYNTHETIC_DEMO approvals only.
            ApprovalReplayStore replay = ApprovalReplayStore.inMemory();
            if (replayUrl != null) {
                String pw = replayPasswordFile == null ? null : Files.readString(replayPasswordFile).trim();
                JdbcApprovalReplayStore jdbc = new JdbcApprovalReplayStore(JdbcApprovalReplayStore.driverManager(replayUrl, replayUser, pw),
                        "reference-ca-" + ProcessHandle.current().pid());
                jdbc.createTableIfMissing();
                replay = jdbc;
            }
            SigningGuard guard = new SigningGuard(verifier, Clock.systemUTC(), List.of("SYNTHETIC_DEMO"), replay);
            String signer = Hashes.sha256Hex(fx.g2Cert);
            Path released = out.resolve("released");
            Files.createDirectories(released);
            String tls = "synthetic-demo-tls-server-dv";
            Instant now = DemoFixtures.nowSeconds();

            // 1. precertificate
            TbsCertBuilder pre = fx.tlsServer(Keys.p256().getPublic(), now, true, 0);
            byte[] preTbs = pre.buildTbs();
            LintClient.Response r = lint.lint("PRECERTIFICATE", "PRE_SIGN", preTbs, tls, signer, null, true);
            step("precert PRE_SIGN lint", "PASS", r.verdict(), blocking(r));
            String preApproval = r.approval();

            // 1a. tampering after approval must be refused by the CA
            byte[] tampered = fx.tlsServer(Keys.p256().getPublic(), now, true, 0).buildTbs();
            step("CA refuses to sign TBS not covered by approval", "REFUSED", trySign(guard, preApproval, tampered, "PRECERTIFICATE", signer, tls, fx.g2Key), "");
            step("CA refuses approval for a different profile", "REFUSED", trySign(guard, preApproval, preTbs, "PRECERTIFICATE", signer, "synthetic-demo-code-signing-ov", fx.g2Key), "");

            byte[] precert = guard.sign(preApproval, preTbs, "PRECERTIFICATE", signer, tls, fx.g2Key, DemoFixtures::signWith);
            step("CA refuses to reuse a consumed approval", "REFUSED", trySign(guard, preApproval, preTbs, "PRECERTIFICATE", signer, tls, fx.g2Key), "");
            r = lint.lint("PRECERTIFICATE", "POST_SIGN", precert, tls, signer, Map.of("approvalToken", preApproval), false);
            step("precert POST_SIGN lint (before CT submission)", "PASS", r.verdict(), blocking(r));
            if (r.verdict().equals("PASS")) {
                Files.write(released.resolve("precert.der"), precert);
            }

            // 2. final certificate: SCTs are signed by the SYNTHETIC CT logs over the final TBS (RFC 6962 3.2); submission is simulated
            byte[] finalTbs = fx.finalWithRealScts(pre, fx.g2Pub, scts).buildTbs();
            Map<String, Object> preCtx = Map.of("precertificate", LintClient.bytes(precert));
            r = lint.lint("CERTIFICATE", "PRE_SIGN", finalTbs, tls, signer, preCtx, true);
            step("final cert PRE_SIGN lint (precert linked)", "PASS", r.verdict(), blocking(r));
            String finalApproval = r.approval();
            if (finalApproval != null) {
                byte[] cert = guard.sign(finalApproval, finalTbs, "CERTIFICATE", signer, tls, fx.g2Key, DemoFixtures::signWith);
                Map<String, Object> ctx = new LinkedHashMap<>(preCtx);
                ctx.put("approvalToken", finalApproval);
                r = lint.lint("CERTIFICATE", "POST_SIGN", cert, tls, signer, ctx, false);
                step("final cert POST_SIGN lint before release", "PASS", r.verdict(), blocking(r));
                if (r.verdict().equals("PASS")) {
                    Files.write(released.resolve("certificate.der"), cert);
                }
                BigInteger serial = org.bouncycastle.asn1.x509.Certificate.getInstance(cert).getSerialNumber().getValue();

                // 3. OCSP response via delegated responder
                String ocspProfile = "synthetic-demo-ocsp-response";
                var ob = fx.ocspGood(serial, DemoFixtures.nowSeconds(), true);
                byte[] ocspTbs = ob.buildTbs();
                Map<String, Object> target = Map.of("targetCertificate", LintClient.bytes(cert));
                r = lint.lint("OCSP_RESPONSE", "PRE_SIGN", ocspTbs, ocspProfile, signer, target, true);
                step("OCSP PRE_SIGN lint (delegated responder)", "PASS", r.verdict(), blocking(r));
                if (r.approval() != null) {
                    guard.check(r.approval(), ocspTbs, "OCSP_RESPONSE", signer, ocspProfile);
                    byte[] ocsp = ob.sign(fx.responderKey);
                    Map<String, Object> octx = new LinkedHashMap<>(target);
                    octx.put("approvalToken", r.approval());
                    r = lint.lint("OCSP_RESPONSE", "POST_SIGN", ocsp, ocspProfile, signer, octx, false);
                    step("OCSP POST_SIGN lint before publication", "PASS", r.verdict(), blocking(r));
                    if (r.verdict().equals("PASS")) {
                        Files.write(released.resolve("ocsp-response.der"), ocsp);
                    }
                }

                // 4. CRL revoking the certificate
                String crlProfile = "synthetic-demo-subscriber-crl";
                var cb = fx.subscriberCrl(DemoFixtures.nowSeconds(), 2);
                cb.revoke(serial, DemoFixtures.nowSeconds().minusSeconds(120), 4); // must not be after thisUpdate (now-60s)
                byte[] crlTbs = cb.buildTbs();
                r = lint.lint("CRL", "PRE_SIGN", crlTbs, crlProfile, signer, Map.of(), true);
                step("CRL PRE_SIGN lint without previous CRL number", "INDETERMINATE", r.verdict(), blocking(r));
                step("CA holds signing on INDETERMINATE (no approval issued)", "true", Boolean.toString(r.approval() == null), "");
                r = lint.lint("CRL", "PRE_SIGN", crlTbs, crlProfile, signer, Map.of("previousCrlNumber", "1"), true);
                step("CRL PRE_SIGN lint with previous CRL number", "PASS", r.verdict(), blocking(r));
                if (r.approval() != null) {
                    byte[] crl = guard.sign(r.approval(), crlTbs, "CRL", signer, crlProfile, fx.g2Key, DemoFixtures::signWith);
                    LintClient.Response post = lint.lint("CRL", "POST_SIGN", crl, crlProfile, signer,
                            Map.of("approvalToken", r.approval(), "previousCrlNumber", "1"), false);
                    step("CRL POST_SIGN lint before publication", "PASS", post.verdict(), blocking(post));
                    if (post.verdict().equals("PASS")) {
                        Files.write(released.resolve("subscriber.crl"), crl);
                    }
                }
            }
            // 5. a defective TBS is never signed
            TbsCertBuilder bad = fx.tlsServer(Keys.p256().getPublic(), now, true, 0);
            bad.validity(now.minusSeconds(60), now.plus(Duration.ofDays(400)));
            r = lint.lint("PRECERTIFICATE", "PRE_SIGN", bad.buildTbs(), tls, signer, null, true);
            step("400-day precert PRE_SIGN lint", "FAIL", r.verdict(), "");
            step("CA holds signing on FAIL (no approval issued)", "true", Boolean.toString(r.approval() == null), "");

            Map<String, Object> summary = new LinkedHashMap<>();
            summary.put("allAsExpected", steps.stream().allMatch(Step::ok));
            summary.put("steps", steps);
            summary.put("releasedDir", released.toString());
            Files.writeString(out.resolve("reference-ca-summary.json"), LintJson.JSON.writerWithDefaultPrettyPrinter().writeValueAsString(summary));
            System.out.println(LintJson.JSON.writerWithDefaultPrettyPrinter().writeValueAsString(summary));
            return steps.stream().allMatch(Step::ok) ? 0 : 1;
        }

        static String trySign(SigningGuard g, String token, byte[] tbs, String type, String signer, String profile, PrivateKey k) {
            try {
                g.sign(token, tbs, type, signer, profile, k, DemoFixtures::signWith);
                return "SIGNED";
            } catch (SigningGuard.Refused e) {
                return "REFUSED";
            }
        }
    }

    @Command(name = "gen-fixtures", description = "Write SYNTHETIC demo artifacts (valid and invalid) for CLI examples and the smoke test")
    static final class GenFixtures implements Callable<Integer> {
        @Option(names = "--keys", defaultValue = "deploy/demo/keys") Path keys;
        @Option(names = "--out", defaultValue = "build/fixtures") Path out;

        @Override
        public Integer call() throws Exception {
            DemoFixtures fx = new DemoFixtures(keys);
            Files.createDirectories(out);
            Instant now = DemoFixtures.nowSeconds();
            Files.write(out.resolve("tls-precert-valid.tbs.der"), fx.tlsServer(Keys.p256().getPublic(), now, true, 0).buildTbs());
            TbsCertBuilder longv = fx.tlsServer(Keys.p256().getPublic(), now, true, 0);
            longv.validity(now.minusSeconds(60), now.plus(Duration.ofDays(400)));
            Files.write(out.resolve("tls-precert-400-days.tbs.der"), longv.buildTbs());
            TbsCertBuilder dup = fx.tlsServer(Keys.p256().getPublic(), now, true, 0);
            dup.ext(Exts.EKU, false, Exts.eku("1.3.6.1.5.5.7.3.1"));
            Files.write(out.resolve("tls-precert-duplicate-eku.tbs.der"), dup.buildTbs());
            byte[] valid = fx.tlsServer(Keys.p256().getPublic(), now, true, 0).buildTbs();
            Files.write(out.resolve("tls-precert-not-der.tbs.der"), longFormLength(valid));
            Files.write(out.resolve("garbage.bin"), "not an artifact".getBytes());
            Files.write(out.resolve("subscriber-crl.tbs.der"), fx.subscriberCrlTbs(now, 7, new BigInteger("1234567890abcdef1234", 16)));
            // one valid TBS per activatable leaf profile: <profile>.tbs.der (lint with --profile synthetic-demo-<profile>)
            nixi.leafchecker.testkit.ProfileFixtures pf = new nixi.leafchecker.testkit.ProfileFixtures(fx);
            Path byProfile = out.resolve("by-profile");
            Files.createDirectories(byProfile);
            for (var t : nixi.leafchecker.testkit.ProfileFixtures.TlsType.values()) {
                Files.write(byProfile.resolve(nixi.leafchecker.testkit.ProfileFixtures.tlsProfile(t) + ".precert.tbs.der"), pf.tls(t, Keys.p256().getPublic(), now, true).buildTbs());
            }
            Files.write(byProfile.resolve("tls-server-ov.rsa-pss-sha256.precert.tbs.der"), pf.tlsRsaPss(nixi.leafchecker.testkit.ProfileFixtures.TlsType.OV, Keys.p256().getPublic(), now, true, 256).buildTbs());
            Files.write(byProfile.resolve("code-signing-ov.tbs.der"), pf.codeSigning(false, Keys.rsa(3072), now).buildTbs());
            Files.write(byProfile.resolve("code-signing-ev.tbs.der"), pf.codeSigning(true, Keys.rsa(3072), now).buildTbs());
            Files.write(byProfile.resolve("tsa.tbs.der"), pf.tsa(Keys.rsa(3072), now).buildTbs());
            for (var t : nixi.leafchecker.testkit.ProfileFixtures.SmimeType.values()) {
                for (var g : nixi.leafchecker.testkit.ProfileFixtures.Generation.values()) {
                    Files.write(byProfile.resolve(nixi.leafchecker.testkit.ProfileFixtures.smimeProfile(t, g) + ".tbs.der"), pf.smime(t, g, Keys.p256(), now).buildTbs());
                }
            }
            Files.write(out.resolve("issuing-g2.cert.der"), fx.g2Cert);
            Files.writeString(out.resolve("issuing-g2.sha256"), Hashes.sha256Hex(fx.g2Cert) + "\n");
            System.out.println("wrote SYNTHETIC fixtures to " + out);
            return 0;
        }

        /** Re-encodes the outer SEQUENCE length in a non-minimal long form (valid BER, invalid DER). */
        static byte[] longFormLength(byte[] der) {
            int lenBytes = (der[1] & 0x80) != 0 ? (der[1] & 0x7f) : 0;
            int len = lenBytes == 0 ? der[1] : new BigInteger(1, java.util.Arrays.copyOfRange(der, 2, 2 + lenBytes)).intValue();
            int off = 2 + lenBytes;
            byte[] outb = new byte[1 + 1 + 4 + len];
            outb[0] = der[0];
            outb[1] = (byte) 0x84;
            outb[2] = (byte) (len >>> 24);
            outb[3] = (byte) (len >>> 16);
            outb[4] = (byte) (len >>> 8);
            outb[5] = (byte) len;
            System.arraycopy(der, off, outb, 6, len);
            return outb;
        }
    }
}
