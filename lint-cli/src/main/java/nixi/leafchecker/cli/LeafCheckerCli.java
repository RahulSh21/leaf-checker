package nixi.leafchecker.cli;

import nixi.leafchecker.engine.Caller;
import nixi.leafchecker.engine.DecisionEngine;
import nixi.leafchecker.engine.EngineSettings;
import nixi.leafchecker.engine.LintDecision;
import nixi.leafchecker.engine.RequestException;
import nixi.leafchecker.engine.api.LintJson;
import nixi.leafchecker.engine.approval.ApprovalClaims;
import nixi.leafchecker.engine.approval.ApprovalException;
import nixi.leafchecker.engine.approval.ApprovalKeys;
import nixi.leafchecker.engine.approval.ApprovalSigner;
import nixi.leafchecker.engine.approval.ApprovalVerifier;
import nixi.leafchecker.engine.audit.AuditSink;
import nixi.leafchecker.engine.policy.PolicyLoader;
import nixi.leafchecker.engine.policy.PolicySnapshot;
import nixi.leafchecker.engine.policy.PolicyStore;
import nixi.leafchecker.engine.policy.Profile;
import nixi.leafchecker.linking.LinkingRules;
import nixi.leafchecker.model.Hashes;
import nixi.leafchecker.rules.NativeRules;
import nixi.leafchecker.rules.Rule;
import nixi.leafchecker.rules.RuleRegistry;
import nixi.leafchecker.upstream.ExternalEngineClient;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;

/**
 * linter-b CLI. Output is JSON on stdout; diagnostics on stderr.
 *
 * <p>Exit codes: 0 PASS (or command success), 10 FAIL, 11 INDETERMINATE, 12 approval invalid, 2 usage error,
 * 3 request rejected by the service (4xx), 4 service unavailable / I/O error.
 */
@Command(name = "leaf-checker", mixinStandardHelpOptions = true, version = "leaf-checker 0.1.0",
        subcommands = {LeafCheckerCli.Lint.class, LeafCheckerCli.Profiles.class, LeafCheckerCli.Rules.class, LeafCheckerCli.VerifyApproval.class, LeafCheckerCli.AuditVerify.class},
        description = "Leaf Checker client (remote API or local in-process engine).")
public final class LeafCheckerCli implements Callable<Integer> {
    public static final int PASS = 0, FAIL = 10, INDETERMINATE = 11, APPROVAL_INVALID = 12, USAGE = 2, REJECTED = 3, UNAVAILABLE = 4;

    public static void main(String[] args) {
        System.exit(run(args));
    }

    public static int run(String... args) {
        CommandLine cl = new CommandLine(new LeafCheckerCli());
        cl.setExitCodeExceptionMapper(e -> e instanceof CommandLine.ParameterException ? USAGE : UNAVAILABLE);
        cl.setExecutionExceptionHandler((ex, c, p) -> {
            System.err.println("error: " + ex.getMessage());
            return ex instanceof RequestException ? REJECTED : UNAVAILABLE;
        });
        return cl.execute(args);
    }

    @Override
    public Integer call() {
        CommandLine.usage(this, System.err);
        return USAGE;
    }

    static class Target {
        @Option(names = "--server", description = "Lint service base URL (remote mode)") String server;
        @Option(names = "--token-file", description = "File containing the bearer token (or env NIXI_LINT_TOKEN)") Path tokenFile;
        @Option(names = "--local", description = "Run the engine in-process") boolean local;
        @Option(names = "--policy", description = "Policy directory (local mode)", defaultValue = "deploy/policy") Path policy;
        @Option(names = "--engine", description = "Lint engine URL (local mode)", defaultValue = "http://127.0.0.1:8080") String engineUrl;
        @Option(names = "--allow-synthetic", description = "Local mode: treat SYNTHETIC_DEMO profiles as activatable") boolean allowSynthetic;

        String token() throws Exception {
            if (tokenFile != null) {
                return Files.readString(tokenFile).trim();
            }
            String t = System.getenv("NIXI_LINT_TOKEN");
            if (t == null || t.isBlank()) {
                throw new CommandLine.ParameterException(new CommandLine(new LeafCheckerCli()), "no token: use --token-file or NIXI_LINT_TOKEN");
            }
            return t.trim();
        }

        void check() {
            if (local == (server != null)) {
                throw new CommandLine.ParameterException(new CommandLine(new LeafCheckerCli()), "choose exactly one of --server or --local");
            }
        }
    }

    static HttpClient http() {
        return HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    }

    static RuleRegistry registry() {
        List<Rule> all = new ArrayList<>(NativeRules.all());
        all.addAll(LinkingRules.all());
        return new RuleRegistry(all);
    }

    static DecisionEngine localEngine(Target t) throws Exception {
        PolicyStore store = new PolicyStore(new PolicyLoader(registry(), Clock.systemUTC()), t.policy);
        Set<Profile.Activation> act = t.allowSynthetic ? Set.of(Profile.Activation.PRODUCTION, Profile.Activation.SYNTHETIC_DEMO) : Set.of(Profile.Activation.PRODUCTION);
        EngineSettings s = new EngineSettings(act, Duration.ofMinutes(5), Duration.ofMinutes(5), Duration.ofSeconds(20), Duration.ofSeconds(15),
                64 * 1024, Duration.ofMinutes(10), "leaf-checker-cli-local", 8 * 1024 * 1024);
        KeyPair ephemeral = ApprovalKeys.generate(); // local mode never yields usable approvals for a CA
        return new DecisionEngine(store, Map.of(nixi.leafchecker.upstream.EngineProtocol.ENGINE_ID, new ExternalEngineClient(URI.create(t.engineUrl), Duration.ofSeconds(3), 4 << 20)), s,
                Clock.systemUTC(), new ApprovalSigner(ephemeral.getPrivate(), ephemeral.getPublic()), ApprovalVerifier.of(ephemeral.getPublic()), AuditSink.NONE);
    }

    static int exitFor(String verdict) {
        return switch (verdict) {
            case "PASS" -> PASS;
            case "FAIL" -> FAIL;
            default -> INDETERMINATE;
        };
    }

    /** Reads PEM or DER; returns (encoding, data) for the wire format. */
    static Map<String, String> artifactBytes(Path p) throws Exception {
        byte[] b = Files.readAllBytes(p);
        String s = new String(b, StandardCharsets.US_ASCII);
        Map<String, String> m = new LinkedHashMap<>();
        if (s.contains("-----BEGIN ")) {
            m.put("encoding", "PEM");
            m.put("data", s);
        } else {
            m.put("encoding", "BASE64_DER");
            m.put("data", Base64.getEncoder().encodeToString(b));
        }
        return m;
    }

    @Command(name = "lint", description = "Lint one artifact. Prints the decision JSON; exit 0/10/11 = PASS/FAIL/INDETERMINATE.")
    static final class Lint implements Callable<Integer> {
        @CommandLine.Mixin Target target;
        @Option(names = "--in", required = true, description = "Artifact file (DER or PEM)") Path in;
        @Option(names = "--type", required = true, description = "CERTIFICATE|PRECERTIFICATE|CRL|OCSP_RESPONSE") String type;
        @Option(names = "--phase", required = true, description = "PRE_SIGN (TBS input) or POST_SIGN (signed input)") String phase;
        @Option(names = "--profile", required = true) String profile;
        @Option(names = "--profile-revision") String revision;
        @Option(names = "--signer-sha256") String signer;
        @Option(names = "--precert", description = "Signed precertificate (for a final certificate)") Path precert;
        @Option(names = "--target-cert", description = "Certificate an OCSP response is about") Path targetCert;
        @Option(names = "--previous-crl-number") String prevCrl;
        @Option(names = "--approval-file", description = "Pre-sign approval token file (POST_SIGN)") Path approval;
        @Option(names = "--evaluation-time") String evalTime;
        @Option(names = "--request-approval") boolean requestApproval;
        @Option(names = "--summary", description = "Print a one-line summary to stderr") boolean summary;

        @Override
        public Integer call() throws Exception {
            target.check();
            Map<String, Object> req = new LinkedHashMap<>();
            Map<String, Object> art = new LinkedHashMap<>();
            art.put("type", type);
            art.put("form", phase.equals("PRE_SIGN") ? "TBS" : "SIGNED");
            art.putAll(artifactBytes(in));
            req.put("artifact", art);
            req.put("phase", phase);
            req.put("profileId", profile);
            if (revision != null) req.put("profileRevision", revision);
            if (signer != null) req.put("signerCertSha256", signer);
            Map<String, Object> ctx = new LinkedHashMap<>();
            if (precert != null) ctx.put("precertificate", artifactBytes(precert));
            if (targetCert != null) ctx.put("targetCertificate", artifactBytes(targetCert));
            if (prevCrl != null) ctx.put("previousCrlNumber", prevCrl);
            if (approval != null) ctx.put("approvalToken", Files.readString(approval).trim());
            if (!ctx.isEmpty()) req.put("context", ctx);
            if (evalTime != null) req.put("evaluationTime", evalTime);
            req.put("requestApproval", requestApproval);
            byte[] body = LintJson.JSON.writeValueAsBytes(req);
            String out;
            String verdict;
            if (target.local) {
                LintDecision d = localEngine(target).evaluate(LintJson.parse(body), new Caller("cli-local", Set.of(Caller.LINT)));
                out = LintJson.JSON.writerWithDefaultPrettyPrinter().writeValueAsString(d);
                verdict = d.verdict().name();
            } else {
                HttpResponse<String> r;
                try {
                    r = http().send(HttpRequest.newBuilder(URI.create(target.server).resolve("/v1/lint")).timeout(Duration.ofSeconds(30))
                            .header("Authorization", "Bearer " + target.token()).header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build(), HttpResponse.BodyHandlers.ofString());
                } catch (java.io.IOException e) {
                    System.err.println("service unavailable: " + e.getMessage());
                    return UNAVAILABLE;
                }
                if (r.statusCode() != 200) {
                    System.out.println(r.body());
                    return r.statusCode() >= 500 ? UNAVAILABLE : REJECTED;
                }
                out = r.body();
                verdict = LintJson.JSON.readTree(out).get("verdict").asString();
            }
            System.out.println(out);
            if (summary) {
                var n = LintJson.JSON.readTree(out);
                System.err.println(verdict + " signingPermitted=" + n.get("signingPermitted").asBoolean() + " profile=" + profile
                        + " blocking=" + n.get("findings").valueStream().filter(f -> f.get("blocking").asBoolean()).count()
                        + " indeterminate=" + n.get("indeterminateReasons").size());
            }
            return exitFor(verdict);
        }
    }

    @Command(name = "profiles", description = "Print the profile inventory JSON")
    static final class Profiles implements Callable<Integer> {
        @CommandLine.Mixin Target target;

        @Override
        public Integer call() throws Exception {
            target.check();
            if (target.local) {
                PolicySnapshot s = new PolicyLoader(registry(), Clock.systemUTC()).load(target.policy);
                System.out.println(LintJson.JSON.writerWithDefaultPrettyPrinter().writeValueAsString(Map.of("policyVersion", s.version(),
                        "policySha256", s.sha256(), "profiles", s.profiles().values().stream().map(p -> LintJson.profileView(p, s)).toList())));
                return PASS;
            }
            return get(target, "/v1/profiles");
        }
    }

    @Command(name = "rules", description = "Print the rule catalog JSON")
    static final class Rules implements Callable<Integer> {
        @CommandLine.Mixin Target target;

        @Override
        public Integer call() throws Exception {
            target.check();
            if (target.local) {
                PolicySnapshot s = new PolicyLoader(registry(), Clock.systemUTC()).load(target.policy);
                System.out.println(LintJson.JSON.writerWithDefaultPrettyPrinter().writeValueAsString(Map.of("policyVersion", s.version(),
                        "rules", s.rules().all().stream().map(r -> LintJson.ruleView(r, s)).toList())));
                return PASS;
            }
            return get(target, "/v1/rules");
        }
    }

    static int get(Target t, String path) throws Exception {
        try {
            HttpResponse<String> r = http().send(HttpRequest.newBuilder(URI.create(t.server).resolve(path)).timeout(Duration.ofSeconds(15))
                    .header("Authorization", "Bearer " + t.token()).GET().build(), HttpResponse.BodyHandlers.ofString());
            System.out.println(r.body());
            return r.statusCode() == 200 ? PASS : r.statusCode() >= 500 ? UNAVAILABLE : REJECTED;
        } catch (java.io.IOException e) {
            System.err.println("service unavailable: " + e.getMessage());
            return UNAVAILABLE;
        }
    }

    @Command(name = "verify-approval", description = "Verify an approval token against the exact TBS bytes and signer (CA-side check). Exit 0 valid, 12 invalid.")
    static final class VerifyApproval implements Callable<Integer> {
        @Option(names = "--approval-file", required = true) Path token;
        @Option(names = "--public-key", required = true, description = "Approval public key PEM") Path pub;
        @Option(names = "--tbs", required = true, description = "TBS DER that is about to be signed") Path tbs;
        @Option(names = "--type", required = true) String type;
        @Option(names = "--signer-sha256", required = true) String signer;
        @Option(names = "--profile", required = true) String profile;

        @Override
        public Integer call() throws Exception {
            ApprovalVerifier v = ApprovalVerifier.of(ApprovalKeys.readPublicPem(Files.readString(pub)));
            Map<String, Object> out = new LinkedHashMap<>();
            try {
                ApprovalClaims c = v.verify(Files.readString(token).trim(), Instant.now(), 0);
                List<String> problems = new ArrayList<>();
                if (!Hashes.sha256Hex(Files.readAllBytes(tbs)).equals(c.str("tbsSha256"))) problems.add("tbsSha256 mismatch");
                if (!type.equals(c.str("artifactType"))) problems.add("artifactType mismatch");
                if (!signer.equalsIgnoreCase(c.str("signerCertSha256"))) problems.add("signer mismatch");
                if (!profile.equals(c.str("profileId"))) problems.add("profile mismatch");
                if (!"PRE_SIGN".equals(c.str("phase"))) problems.add("not a PRE_SIGN approval");
                out.put("valid", problems.isEmpty());
                out.put("problems", problems);
                out.put("claims", c.values());
                System.out.println(LintJson.JSON.writerWithDefaultPrettyPrinter().writeValueAsString(out));
                return problems.isEmpty() ? PASS : APPROVAL_INVALID;
            } catch (ApprovalException e) {
                out.put("valid", false);
                out.put("problems", List.of(e.getMessage()));
                System.out.println(LintJson.JSON.writeValueAsString(out));
                return APPROVAL_INVALID;
            }
        }
    }

    @Command(name = "audit-verify", description = "Verify the hash chain of an audit file (seq + prevHash). Exit 0 intact, 13 broken.")
    static final class AuditVerify implements Callable<Integer> {
        @Option(names = "--file", required = true, description = "Audit JSON Lines file (NIXI_LINT_AUDIT_FILE)") Path file;

        @Override
        public Integer call() throws Exception {
            var v = nixi.leafchecker.engine.audit.JsonLinesAuditSink.verify(file);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("file", file.toString());
            out.put("records", v.records());
            out.put("intact", v.intact());
            out.put("problems", v.problems());
            System.out.println(LintJson.JSON.writerWithDefaultPrettyPrinter().writeValueAsString(out));
            return v.intact() ? 0 : 13;
        }
    }
}
