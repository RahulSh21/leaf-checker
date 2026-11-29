package nixi.leafchecker.engine;

import nixi.leafchecker.engine.approval.ApprovalClaims;
import nixi.leafchecker.engine.approval.ApprovalException;
import nixi.leafchecker.engine.approval.ApprovalSigner;
import nixi.leafchecker.engine.approval.ApprovalVerifier;
import nixi.leafchecker.engine.audit.AuditSink;
import nixi.leafchecker.engine.policy.Overlay;
import nixi.leafchecker.engine.policy.PolicySnapshot;
import nixi.leafchecker.engine.policy.PolicyStore;
import nixi.leafchecker.engine.policy.Profile;
import nixi.leafchecker.linking.IssuerBundle;
import nixi.leafchecker.linking.IssuerResolution;
import nixi.leafchecker.linking.IssuerResolver;
import nixi.leafchecker.model.ArtifactDecoder;
import nixi.leafchecker.model.ArtifactInput;
import nixi.leafchecker.model.ArtifactParseException;
import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Finding;
import nixi.leafchecker.model.Form;
import nixi.leafchecker.model.Hashes;
import nixi.leafchecker.model.ParsedArtifact;
import nixi.leafchecker.model.ParsedCertificate;
import nixi.leafchecker.model.ParsedCrl;
import nixi.leafchecker.model.ParsedOcspResponse;
import nixi.leafchecker.model.Phase;
import nixi.leafchecker.model.Severity;
import nixi.leafchecker.rules.ContextKey;
import nixi.leafchecker.rules.EffectiveDateBasis;
import nixi.leafchecker.rules.IssuerContext;
import nixi.leafchecker.rules.Rule;
import nixi.leafchecker.rules.RuleContext;
import nixi.leafchecker.rules.RuleParams;
import nixi.leafchecker.rules.RuleResult;
import nixi.leafchecker.upstream.EngineRequest;
import nixi.leafchecker.upstream.EngineResult;
import nixi.leafchecker.upstream.LintEngine;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Evaluates one lint request against one immutable policy snapshot. Thread-safe.
 *
 * <p>Decision model: FAIL if any confirmed blocking violation; otherwise INDETERMINATE if any required check (blocking
 * native binding, issuer linking, required upstream linter) did not complete; otherwise PASS. Signing is permitted
 * only on PASS, for a profile whose activation is allowed in this deployment, at a non-replay trusted time.
 */
public final class DecisionEngine {
    private static final Logger LOG = LoggerFactory.getLogger(DecisionEngine.class);
    public static final String DECODE_RULE = "ART-DECODE";
    public static final String CONTEXT_RULE = "ART-CONTEXT-DECODE";
    public static final String ENGINE_RULE_PREFIX = "ENGINE:";

    private final PolicyStore policies;
    private final Map<String, LintEngine> engines;
    private final EngineSettings settings;
    private final Clock clock;
    private final ApprovalSigner approvalSigner;
    private final ApprovalVerifier approvalVerifier;
    private final AuditSink audit;
    private final IssuerResolver resolver = new IssuerResolver();
    private final ArtifactDecoder decoder;
    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();

    public DecisionEngine(PolicyStore policies, Map<String, LintEngine> engines, EngineSettings settings, Clock clock,
                          ApprovalSigner approvalSigner, ApprovalVerifier approvalVerifier, AuditSink audit) {
        this.policies = policies;
        this.engines = Map.copyOf(engines);
        this.settings = settings;
        this.clock = clock;
        this.approvalSigner = approvalSigner;
        this.approvalVerifier = approvalVerifier;
        this.audit = audit;
        this.decoder = new ArtifactDecoder(settings.maxArtifactBytes(), settings.maxCrlBytes());
    }

    public PolicyStore policies() {
        return policies;
    }

    public EngineSettings settings() {
        return settings;
    }

    record Resolved(Instant time, String source) {}

    Resolved resolveTime(LintRequest req, Caller caller, Instant now) {
        if (req.evaluationTime() == null) {
            return new Resolved(now, "TRUSTED_CLOCK");
        }
        Duration diff = Duration.between(now, req.evaluationTime()).abs();
        if (diff.compareTo(settings.maxClockSkew()) <= 0) {
            return new Resolved(req.evaluationTime(), "WORKFLOW_ASSERTED");
        }
        if (caller.has(Caller.REPLAY)) {
            return new Resolved(req.evaluationTime(), "REPLAY");
        }
        throw new RequestException("EVALUATION_TIME_UNTRUSTED", 400, "evaluationTime differs from the trusted clock by "
                + diff.getSeconds() + " s (max " + settings.maxClockSkew().getSeconds() + " s); historic evaluation requires the REPLAY role");
    }

    /**
     * Evaluates a request. Request errors propagate as {@link RequestException}; any other failure inside the evaluation
     * (a defect in a parser or rule) becomes an INDETERMINATE decision with signing held, never an unhandled error.
     */
    public LintDecision evaluate(LintRequest req, Caller caller) {
        long started = System.nanoTime();
        try {
            return evaluateUnguarded(req, caller, started);
        } catch (RequestException e) {
            throw e;
        } catch (RuntimeException e) {
            LOG.error("evaluation failed unexpectedly: {}", e.toString());
            PolicySnapshot snap = policies.current();
            Profile profile = snap.profile(req.profileId()).orElseThrow(() -> e);
            Instant now = clock.instant();
            List<String> indeterminate = new ArrayList<>(List.of("internal evaluation error: " + e.getClass().getSimpleName()));
            List<LintDecision.CheckOutcome> checks = new ArrayList<>(List.of(new LintDecision.CheckOutcome("PLATFORM-EVALUATION", null, "platform",
                    null, "FATAL", true, "INDETERMINATE", List.of(e.getClass().getSimpleName()), null, null)));
            return finish(UUID.randomUUID().toString(), Verdict.INDETERMINATE, profile, snap, new Resolved(now, "TRUSTED_CLOCK"), now,
                    new LintDecision.ArtifactInfo(req.artifact().declaredType().name(), req.artifact().form().name(), req.phase().name(), null, null,
                            Hashes.sha256Hex(req.artifact().original()), 0), null, checks, new ArrayList<>(), new ArrayList<>(), indeterminate, req, null, caller, started);
        }
    }

    private LintDecision evaluateUnguarded(LintRequest req, Caller caller, long started) {
        Instant deadline = clock.instant().plus(settings.requestDeadline());
        PolicySnapshot snap = policies.current(); // immutable for the whole request
        if (!caller.has(Caller.LINT)) {
            throw new RequestException("FORBIDDEN", 403, "caller lacks LINT role");
        }
        if (req.artifact() == null || req.phase() == null || req.profileId() == null) {
            throw RequestException.bad("MISSING_FIELD", "artifact, phase and profileId are required");
        }
        Profile profile = snap.profile(req.profileId()).orElseThrow(() ->
                new RequestException("UNKNOWN_PROFILE", 404, "unknown profile " + req.profileId()));
        if (req.profileRevision() != null && !req.profileRevision().equals(profile.revision())) {
            throw new RequestException("PROFILE_REVISION_MISMATCH", 409, "profile " + profile.id() + " is at revision "
                    + profile.revision() + ", request expected " + req.profileRevision());
        }
        if (!profile.artifactTypes().contains(req.artifact().declaredType())) {
            throw RequestException.bad("TYPE_NOT_IN_PROFILE", "profile " + profile.id() + " does not cover " + req.artifact().declaredType());
        }
        if (!profile.phases().contains(req.phase())) {
            throw RequestException.bad("PHASE_NOT_IN_PROFILE", "profile " + profile.id() + " does not support phase " + req.phase());
        }
        if (req.artifact().form() != req.phase().requiredForm()) {
            throw RequestException.bad("FORM_PHASE_MISMATCH", "phase " + req.phase() + " requires form " + req.phase().requiredForm());
        }
        if (req.signerCertSha256() != null && !req.signerCertSha256().matches("[0-9a-fA-F]{64}")) {
            throw RequestException.bad("BAD_SIGNER", "signerCertSha256 must be 64 hex characters");
        }
        Instant now = clock.instant();
        Resolved time = resolveTime(req, caller, now);
        String decisionId = UUID.randomUUID().toString();

        List<LintDecision.CheckOutcome> checks = new ArrayList<>();
        List<Finding> findings = new ArrayList<>();
        List<String> indeterminate = new ArrayList<>();
        List<LintDecision.EngineSummary> engineSummaries = new ArrayList<>();
        byte[] original = req.artifact().original();

        ParsedArtifact artifact;
        try {
            artifact = decoder.decode(req.artifact());
        } catch (ArtifactParseException e) {
            checks.add(new LintDecision.CheckOutcome(DECODE_RULE, null, "RFC 5280 / X.690 / RFC 6960", null, "FATAL", true,
                    "FAIL", List.of(e.code() + ": " + e.getMessage()), null, null));
            findings.add(Finding.nativeFinding(DECODE_RULE, Severity.FATAL, true, e.code() + ": " + e.getMessage()));
            LintDecision d = finish(decisionId, Verdict.FAIL, profile, snap, time, now, new LintDecision.ArtifactInfo(
                    req.artifact().declaredType().name(), req.artifact().form().name(), req.phase().name(), null, null,
                    Hashes.sha256Hex(original), 0), null, checks, findings, engineSummaries, indeterminate, req, null, caller, started);
            return d;
        }

        // ---- context
        Map<ContextKey, Object> ctx = new EnumMap<>(ContextKey.class);
        Optional<ParsedCertificate> precert = decodeContext(req.precertificate(), ArtifactType.PRECERTIFICATE, "precertificate", checks, indeterminate);
        precert.ifPresent(p -> ctx.put(ContextKey.PRECERTIFICATE, p));
        Optional<ParsedCertificate> target = decodeContext(req.targetCertificate(), ArtifactType.CERTIFICATE, "targetCertificate", checks, indeterminate);
        target.ifPresent(t -> ctx.put(ContextKey.TARGET_CERTIFICATE, t));
        if (req.previousCrlNumber() != null) {
            ctx.put(ContextKey.PREVIOUS_CRL_NUMBER, req.previousCrlNumber());
        }
        if (snap.ctLogList() != null) {
            ctx.put(ContextKey.CT_LOG_LIST, snap.ctLogList());
        }
        if (req.approvalToken() != null) {
            try {
                ApprovalClaims c = approvalVerifier.verify(req.approvalToken(), now, settings.postSignGrace().getSeconds());
                ctx.put(ContextKey.APPROVAL, c.values());
            } catch (ApprovalException e) {
                ctx.put(ContextKey.APPROVAL, Map.of("invalid", e.getMessage()));
            }
        }

        // ---- issuer resolution (local, immutable bundle only)
        IssuerResolution resolution;
        if ("SELF_SIGNED".equals(profile.issuerResolution())) {
            resolution = selfSigned(artifact, snap, profile, time.time());
        } else if (profile.issuerBundle() == null) {
            resolution = new IssuerResolution(IssuerResolution.Status.MISSING_INPUT, null,
                    "no approved issuer bundle is configured for profile " + profile.id() + " (issuer authorization evidence missing)");
        } else {
            IssuerBundle bundle = snap.bundles().get(profile.issuerBundle().id());
            resolution = resolver.resolve(bundle, artifact, profile.id(), time.time(), Optional.ofNullable(req.signerCertSha256()), target);
        }
        ctx.put(ContextKey.ISSUER_RESOLUTION, resolution);
        if (resolution.issuer() != null) {
            ctx.put(ContextKey.ISSUER, resolution.issuer());
        }

        // ---- upstream engines (in parallel with native rules)
        Map<Profile.EngineBinding, Future<EngineResult>> futures = new LinkedHashMap<>();
        for (Profile.EngineBinding eb : profile.engines()) {
            LintEngine eng = engines.get(eb.engine());
            if (eng == null) {
                futures.put(eb, null);
                continue;
            }
            EngineRequest er = new EngineRequest(artifact.type(), artifact.form(), artifact.der(), eb.profileFor(artifact.type()), eb.requiredLinters());
            Duration t = min(settings.engineTimeout(), Duration.between(clock.instant(), deadline));
            futures.put(eb, executor.submit(() -> eng.lint(er, t)));
        }

        // ---- native rules
        for (String overlayId : profile.overlays()) {
            Overlay ov = snap.overlays().get(overlayId);
            for (Overlay.Binding b : ov.bindings()) {
                Rule rule = snap.rules().get(b.rule()).orElseThrow();
                checks.add(runRule(rule, b, ov, artifact, req.phase(), time.time(), profile, ctx));
            }
        }

        // ---- collect engines
        for (var e : futures.entrySet()) {
            Profile.EngineBinding eb = e.getKey();
            EngineResult r;
            if (e.getValue() == null) {
                r = EngineResult.unavailable(eb.engine(), eb.profileFor(artifact.type()), "engine " + eb.engine() + " is not configured", 0);
            } else {
                try {
                    long waitMs = Math.max(1, Duration.between(clock.instant(), deadline).toMillis());
                    r = e.getValue().get(waitMs, TimeUnit.MILLISECONDS);
                } catch (TimeoutException ex) {
                    e.getValue().cancel(true);
                    r = EngineResult.unavailable(eb.engine(), eb.profileFor(artifact.type()), "request deadline exceeded waiting for " + eb.engine(), 0);
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    r = EngineResult.unavailable(eb.engine(), eb.profileFor(artifact.type()), "interrupted", 0);
                } catch (Exception ex) {
                    r = EngineResult.unavailable(eb.engine(), eb.profileFor(artifact.type()), "engine error: " + ex.getClass().getSimpleName(), 0);
                }
            }
            Map<String, String> lv = new TreeMap<>();
            r.linters().forEach((k, v) -> lv.put(k, v.version() == null ? "n/a" : v.version()));
            engineSummaries.add(new LintDecision.EngineSummary(r.engine(), r.engineVersion(), r.requestedProfile(), true,
                    r.completed(), r.problems(), lv, r.elapsedMillis()));
            if (!r.completed()) {
                r.problems().forEach(p -> indeterminate.add(eb.engine() + ": " + p));
            }
            for (Finding f : r.findings()) {
                findings.add(applyWaiver(profile, f, time.time()));
            }
        }

        // ---- native findings
        for (LintDecision.CheckOutcome c : checks) {
            if (c.status().equals("FAIL")) {
                for (String m : c.messages()) {
                    findings.add(new Finding(c.ruleId(), "native", null, null, Severity.valueOf(c.severity()), c.blocking(), m, null));
                }
            }
            if (c.status().equals("INDETERMINATE") && c.blocking()) {
                c.messages().forEach(m -> indeterminate.add(c.ruleId() + ": " + m));
            }
        }

        boolean blockingFail = findings.stream().anyMatch(Finding::blocking);
        Verdict verdict = blockingFail ? Verdict.FAIL : indeterminate.isEmpty() ? Verdict.PASS : Verdict.INDETERMINATE;
        LintDecision.SignerInfo signer = new LintDecision.SignerInfo(resolution.status().name(),
                resolution.issuer() == null ? null : resolution.issuer().sha256(),
                resolution.issuer() == null ? null : resolution.issuer().bundleId(), resolution.message());
        LintDecision.ArtifactInfo ai = new LintDecision.ArtifactInfo(artifact.type().name(), artifact.form().name(), req.phase().name(),
                artifact.sha256(), artifact.tbsSha256(), Hashes.sha256Hex(original), artifact.der().length);
        return finish(decisionId, verdict, profile, snap, time, now, ai, signer, checks, findings, engineSummaries, indeterminate, req,
                resolution, caller, started);
    }

    private LintDecision finish(String id, Verdict verdict, Profile profile, PolicySnapshot snap, Resolved time, Instant now,
                                LintDecision.ArtifactInfo ai, LintDecision.SignerInfo signer, List<LintDecision.CheckOutcome> checks,
                                List<Finding> findings, List<LintDecision.EngineSummary> engines, List<String> indeterminate,
                                LintRequest req, IssuerResolution resolution, Caller caller, long started) {
        List<String> hold = new ArrayList<>();
        if (verdict != Verdict.PASS) {
            hold.add("verdict " + verdict);
        }
        if (!settings.allowedActivations().contains(profile.activation())) {
            hold.add("profile activation " + profile.activation() + " is not enabled in this deployment");
        }
        if (time.source().equals("REPLAY")) {
            hold.add("replay evaluation (historic time) never authorises signing");
        }
        if (resolution == null || resolution.issuer() == null) {
            hold.add("no resolved signer");
        }
        boolean permitted = hold.isEmpty();
        LintDecision.Approval approval = null;
        if (permitted && req.requestApproval()) {
            if (!caller.has(Caller.APPROVE)) {
                hold.add("caller lacks APPROVE role");
                permitted = false;
            } else {
                Instant exp = now.plus(settings.approvalTtl());
                Map<String, Object> c = new TreeMap<>();
                c.put("iss", settings.serviceId());
                c.put("jti", id);
                c.put("decisionId", id);
                c.put("iat", now.getEpochSecond());
                c.put("nbf", now.getEpochSecond());
                c.put("exp", exp.getEpochSecond());
                c.put("artifactType", ai.type());
                c.put("phase", ai.phase());
                c.put("tbsSha256", ai.tbsSha256());
                c.put("artifactSha256", ai.sha256());
                c.put("signerCertSha256", resolution.issuer().sha256());
                c.put("issuerBundle", resolution.issuer().bundleId());
                c.put("profileId", profile.id());
                c.put("profileRevision", profile.revision());
                c.put("activation", profile.activation().name());
                c.put("policyVersion", snap.version());
                c.put("policySha256", snap.sha256());
                c.put("resolvedTime", time.time().toString());
                String token = approvalSigner.sign(new ApprovalClaims(c));
                approval = new LintDecision.Approval(token, approvalSigner.keyId(), exp.toString());
            }
        } else if (!req.requestApproval()) {
            hold.add("approval not requested");
            permitted = false;
        }
        LintDecision d = new LintDecision(id, verdict, permitted, List.copyOf(hold),
                new LintDecision.ProfileInfo(profile.id(), profile.revision(), profile.activation().name(),
                        profile.authorization().status().name(), profile.implementation().status().name()),
                new LintDecision.PolicyInfo(snap.version(), snap.sha256()),
                new LintDecision.TimeInfo(time.time().toString(), time.source(), now.toString()),
                ai, signer, List.copyOf(checks), List.copyOf(findings), List.copyOf(engines), List.copyOf(indeterminate), approval,
                (System.nanoTime() - started) / 1_000_000);
        audit.record(caller, d); // throws if audit unavailable: no decision leaves the service unaudited
        LOG.info("decision id={} profile={}@{} verdict={} signingPermitted={} artifactSha256={} policy={}",
                d.decisionId(), profile.id(), profile.revision(), verdict, permitted, ai.sha256(), snap.version());
        return d;
    }

    private Optional<ParsedCertificate> decodeContext(ArtifactInput in, ArtifactType type, String name,
                                                      List<LintDecision.CheckOutcome> checks, List<String> indeterminate) {
        if (in == null) {
            return Optional.empty();
        }
        try {
            ParsedArtifact a = decoder.decode(new ArtifactInput(type, Form.SIGNED, in.encoding(), in.original()));
            return Optional.of((ParsedCertificate) a);
        } catch (ArtifactParseException e) {
            String msg = name + " context is not a valid signed " + type + ": " + e.getMessage();
            checks.add(new LintDecision.CheckOutcome(CONTEXT_RULE, null, "platform", null, "ERROR", true, "INDETERMINATE", List.of(msg), null, null));
            indeterminate.add(CONTEXT_RULE + ": " + msg);
            return Optional.empty();
        }
    }

    private IssuerResolution selfSigned(ParsedArtifact a, PolicySnapshot snap, Profile profile, Instant t) {
        if (a instanceof ParsedCertificate c && a.form() == Form.SIGNED) {
            try {
                X509Certificate x = (X509Certificate) CertificateFactory.getInstance("X.509")
                        .generateCertificate(new java.io.ByteArrayInputStream(c.der()));
                IssuerContext ic = new IssuerContext(c, x, Hashes.sha256Hex(c.der()), "self", Set.of(profile.id()), List.of(x), List.of());
                return new IssuerResolution(IssuerResolution.Status.RESOLVED, ic, "self-signed");
            } catch (Exception e) {
                return new IssuerResolution(IssuerResolution.Status.MISSING_INPUT, null, "cannot build self-signed issuer view");
            }
        }
        return new IssuerResolution(IssuerResolution.Status.SELF_SIGNED, null, "self-signed profile; TBS has no signer to link");
    }

    LintDecision.CheckOutcome runRule(Rule rule, Overlay.Binding b, Overlay ov, ParsedArtifact artifact, Phase phase, Instant t,
                                      Profile profile, Map<ContextKey, Object> ctx) {
        var d = rule.descriptor();
        boolean blocking = b.severity() == Severity.ERROR || b.severity() == Severity.FATAL;
        EffectiveDateBasis basis = b.basis() != null ? b.basis() : d.basis();
        Instant basisTime = basisTime(basis, artifact, t);
        String src = ov.source().document() + " " + ov.source().revision();
        java.util.function.Function<RuleResult, LintDecision.CheckOutcome> out = r -> new LintDecision.CheckOutcome(d.id(), ov.id(), src,
                b.section(), b.severity().name(), blocking, r.status().name(), r.messages(), basis.name(), basisTime.toString());
        if (!d.artifactTypes().contains(artifact.type())) {
            return out.apply(RuleResult.notApplicable("rule does not apply to " + artifact.type()));
        }
        if (!d.phases().contains(phase)) {
            return out.apply(RuleResult.notApplicable("rule does not run in phase " + phase));
        }
        if (!b.activeAt(basisTime)) {
            return out.apply(RuleResult.notApplicable("binding not effective at " + basis + " " + basisTime));
        }
        for (ContextKey k : d.requiredContext()) {
            if (!ctx.containsKey(k)) {
                return out.apply(RuleResult.indeterminate("required context " + k + " unavailable"
                        + (k == ContextKey.ISSUER ? ": " + ((IssuerResolution) ctx.get(ContextKey.ISSUER_RESOLUTION)).message() : "")));
            }
        }
        try {
            RuleContext rc = new RuleContext(artifact, phase, t, new RuleParams(b.params() == null ? Map.of() : b.params()), profile.id(), ctx);
            RuleResult r = rule.evaluate(rc);
            return out.apply(r);
        } catch (RuntimeException e) {
            // Malformed content inside a structurally valid artifact is a confirmed defect for that rule; anything else cannot complete.
            if (e instanceof IllegalArgumentException) {
                return out.apply(RuleResult.fail("malformed content: " + e.getMessage()));
            }
            if (e instanceof IllegalStateException && e.getStackTrace().length > 0 && e.getStackTrace()[0].getClassName().startsWith("org.bouncycastle.asn1.")) {
                // the ASN.1 library rejected an inner encoding of the artifact (e.g. a malformed implicit tag)
                return out.apply(RuleResult.fail("malformed content: " + e.getMessage()));
            }
            if (e instanceof ClassCastException) {
                // an ASN.1 element of an unexpected type inside a structurally valid artifact (e.g. INTEGER where a string is required)
                return out.apply(RuleResult.fail("malformed content: unexpected ASN.1 type"));
            }
            LOG.warn("rule {} could not complete: {}", d.id(), e.toString());
            return out.apply(RuleResult.indeterminate("rule could not complete: " + e.getClass().getSimpleName() + ": " + e.getMessage()));
        }
    }

    static Instant basisTime(EffectiveDateBasis basis, ParsedArtifact a, Instant t) {
        return switch (basis) {
            case NOT_BEFORE -> a instanceof ParsedCertificate c ? c.notBefore().instant() : t;
            case THIS_UPDATE -> a instanceof ParsedCrl c ? c.thisUpdate().instant() : t;
            case PRODUCED_AT -> {
                if (a instanceof ParsedOcspResponse o && o.responseData() != null) {
                    try {
                        yield o.responseData().getProducedAt().getDate().toInstant();
                    } catch (java.text.ParseException e) {
                        yield t;
                    }
                }
                yield t;
            }
            case ISSUANCE_TIME -> t;
        };
    }

    private Finding applyWaiver(Profile p, Finding f, Instant t) {
        if (!f.blocking() || p.engineWaivers() == null) {
            return f;
        }
        for (Profile.EngineWaiver w : p.engineWaivers()) {
            if (w.engine().equals(f.engine()) && w.findingId().equals(f.engineFindingId()) && t.isBefore(Instant.parse(w.expires()))) {
                return new Finding(f.ruleId(), f.engine(), f.engineVersion(), f.engineFindingId(), f.severity(), false,
                        "[WAIVED until " + w.expires() + " by " + w.approvedBy() + ": " + w.justification() + "] " + f.message(), f.field());
            }
        }
        return f;
    }

    static Duration min(Duration a, Duration b) {
        Duration m = a.compareTo(b) <= 0 ? a : b;
        return m.isNegative() || m.isZero() ? Duration.ofMillis(1) : m;
    }

}
