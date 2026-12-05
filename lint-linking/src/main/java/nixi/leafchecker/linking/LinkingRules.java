package nixi.leafchecker.linking;

import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Hashes;
import nixi.leafchecker.model.ParsedArtifact;
import nixi.leafchecker.model.ParsedCertificate;
import nixi.leafchecker.model.ParsedCrl;
import nixi.leafchecker.model.ParsedOcspResponse;
import nixi.leafchecker.model.Phase;
import nixi.leafchecker.model.Severity;
import nixi.leafchecker.rules.ContextKey;
import nixi.leafchecker.rules.IssuerContext;
import nixi.leafchecker.rules.Rule;
import nixi.leafchecker.rules.RuleContext;
import nixi.leafchecker.rules.RuleResult;
import nixi.leafchecker.rules.SourceRef;
import nixi.leafchecker.rules.x509.CertUtil;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ocsp.CertID;
import org.bouncycastle.asn1.ocsp.ResponderID;
import org.bouncycastle.asn1.ocsp.SingleResponse;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralSubtree;
import org.bouncycastle.asn1.x509.NameConstraintValidatorException;
import org.bouncycastle.asn1.x509.NameConstraints;
import org.bouncycastle.asn1.x509.PKIXNameConstraintValidator;

import java.io.ByteArrayInputStream;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXCertPathChecker;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.text.ParseException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static nixi.leafchecker.rules.SimpleRule.rule;
import static nixi.leafchecker.rules.SourceRef.br;
import static nixi.leafchecker.rules.SourceRef.rfc5280;

/** Artifact-to-issuer, path, precertificate, approval, CRL-signer and OCSP-responder linking rules. */
public final class LinkingRules {
    private static final String T = "nixi.leafchecker.linking.LinkingRulesTest#";
    private static final SourceRef RFC6960 = new SourceRef(SourceRef.RFC6960, "June 2013", "4.1.1, 4.2.2.2, 4.2.1", null, SourceRef.Verification.UNVERIFIED);
    private static final SourceRef RFC6962 = new SourceRef(SourceRef.RFC6962, "June 2013", "3.1", null, SourceRef.Verification.UNVERIFIED);
    private static final SourceRef PLATFORM = new SourceRef("Leaf Checker platform control", "1.0", "docs/SOFTWARE_DOCUMENTATION.md#approvals", null, SourceRef.Verification.VERIFIED_TEXT);
    private static final String OCSP_SIGNING = "1.3.6.1.5.5.7.3.9";

    private LinkingRules() {}

    public static List<Rule> all() {
        List<Rule> l = new ArrayList<>(List.of(ISSUER_RESOLVED, ISSUER_NAME, AKI_MATCH, SIGNATURE, SIGALG_KEY, ISSUER_CAPABLE, NAME_CONSTRAINTS, PATH,
                VALIDITY_NESTING, PRECERT_MATCH, APPROVAL_BINDING, OCSP_RESPONDER, OCSP_CERTID));
        l.addAll(CtRules.all());
        return List.copyOf(l);
    }

    private static final java.util.EnumSet<ArtifactType> CERT_CRL = java.util.EnumSet.of(ArtifactType.CERTIFICATE, ArtifactType.PRECERTIFICATE, ArtifactType.CRL);
    private static final java.util.EnumSet<ArtifactType> ALL = java.util.EnumSet.allOf(ArtifactType.class);

    static byte[] issuerDer(ParsedArtifact a) {
        return switch (a) {
            case ParsedCertificate c -> c.issuerDer();
            case ParsedCrl c -> c.issuerDer();
            case ParsedOcspResponse o -> null;
        };
    }

    static IssuerContext issuer(RuleContext ctx) {
        return ctx.issuer().orElseThrow(() -> new IllegalStateException("issuer context missing"));
    }

    // ------------------------------------------------------------------

    public static final Rule ISSUER_RESOLVED = rule("LINK-ISSUER-AUTHORIZED", "Signer is an authorised CA in the approved immutable issuer bundle")
            .types(ArtifactType.CERTIFICATE, ArtifactType.PRECERTIFICATE, ArtifactType.CRL, ArtifactType.OCSP_RESPONSE)
            .requires(ContextKey.ISSUER_RESOLUTION).sources(br("7.1.2.7 (issuer)"), rfc5280("6.1"), PLATFORM)
            .tests(T + "unknownIssuerFails", T + "ambiguousIssuerIndeterminate", T + "rolloverWindow", T + "declaredSignerMismatch")
            .check(ctx -> {
                IssuerResolution r = (IssuerResolution) ctx.get(ContextKey.ISSUER_RESOLUTION).orElseThrow();
                return switch (r.status()) {
                    case RESOLVED, SELF_SIGNED -> RuleResult.pass();
                    case AMBIGUOUS, MISSING_INPUT -> RuleResult.indeterminate(r.message());
                    default -> RuleResult.fail(r.status() + ": " + r.message());
                };
            });

    public static final Rule ISSUER_NAME = rule("LINK-ISSUER-NAME-BYTES", "issuer is byte-for-byte identical to the issuing CA subject")
            .types(ArtifactType.CERTIFICATE, ArtifactType.PRECERTIFICATE, ArtifactType.CRL).requires(ContextKey.ISSUER)
            .sources(br("7.1.2.7, 7.2, 7.1.4.1"), rfc5280("4.1.2.4, 7.1"))
            .tests(T + "issuerNameBytes").check(ctx -> Arrays.equals(issuerDer(ctx.artifact()), issuer(ctx).certificate().subjectDer())
                    ? RuleResult.pass() : RuleResult.fail("issuer DN encoding differs from the issuing CA subject encoding"));

    public static final Rule AKI_MATCH = rule("LINK-AKI-EQUALS-ISSUER-SKI", "authorityKeyIdentifier equals the issuing CA subjectKeyIdentifier")
            .types(ArtifactType.CERTIFICATE, ArtifactType.PRECERTIFICATE, ArtifactType.CRL).requires(ContextKey.ISSUER)
            .sources(br("7.1.2.11.1"), rfc5280("4.2.1.1, 5.2.1"))
            .tests(T + "akiMismatch").check(ctx -> {
                byte[] aki = switch (ctx.artifact()) {
                    case ParsedCertificate c -> CertUtil.aki(c).map(AuthorityKeyIdentifier::getKeyIdentifier).orElse(null);
                    case ParsedCrl c -> c.extension(CertUtil.AKI).map(e -> CertUtil.decode(e.value(), AuthorityKeyIdentifier::getInstance).getKeyIdentifier()).orElse(null);
                    default -> null;
                };
                if (aki == null) {
                    return RuleResult.notApplicable("no authorityKeyIdentifier (presence checked separately)");
                }
                Optional<byte[]> ski = CertUtil.ski(issuer(ctx).certificate());
                if (ski.isEmpty()) {
                    return RuleResult.fail("issuing CA has no subjectKeyIdentifier to match");
                }
                return Arrays.equals(aki, ski.get()) ? RuleResult.pass() : RuleResult.fail("authorityKeyIdentifier does not equal issuer subjectKeyIdentifier");
            });

    public static final Rule SIGNATURE = rule("LINK-SIGNATURE-VALID", "Signature verifies under the issuing CA public key")
            .types(ArtifactType.CERTIFICATE, ArtifactType.PRECERTIFICATE, ArtifactType.CRL).phases(Phase.POST_SIGN).requires(ContextKey.ISSUER)
            .sources(rfc5280("4.1.1.3, 5.1.1.3, 6.1.3"))
            .tests(T + "signatureVerifies", T + "signatureWrongKey", T + "rsaPssSignature").check(ctx -> {
                PublicKey key = issuer(ctx).x509().getPublicKey();
                AlgorithmIdentifier alg;
                byte[] sig;
                switch (ctx.artifact()) {
                    case ParsedCertificate c -> { alg = c.outerSignatureAlgorithm(); sig = c.signatureValue(); }
                    case ParsedCrl c -> { alg = c.outerSignatureAlgorithm(); sig = c.signatureValue(); }
                    default -> { return RuleResult.notApplicable("handled by LINK-OCSP-RESPONDER-AUTHORIZED"); }
                }
                Optional<Boolean> ok = Signatures.verify(alg, key, ctx.artifact().tbsDer(), sig);
                if (ok.isEmpty()) {
                    return RuleResult.indeterminate("signature algorithm " + alg.getAlgorithm().getId() + " not supported for verification");
                }
                return ok.get() ? RuleResult.pass() : RuleResult.fail("signature does not verify with the issuing CA key");
            });

    public static final Rule SIGALG_KEY = rule("LINK-SIGALG-MATCHES-ISSUER-KEY", "Signature algorithm is consistent with the issuer key type and curve")
            .types(ArtifactType.CERTIFICATE, ArtifactType.PRECERTIFICATE, ArtifactType.CRL).requires(ContextKey.ISSUER)
            .sources(br("7.1.3.2.1, 7.1.3.2.2"), rfc5280("4.1.2.3"))
            .tests(T + "sigAlgKeyMismatch").check(ctx -> {
                AlgorithmIdentifier alg = switch (ctx.artifact()) {
                    case ParsedCertificate c -> c.tbsSignatureAlgorithm();
                    case ParsedCrl c -> c.tbsSignatureAlgorithm();
                    default -> null;
                };
                if (alg == null) {
                    return RuleResult.notApplicable("no TBS signature algorithm for this artifact type");
                }
                return Signatures.consistencyProblem(alg, issuer(ctx).x509().getPublicKey()).map(RuleResult::fail).orElse(RuleResult.pass());
            });

    public static final Rule ISSUER_CAPABLE = rule("LINK-ISSUER-CAN-SIGN", "Issuer is a CA permitted to sign this artifact (BC, KU, pathLen, EKU chaining)")
            .types(ArtifactType.CERTIFICATE, ArtifactType.PRECERTIFICATE, ArtifactType.CRL).requires(ContextKey.ISSUER)
            .sources(rfc5280("4.2.1.3, 4.2.1.9, 6.1.4"), br("7.1.2.10.6, 7.1.2.10.7"))
            .tests(T + "issuerNotCa", T + "ekuChaining", T + "pscOnlySignsPrecerts").check(ctx -> {
                ParsedCertificate ca = issuer(ctx).certificate();
                List<String> v = new ArrayList<>();
                Optional<BasicConstraints> bc = CertUtil.basicConstraints(ca);
                if (bc.isEmpty() || !bc.get().isCA()) {
                    v.add("issuer is not a CA (basicConstraints cA FALSE or absent)");
                }
                List<String> ku = CertUtil.keyUsage(ca).orElse(List.of());
                String needed = ctx.artifact() instanceof ParsedCrl ? "cRLSign" : "keyCertSign";
                boolean psc = CertUtil.eku(ca).orElse(List.of()).contains(IssuerContext.PRECERT_SIGNING_EKU);
                if (psc && ctx.artifact().type() != ArtifactType.PRECERTIFICATE) {
                    v.add("issuer is a Precertificate Signing CA and may only sign precertificates (RFC 6962 3.1)");
                }
                if (!ku.contains(needed)) {
                    v.add("issuer keyUsage lacks " + needed);
                }
                if (ctx.artifact() instanceof ParsedCertificate leaf) {
                    boolean leafIsCa = CertUtil.basicConstraints(leaf).map(BasicConstraints::isCA).orElse(false);
                    if (leafIsCa && bc.isPresent() && bc.get().getPathLenConstraint() != null
                            && bc.get().getPathLenConstraint().signum() == 0 && !CertUtil.isSelfIssued(leaf)) {
                        v.add("issuer pathLenConstraint 0 forbids issuing a CA certificate");
                    }
                    Optional<List<String>> caEku = CertUtil.eku(ca);
                    if (psc && issuer(ctx).pathToAnchor().size() > 1) {
                        // EKU chaining is evaluated against the CA that issued the Precertificate Signing CA (RFC 6962 3.1).
                        try {
                            List<String> up = issuer(ctx).pathToAnchor().get(1).getExtendedKeyUsage();
                            caEku = Optional.ofNullable(up);
                        } catch (java.security.cert.CertificateParsingException e) {
                            caEku = Optional.empty();
                        }
                    }
                    Optional<List<String>> leafEku = CertUtil.eku(leaf);
                    if (caEku.isPresent() && !caEku.get().contains(CertUtil.ANY_EKU) && leafEku.isPresent()) {
                        for (String k : leafEku.get()) {
                            if (!caEku.get().contains(k) && !k.equals("1.3.6.1.4.1.11129.2.4.4")) {
                                v.add("key purpose " + k + " is not permitted by the issuing CA extKeyUsage");
                            }
                        }
                    }
                }
                return RuleResult.of(v);
            });

    public static final Rule NAME_CONSTRAINTS = rule("LINK-NAME-CONSTRAINTS", "Subject and SAN names satisfy name constraints of every CA on the path")
            .types(ArtifactType.CERTIFICATE, ArtifactType.PRECERTIFICATE).requires(ContextKey.ISSUER)
            .sources(rfc5280("4.2.1.10, 6.1.3(b)(c)"))
            .tests(T + "nameConstraintsViolation").check(ctx -> {
                ParsedCertificate leaf = ctx.cert();
                List<X509Certificate> path = new ArrayList<>(issuer(ctx).pathToAnchor());
                if (path.isEmpty()) {
                    path.add(issuer(ctx).x509());
                }
                java.util.Collections.reverse(path); // anchor first
                PKIXNameConstraintValidator val = new PKIXNameConstraintValidator();
                boolean any = false;
                for (X509Certificate ca : path) {
                    byte[] ncv = ca.getExtensionValue("2.5.29.30");
                    if (ncv == null) {
                        continue;
                    }
                    any = true;
                    NameConstraints nc = CertUtil.decode(ASN1OctetString.getInstance(ncv).getOctets(), NameConstraints::getInstance);
                    if (nc.getPermittedSubtrees() != null) {
                        val.intersectPermittedSubtree(nc.getPermittedSubtrees());
                    }
                    if (nc.getExcludedSubtrees() != null) {
                        for (GeneralSubtree s : nc.getExcludedSubtrees()) {
                            val.addExcludedSubtree(s);
                        }
                    }
                }
                if (!any) {
                    return RuleResult.pass();
                }
                List<String> v = new ArrayList<>();
                List<GeneralName> names = new ArrayList<>();
                if (!leaf.subjectIsEmpty()) {
                    names.add(new GeneralName(leaf.subject()));
                }
                names.addAll(Arrays.asList(CertUtil.san(leaf).orElse(new GeneralName[0])));
                for (GeneralName gn : names) {
                    try {
                        val.checkPermitted(gn);
                        val.checkExcluded(gn);
                    } catch (NameConstraintValidatorException e) {
                        v.add("name " + gn + " violates issuer name constraints: " + e.getMessage());
                    }
                }
                return RuleResult.of(v);
            });

    public static final Rule PATH = rule("LINK-PKIX-PATH", "PKIX path to an approved trust anchor validates at the trusted time")
            .types(ArtifactType.CERTIFICATE, ArtifactType.PRECERTIFICATE, ArtifactType.CRL).requires(ContextKey.ISSUER)
            .sources(rfc5280("6.1"))
            .tests(T + "pathValid", T + "pathExpiredIssuer").check(ctx -> {
                IssuerContext ic = issuer(ctx);
                if (ic.pathToAnchor().isEmpty()) {
                    return RuleResult.fail("no valid PKIX path from issuer " + ic.x509().getSubjectX500Principal().getName()
                            + " to an approved trust anchor at " + ctx.evaluationTime());
                }
                if (ctx.phase() == Phase.POST_SIGN && ctx.artifact() instanceof ParsedCertificate c) {
                    return validateLeaf(c, ic, ctx.evaluationTime());
                }
                return RuleResult.pass();
            });

    static RuleResult validateLeaf(ParsedCertificate c, IssuerContext ic, Instant time) {
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate leaf = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(c.der()));
            List<X509Certificate> chain = new ArrayList<>();
            chain.add(leaf);
            List<X509Certificate> p = ic.pathToAnchor();
            chain.addAll(p.subList(0, p.size() - 1)); // exclude anchor
            CertPath cp = cf.generateCertPath(chain);
            PKIXParameters params = new PKIXParameters(Set.of(new TrustAnchor(p.get(p.size() - 1), null)));
            params.setRevocationEnabled(false);
            params.setDate(Date.from(time));
            params.addCertPathChecker(new PKIXCertPathChecker() {
                @Override public void init(boolean forward) { }
                @Override public boolean isForwardCheckingSupported() { return false; }
                @Override public Set<String> getSupportedExtensions() { return Set.of(ParsedCertificate.OID_CT_POISON); }
                @Override public void check(java.security.cert.Certificate cert, Collection<String> unresolved) {
                    unresolved.remove(ParsedCertificate.OID_CT_POISON);
                }
            });
            CertPathValidator.getInstance("PKIX").validate(cp, params);
            return RuleResult.pass();
        } catch (java.security.cert.CertPathValidatorException e) {
            return RuleResult.fail("PKIX validation failed: " + e.getMessage());
        } catch (Exception e) {
            return RuleResult.indeterminate("PKIX validation could not run: " + e.getClass().getSimpleName());
        }
    }

    public static final Rule VALIDITY_NESTING = rule("LINK-VALIDITY-WITHIN-ISSUER", "Certificate validity lies within the issuing CA validity")
            .types(ArtifactType.CERTIFICATE, ArtifactType.PRECERTIFICATE).requires(ContextKey.ISSUER).severity(Severity.WARNING)
            .sources(rfc5280("6.1.3(a)(2)"))
            .tests(T + "validityBeyondIssuer").check(ctx -> {
                ParsedCertificate ca = issuer(ctx).certificate();
                List<String> v = new ArrayList<>();
                if (ctx.cert().notAfter().instant().isAfter(ca.notAfter().instant())) {
                    v.add("notAfter is after the issuing CA notAfter; relying parties will reject it once the CA expires");
                }
                if (ctx.cert().notBefore().instant().isBefore(ca.notBefore().instant())) {
                    v.add("notBefore precedes the issuing CA notBefore");
                }
                return RuleResult.of(v);
            });

    /** params: required (bool), allowPrecertSigningCert (bool). Compares under RFC 6962 3.1. */
    public static final Rule PRECERT_MATCH = rule("LINK-PRECERT-FINAL-MATCH", "Final certificate TBS equals the precertificate TBS minus poison plus SCT list")
            .types(ArtifactType.CERTIFICATE).optionally(ContextKey.PRECERTIFICATE).sources(RFC6962, br("7.1.2.9"))
            .tests(T + "precertMatches", T + "precertMismatch", T + "precertMissingIndeterminate", T + "precertSigningCertificate").check(ctx -> {
                Optional<ParsedCertificate> pre = ctx.precertificate();
                if (pre.isEmpty()) {
                    return ctx.params().getBool("required", false)
                            ? RuleResult.indeterminate("configured CT rules require the precertificate, but none was supplied")
                            : RuleResult.notApplicable("no precertificate supplied");
                }
                ParsedCertificate p = pre.get();
                ParsedCertificate f = ctx.cert();
                List<String> v = new ArrayList<>();
                if (!p.isPrecertificate()) {
                    v.add("supplied precertificate lacks the CT poison extension");
                }
                byte[] preTbs = p.tbsDer();
                if (!Arrays.equals(p.issuerDer(), f.issuerDer())) {
                    if (!ctx.params().getBool("allowPrecertSigningCert", false)) {
                        v.add("precertificate issuer differs from final certificate issuer (Precertificate Signing CAs not permitted by this profile)");
                    } else if (ctx.issuer().isEmpty()) {
                        return RuleResult.indeterminate("precertificate from a Precertificate Signing CA: issuer context required");
                    } else {
                        Optional<ParsedCertificate> psc = ctx.issuer().get().precertSigners().stream()
                                .filter(x -> Arrays.equals(x.subjectDer(), p.issuerDer())).findFirst();
                        if (psc.isEmpty()) {
                            v.add("precertificate issuer is not an approved Precertificate Signing CA of the final certificate's issuer");
                        } else {
                            if (!Arrays.equals(psc.get().issuerDer(), f.issuerDer())) {
                                v.add("Precertificate Signing CA is not issued by the final certificate's issuer");
                            }
                            byte[] pAki = CertUtil.aki(p).map(AuthorityKeyIdentifier::getKeyIdentifier).orElse(null);
                            if (pAki == null || !Arrays.equals(pAki, CertUtil.ski(psc.get()).orElse(new byte[0]))) {
                                v.add("precertificate authorityKeyIdentifier does not identify the Precertificate Signing CA");
                            }
                            byte[] finalAki = f.extension(CertUtil.AKI).map(nixi.leafchecker.model.RawExtension::value).orElse(null);
                            preTbs = TbsCompare.withIssuerAndAki(preTbs, f.issuerDer(), finalAki);
                        }
                    }
                }
                byte[] a = TbsCompare.withoutExtensions(preTbs, Set.of(ParsedCertificate.OID_CT_POISON));
                byte[] b = TbsCompare.withoutExtensions(f.tbsDer(), Set.of(ParsedCertificate.OID_CT_SCT_LIST));
                if (!Arrays.equals(a, b)) {
                    v.add("final TBSCertificate (without SCT list) differs from precertificate TBSCertificate (without poison)");
                }
                return RuleResult.of(v);
            });

    /** params: required (bool). The approval's signature/expiry are verified by the engine before this rule runs. */
    public static final Rule APPROVAL_BINDING = rule("LINK-APPROVAL-BINDING", "Signed artifact is exactly what the pre-sign approval authorised")
            .types(ArtifactType.CERTIFICATE, ArtifactType.PRECERTIFICATE, ArtifactType.CRL, ArtifactType.OCSP_RESPONSE)
            .phases(Phase.POST_SIGN).optionally(ContextKey.APPROVAL).requires(ContextKey.ISSUER).sources(PLATFORM)
            .tests(T + "approvalBinding", T + "approvalTbsMismatch").check(ctx -> {
                Optional<Map<String, Object>> claims = ctx.approval();
                if (claims.isEmpty()) {
                    return ctx.params().getBool("required", false)
                            ? RuleResult.indeterminate("post-sign check requires the pre-sign approval token")
                            : RuleResult.notApplicable("no approval supplied");
                }
                Map<String, Object> c = claims.get();
                if (c.containsKey("invalid")) {
                    return RuleResult.fail("approval token invalid: " + c.get("invalid"));
                }
                List<String> v = new ArrayList<>();
                if (!ctx.artifact().tbsSha256().equals(c.get("tbsSha256"))) {
                    v.add("signed artifact TBS SHA-256 does not match the approved TBS");
                }
                if (!ctx.artifact().type().name().equals(c.get("artifactType"))) {
                    v.add("artifact type differs from approval");
                }
                if (!ctx.profileId().equals(c.get("profileId"))) {
                    v.add("profile differs from approval");
                }
                if (!issuer(ctx).sha256().equals(c.get("signerCertSha256"))) {
                    v.add("signer differs from the approved signer");
                }
                if (!Phase.PRE_SIGN.name().equals(c.get("phase"))) {
                    v.add("approval was not a PRE_SIGN approval");
                }
                return RuleResult.of(v);
            });

    // ------------------------------------------------------------------ OCSP

    static Instant gt(org.bouncycastle.asn1.ASN1GeneralizedTime t) {
        try {
            return t.getDate().toInstant();
        } catch (ParseException e) {
            throw new IllegalArgumentException(e);
        }
    }

    static byte[] sha1(byte[] b) {
        try {
            return MessageDigest.getInstance("SHA-1").digest(b);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** params: requireNoCheck (bool). Responder is the CA or a delegated responder issued by it (RFC 6960 4.2.2.2). */
    public static final Rule OCSP_RESPONDER = rule("LINK-OCSP-RESPONDER-AUTHORIZED", "OCSP response is signed by the issuing CA or its authorised delegated responder")
            .types(ArtifactType.OCSP_RESPONSE).requires(ContextKey.ISSUER).sources(RFC6960, br("4.9.10, 7.1.2.8"))
            .tests(T + "ocspSignedByCa", T + "ocspDelegatedResponder", T + "ocspUnauthorizedResponder").check(ctx -> {
                ParsedOcspResponse o = (ParsedOcspResponse) ctx.artifact();
                if (o.responseData() == null) {
                    return RuleResult.notApplicable("no ResponseData (status checked separately)");
                }
                IssuerContext ca = issuer(ctx);
                ResponderID rid = o.responseData().getResponderID();
                List<String> v = new ArrayList<>();
                PublicKey signerKey;
                if (matches(rid, ca.certificate().subjectDer(), ca.certificate().publicKeyInfo().getPublicKeyData().getBytes())) {
                    signerKey = ca.x509().getPublicKey();
                } else {
                    // Candidates: certificates included in the response, then responders approved in the immutable bundle
                    // (a TBS ResponseData cannot carry the responder certificate).
                    List<Certificate> candidates = new ArrayList<>(o.certs());
                    ca.approvedResponders().forEach(d -> candidates.add(Certificate.getInstance(d)));
                    Optional<Certificate> delegate = candidates.stream().filter(c -> matches(rid, nixi.leafchecker.model.Der.encode(c.getSubject()),
                            c.getSubjectPublicKeyInfo().getPublicKeyData().getBytes())).findFirst();
                    if (delegate.isEmpty()) {
                        return RuleResult.fail("responderID matches neither the issuing CA, an included delegated responder certificate, nor an approved bundle responder");
                    }
                    Certificate d = delegate.get();
                    if (!Arrays.equals(nixi.leafchecker.model.Der.encode(d.getIssuer()), ca.certificate().subjectDer())) {
                        v.add("delegated responder certificate is not issued by the issuing CA");
                    }
                    Optional<Boolean> ok = Signatures.verify(d.getSignatureAlgorithm(), ca.x509().getPublicKey(),
                            nixi.leafchecker.model.Der.encode(d.getTBSCertificate()), d.getSignature().getOctets());
                    if (ok.isEmpty() || !ok.get()) {
                        v.add("delegated responder certificate signature does not verify under the issuing CA key");
                    }
                    org.bouncycastle.asn1.x509.Extensions ex = d.getTBSCertificate().getExtensions();
                    org.bouncycastle.asn1.x509.ExtendedKeyUsage eku = ex == null ? null : org.bouncycastle.asn1.x509.ExtendedKeyUsage.fromExtensions(ex);
                    if (eku == null || !eku.hasKeyPurposeId(org.bouncycastle.asn1.x509.KeyPurposeId.getInstance(new org.bouncycastle.asn1.ASN1ObjectIdentifier(OCSP_SIGNING)))) {
                        v.add("delegated responder certificate lacks id-kp-OCSPSigning");
                    }
                    if (ctx.params().getBool("requireNoCheck", true) && (ex == null || ex.getExtension(new org.bouncycastle.asn1.ASN1ObjectIdentifier(CertUtil.OCSP_NOCHECK)) == null)) {
                        v.add("delegated responder certificate lacks id-pkix-ocsp-nocheck");
                    }
                    Instant produced = gt(o.responseData().getProducedAt());
                    if (produced.isBefore(d.getStartDate().getDate().toInstant()) || produced.isAfter(d.getEndDate().getDate().toInstant())) {
                        v.add("delegated responder certificate is not valid at producedAt");
                    }
                    try {
                        signerKey = java.security.KeyFactory.getInstance(d.getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm().getId().equals("1.2.840.113549.1.1.1") ? "RSA" : "EC")
                                .generatePublic(new java.security.spec.X509EncodedKeySpec(d.getSubjectPublicKeyInfo().getEncoded()));
                    } catch (java.security.GeneralSecurityException | java.io.IOException e) {
                        return RuleResult.indeterminate("cannot decode delegated responder key");
                    }
                }
                if (ctx.phase() == Phase.POST_SIGN) {
                    Optional<Boolean> ok = Signatures.verify(o.signatureAlgorithm(), signerKey, o.tbsDer(), o.signatureValue());
                    if (ok.isEmpty()) {
                        return RuleResult.indeterminate("OCSP signature algorithm not supported for verification");
                    }
                    if (!ok.get()) {
                        v.add("OCSP response signature does not verify under the responder key");
                    }
                }
                return RuleResult.of(v);
            });

    static boolean matches(ResponderID rid, byte[] subjectDer, byte[] keyBits) {
        if (rid.getKeyHash() != null) {
            return Arrays.equals(rid.getKeyHash(), sha1(keyBits));
        }
        return rid.getName() != null && Arrays.equals(nixi.leafchecker.model.Der.encode(rid.getName()), subjectDer);
    }

    public static final Rule OCSP_CERTID = rule("LINK-OCSP-CERTID-MATCH", "CertID identifies the target certificate and its issuing CA")
            .types(ArtifactType.OCSP_RESPONSE).requires(ContextKey.ISSUER, ContextKey.TARGET_CERTIFICATE).sources(RFC6960)
            .tests(T + "ocspCertIdMatch", T + "ocspCertIdWrongSerial", T + "ocspMissingTargetIndeterminate").check(ctx -> {
                ParsedOcspResponse o = (ParsedOcspResponse) ctx.artifact();
                ParsedCertificate target = ctx.targetCertificate().orElseThrow();
                IssuerContext ca = issuer(ctx);
                List<String> v = new ArrayList<>();
                if (!Arrays.equals(target.issuerDer(), ca.certificate().subjectDer())) {
                    v.add("target certificate is not issued by the resolved CA");
                }
                for (ASN1Encodable e : o.responseData().getResponses()) {
                    CertID id = SingleResponse.getInstance(e).getCertID();
                    String certIdAlgorithm = id.getHashAlgorithm().getAlgorithm().getId();
                    String jca = switch (certIdAlgorithm) {
                        case "1.3.14.3.2.26" -> "SHA-1";
                        case "2.16.840.1.101.3.4.2.1" -> "SHA-256";
                        case "2.16.840.1.101.3.4.2.2" -> "SHA-384";
                        case "2.16.840.1.101.3.4.2.3" -> "SHA-512";
                        default -> null;
                    };
                    if (jca == null) {
                        v.add("CertID hash algorithm " + certIdAlgorithm + " not supported");
                        continue;
                    }
                    try {
                        byte[] nameHash = MessageDigest.getInstance(jca).digest(ca.certificate().subjectDer());
                        byte[] keyHash = MessageDigest.getInstance(jca).digest(ca.certificate().publicKeyInfo().getPublicKeyData().getBytes());
                        if (!MessageDigest.isEqual(nameHash, id.getIssuerNameHash().getOctets())) {
                            v.add("CertID issuerNameHash does not match the issuing CA");
                        }
                        if (!MessageDigest.isEqual(keyHash, id.getIssuerKeyHash().getOctets())) {
                            v.add("CertID issuerKeyHash does not match the issuing CA key");
                        }
                    } catch (java.security.NoSuchAlgorithmException ex) {
                        throw new IllegalStateException(ex);
                    }
                    if (!id.getSerialNumber().getValue().equals(target.serial())) {
                        v.add("CertID serialNumber " + id.getSerialNumber().getValue().toString(16) + " is not the target certificate serial");
                    }
                }
                return RuleResult.of(v);
            });

}
