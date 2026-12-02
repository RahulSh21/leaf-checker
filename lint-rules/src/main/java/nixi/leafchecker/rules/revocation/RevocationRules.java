package nixi.leafchecker.rules.revocation;

import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.ParsedCrl;
import nixi.leafchecker.model.ParsedOcspResponse;
import nixi.leafchecker.model.Phase;
import nixi.leafchecker.model.RawExtension;
import nixi.leafchecker.model.X509Time;
import nixi.leafchecker.model.Der;
import nixi.leafchecker.rules.EffectiveDateBasis;
import nixi.leafchecker.rules.Rule;
import nixi.leafchecker.rules.RuleResult;
import nixi.leafchecker.rules.SourceRef;
import nixi.leafchecker.rules.ContextKey;
import nixi.leafchecker.rules.x509.CertUtil;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ocsp.ResponseData;
import org.bouncycastle.asn1.ocsp.SingleResponse;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.IssuingDistributionPoint;

import java.math.BigInteger;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static nixi.leafchecker.rules.SimpleRule.rule;
import static nixi.leafchecker.rules.SourceRef.br;
import static nixi.leafchecker.rules.SourceRef.rfc5280;

/** Java-native CRL and OCSP response rules (artifact bytes only; linking rules live in lint-linking). */
public final class RevocationRules {
    private static final String T = "nixi.leafchecker.rules.RevocationRulesTest#";
    private static final SourceRef RFC6960 = new SourceRef(SourceRef.RFC6960, "June 2013", "4.2", null, SourceRef.Verification.UNVERIFIED);
    public static final String CRL_NUMBER = "2.5.29.20", DELTA = "2.5.29.27", IDP = "2.5.29.28", REASON = "2.5.29.21";

    private RevocationRules() {}

    public static List<Rule> all() {
        return List.of(CRL_VERSION, CRL_SIGALG_MATCH, CRL_SIGALG_ALLOWED, CRL_TIME_ENCODING, CRL_UPDATE_INTERVAL, CRL_FRESHNESS,
                CRL_NUMBER_RULE, CRL_AKI, CRL_EXTENSIONS, CRL_ENTRY_REASONS, CRL_ENTRY_UNIQUE, CRL_ENTRY_DATE, CRL_SCOPE,
                OCSP_STATUS, OCSP_SIGALG_ALLOWED, OCSP_VALIDITY_INTERVAL, OCSP_FRESHNESS, OCSP_SINGLE_RESPONSES);
    }

    static ParsedCrl crl(nixi.leafchecker.rules.RuleContext ctx) {
        return (ParsedCrl) ctx.artifact();
    }

    // ------------------------------------------------------------------ CRL

    public static final Rule CRL_VERSION = rule("CRL-VERSION-V2", "CRL is X.509 v2").types(ArtifactType.CRL)
            .sources(rfc5280("5.1.2.1"), br("7.2.1"))
            .tests(T + "crlVersion").check(ctx -> Integer.valueOf(1).equals(crl(ctx).version()) ? RuleResult.pass()
                    : RuleResult.fail("CRL version MUST be v2(1)"));

    public static final Rule CRL_SIGALG_MATCH = rule("CRL-SIGALG-MATCH", "signatureAlgorithm is byte-identical to tbsCertList.signature")
            .types(ArtifactType.CRL).phases(Phase.POST_SIGN).sources(rfc5280("5.1.1.2"), br("7.2"))
            .tests(T + "crlSigAlgMismatch").check(ctx -> java.util.Arrays.equals(crl(ctx).tbsSignatureAlgorithmDer(), crl(ctx).outerSignatureAlgorithmDer())
                    ? RuleResult.pass() : RuleResult.fail("CRL signatureAlgorithm differs from tbsCertList.signature"));

    public static final Rule CRL_SIGALG_ALLOWED = rule("CRL-SIGNATURE-ALG-ALLOWED", "CRL signature AlgorithmIdentifier is an exact permitted encoding")
            .types(ArtifactType.CRL).sources(br("7.1.3.2"))
            .tests(T + "crlSigAlgAllowed").check(ctx -> {
                String hex = HexFormat.of().formatHex(crl(ctx).tbsSignatureAlgorithmDer());
                return ctx.params().getList("allowedDerHex").contains(hex) ? RuleResult.pass()
                        : RuleResult.fail("CRL signature AlgorithmIdentifier " + hex + " is not permitted");
            });

    public static final Rule CRL_TIME_ENCODING = rule("CRL-TIME-ENCODING", "CRL times use UTCTime through 2049 / GeneralizedTime from 2050")
            .types(ArtifactType.CRL).sources(rfc5280("5.1.2.4, 5.1.2.5, 5.1.2.6"))
            .tests(T + "crlTimeEncoding").check(ctx -> {
                List<String> v = new ArrayList<>();
                ParsedCrl c = crl(ctx);
                time("thisUpdate", c.thisUpdate(), v);
                if (c.nextUpdate() != null) {
                    time("nextUpdate", c.nextUpdate(), v);
                }
                for (ParsedCrl.Entry e : c.entries()) {
                    time("revocationDate", e.revocationDate(), v);
                }
                return RuleResult.of(v.stream().distinct().toList());
            });

    static void time(String f, X509Time t, List<String> v) {
        int y = t.instant().atZone(java.time.ZoneOffset.UTC).getYear();
        if ((y < 2050) != t.utcTime()) {
            v.add(f + " uses the wrong ASN.1 time type for year " + y);
        }
        if (t.utcTime() ? !t.text().matches("\\d{12}Z") : !t.text().matches("\\d{14}Z")) {
            v.add(f + " is not in Zulu form with seconds and no fraction");
        }
    }

    /** params: maxIntervalSeconds. nextUpdate MUST be present. */
    public static final Rule CRL_UPDATE_INTERVAL = rule("CRL-NEXTUPDATE-INTERVAL", "nextUpdate is present and within the maximum interval after thisUpdate")
            .types(ArtifactType.CRL).basis(EffectiveDateBasis.THIS_UPDATE).sources(rfc5280("5.1.2.5"), br("4.9.7, 7.2"))
            .tests(T + "crlNextUpdateInterval").check(ctx -> {
                ParsedCrl c = crl(ctx);
                if (c.nextUpdate() == null) {
                    return RuleResult.fail("nextUpdate MUST be present");
                }
                long secs = Duration.between(c.thisUpdate().instant(), c.nextUpdate().instant()).getSeconds();
                long max = ctx.params().getLong("maxIntervalSeconds");
                if (secs < 0) {
                    return RuleResult.fail("nextUpdate precedes thisUpdate");
                }
                return secs > max ? RuleResult.fail("nextUpdate is " + secs + " s after thisUpdate; maximum " + max + " s") : RuleResult.pass();
            });

    /**
     * params: maxFutureSkewSeconds, maxAgeSeconds. Freshness at the trusted time: thisUpdate not in the future,
     * not older than maxAgeSeconds, and the CRL has not expired.
     */
    public static final Rule CRL_FRESHNESS = rule("CRL-FRESHNESS", "CRL is current at the trusted evaluation time")
            .types(ArtifactType.CRL).sources(rfc5280("5.1.2.4, 5.1.2.5"), br("4.9.7"))
            .tests(T + "crlFreshness").check(ctx -> {
                ParsedCrl c = crl(ctx);
                Instant now = ctx.evaluationTime();
                List<String> v = new ArrayList<>();
                if (c.thisUpdate().instant().isAfter(now.plusSeconds(ctx.params().getLong("maxFutureSkewSeconds")))) {
                    v.add("thisUpdate " + c.thisUpdate().instant() + " is in the future relative to trusted time " + now);
                }
                if (c.thisUpdate().instant().isBefore(now.minusSeconds(ctx.params().getLong("maxAgeSeconds")))) {
                    v.add("thisUpdate " + c.thisUpdate().instant() + " is older than " + ctx.params().getLong("maxAgeSeconds") + " s (stale CRL)");
                }
                if (c.nextUpdate() != null && !c.nextUpdate().instant().isAfter(now)) {
                    v.add("CRL expired: nextUpdate " + c.nextUpdate().instant() + " is not after trusted time " + now);
                }
                return RuleResult.of(v);
            });

    /** params: requirePrevious (bool). */
    public static final Rule CRL_NUMBER_RULE = rule("CRL-NUMBER", "cRLNumber present, non-critical, in range and strictly increasing")
            .types(ArtifactType.CRL).optionally(ContextKey.PREVIOUS_CRL_NUMBER).sources(rfc5280("5.2.3"), br("7.2.2"))
            .tests(T + "crlNumber", T + "crlNumberMonotonic").check(ctx -> {
                ParsedCrl c = crl(ctx);
                Optional<RawExtension> ext = c.extension(CRL_NUMBER);
                if (ext.isEmpty()) {
                    return RuleResult.fail("cRLNumber extension MUST be present");
                }
                List<String> v = new ArrayList<>();
                if (ext.get().critical()) {
                    v.add("cRLNumber MUST NOT be critical");
                }
                BigInteger n = CertUtil.decode(ext.get().value(), ASN1Integer::getInstance).getValue();
                if (n.signum() < 0 || n.bitLength() > 159) {
                    v.add("cRLNumber must be >= 0 and < 2^159");
                }
                Optional<BigInteger> prev = ctx.previousCrlNumber();
                if (prev.isPresent() && n.compareTo(prev.get()) <= 0) {
                    v.add("cRLNumber " + n + " is not greater than the previous CRL number " + prev.get());
                }
                if (prev.isEmpty() && ctx.params().getBool("requirePrevious", false)) {
                    return v.isEmpty() ? RuleResult.indeterminate("previous CRL number not supplied; monotonicity cannot be verified")
                            : RuleResult.fail(v);
                }
                return RuleResult.of(v);
            });

    public static final Rule CRL_AKI = rule("CRL-AUTHORITY-KEY-ID", "CRL authorityKeyIdentifier present with keyIdentifier only")
            .types(ArtifactType.CRL).sources(rfc5280("5.2.1"), br("7.2.2, 7.1.2.11.1"))
            .tests(T + "crlAki").check(ctx -> {
                Optional<RawExtension> ext = crl(ctx).extension(CertUtil.AKI);
                if (ext.isEmpty()) {
                    return RuleResult.fail("authorityKeyIdentifier MUST be present in CRLs");
                }
                AuthorityKeyIdentifier aki = CertUtil.decode(ext.get().value(), AuthorityKeyIdentifier::getInstance);
                List<String> v = new ArrayList<>();
                if (aki.getKeyIdentifierObject() == null) {
                    v.add("authorityKeyIdentifier keyIdentifier MUST be present");
                }
                if (aki.getAuthorityCertIssuer() != null || aki.getAuthorityCertSerialNumber() != null) {
                    v.add("authorityCertIssuer/authorityCertSerialNumber MUST NOT be present");
                }
                if (ext.get().critical()) {
                    v.add("authorityKeyIdentifier MUST NOT be critical");
                }
                return RuleResult.of(v);
            });

    /** params: allowed (list of CRL extension OIDs). No duplicates; delta/indirect CRLs not permitted unless allowed. */
    public static final Rule CRL_EXTENSIONS = rule("CRL-EXTENSIONS", "CRL extensions are unique, DER and permitted")
            .types(ArtifactType.CRL).sources(rfc5280("5.2"), br("7.2, 7.2.2"))
            .tests(T + "crlExtensions").check(ctx -> {
                ParsedCrl c = crl(ctx);
                List<String> v = new ArrayList<>();
                Set<String> seen = new HashSet<>();
                List<String> allowed = ctx.params().getList("allowed");
                for (RawExtension e : c.extensions()) {
                    if (!seen.add(e.oid())) {
                        v.add("CRL extension " + e.oid() + " is duplicated");
                    }
                    if (!allowed.contains(e.oid())) {
                        v.add("CRL extension " + e.oid() + " is not permitted by this profile");
                    }
                    if (e.criticalExplicitlyEncodedFalse()) {
                        v.add("CRL extension " + e.oid() + " encodes critical FALSE explicitly");
                    }
                    try {
                        Der.parseStrict(e.value());
                    } catch (nixi.leafchecker.model.ArtifactParseException ex) {
                        v.add("CRL extension " + e.oid() + ": " + ex.getMessage());
                    }
                }
                return RuleResult.of(v);
            });

    /** params: allowedReasons (list of ints). reasonCode non-critical; unspecified(0) is represented by omission. */
    public static final Rule CRL_ENTRY_REASONS = rule("CRL-ENTRY-REASON", "CRL entry reasonCode values are permitted")
            .types(ArtifactType.CRL).sources(rfc5280("5.3.1"), br("7.2.2 (CRLReasons)"))
            .tests(T + "crlEntryReason").check(ctx -> {
                List<String> allowed = ctx.params().getList("allowedReasons");
                List<String> v = new ArrayList<>();
                for (ParsedCrl.Entry e : crl(ctx).entries()) {
                    Map<String, Integer> counts = new HashMap<>();
                    for (RawExtension x : e.extensions()) {
                        counts.merge(x.oid(), 1, Integer::sum);
                        if (x.oid().equals(REASON)) {
                            int r = CertUtil.decode(x.value(), ASN1Enumerated::getInstance).intValueExact();
                            if (x.critical()) {
                                v.add("serial " + e.serial().toString(16) + ": reasonCode MUST NOT be critical");
                            }
                            if (!allowed.contains(Integer.toString(r))) {
                                v.add("serial " + e.serial().toString(16) + ": reasonCode " + r + " is not permitted");
                            }
                        }
                    }
                    counts.forEach((k, n) -> {
                        if (n > 1) {
                            v.add("serial " + e.serial().toString(16) + ": entry extension " + k + " duplicated");
                        }
                    });
                }
                return RuleResult.of(v);
            });

    public static final Rule CRL_ENTRY_UNIQUE = rule("CRL-ENTRY-UNIQUE-SERIAL", "Each serial number appears at most once and is positive")
            .types(ArtifactType.CRL).sources(rfc5280("5.1.2.6"))
            .tests(T + "crlDuplicateSerial").check(ctx -> {
                Set<BigInteger> seen = new HashSet<>();
                List<String> v = new ArrayList<>();
                for (ParsedCrl.Entry e : crl(ctx).entries()) {
                    if (!seen.add(e.serial())) {
                        v.add("serial " + e.serial().toString(16) + " is listed more than once");
                    }
                    if (e.serial().signum() <= 0) {
                        v.add("serial " + e.serial().toString(16) + " is not positive");
                    }
                }
                return RuleResult.of(v);
            });

    public static final Rule CRL_ENTRY_DATE = rule("CRL-ENTRY-REVOCATION-DATE", "No revocationDate is later than the CRL thisUpdate")
            .types(ArtifactType.CRL).sources(rfc5280("5.1.2.4, 5.1.2.6"))
            .tests(T + "crlRevocationAfterThisUpdate").check(ctx -> RuleResult.of(crl(ctx).entries().stream()
                    .filter(e -> e.revocationDate().instant().isAfter(crl(ctx).thisUpdate().instant()))
                    .map(e -> "serial " + e.serial().toString(16) + " revocationDate " + e.revocationDate().instant() + " is after thisUpdate").toList()));

    /**
     * params: scope (FULL|PARTITIONED|CA_ONLY|USER_ONLY), expectedUris (list, for PARTITIONED).
     * Validates the IssuingDistributionPoint against the declared scope (BR 7.2.2.1).
     */
    public static final Rule CRL_SCOPE = rule("CRL-SCOPE-IDP", "IssuingDistributionPoint matches the declared CRL scope")
            .types(ArtifactType.CRL).sources(rfc5280("5.2.5"), br("7.2, 7.2.2.1"))
            .tests(T + "crlScope").check(ctx -> {
                ParsedCrl c = crl(ctx);
                String scope = ctx.params().getString("scope", "FULL");
                Optional<RawExtension> ext = c.extension(IDP);
                List<String> v = new ArrayList<>();
                if (c.extension(DELTA).isPresent()) {
                    v.add("delta CRLs are not permitted for this profile");
                }
                if (ext.isEmpty()) {
                    if (!scope.equals("FULL")) {
                        v.add("scope " + scope + " requires an IssuingDistributionPoint extension");
                    }
                    return RuleResult.of(v);
                }
                if (!ext.get().critical()) {
                    v.add("IssuingDistributionPoint MUST be critical");
                }
                IssuingDistributionPoint idp = CertUtil.decode(ext.get().value(), IssuingDistributionPoint::getInstance);
                if (idp.isIndirectCRL()) {
                    v.add("indirect CRLs are not permitted");
                }
                if (idp.onlyContainsAttributeCerts()) {
                    v.add("onlyContainsAttributeCerts MUST NOT be asserted");
                }
                if (idp.onlyContainsUserCerts() && idp.onlyContainsCACerts()) {
                    v.add("onlyContainsUserCerts and onlyContainsCACerts MUST NOT both be asserted");
                }
                if (idp.getOnlySomeReasons() != null) {
                    v.add("onlySomeReasons is not permitted by this profile");
                }
                switch (scope) {
                    case "FULL" -> {
                        if (idp.onlyContainsUserCerts() || idp.onlyContainsCACerts() || idp.getDistributionPoint() != null) {
                            v.add("declared FULL scope but IDP restricts scope");
                        }
                    }
                    case "CA_ONLY" -> {
                        if (!idp.onlyContainsCACerts()) {
                            v.add("declared CA_ONLY scope but onlyContainsCACerts is not asserted");
                        }
                    }
                    case "USER_ONLY" -> {
                        if (!idp.onlyContainsUserCerts()) {
                            v.add("declared USER_ONLY scope but onlyContainsUserCerts is not asserted");
                        }
                    }
                    case "PARTITIONED" -> {
                        DistributionPointName dpn = idp.getDistributionPoint();
                        if (dpn == null || dpn.getType() != DistributionPointName.FULL_NAME) {
                            v.add("partitioned CRL IDP MUST contain distributionPoint fullName");
                        } else {
                            List<String> uris = new ArrayList<>();
                            for (GeneralName gn : GeneralNames.getInstance(dpn.getName()).getNames()) {
                                if (gn.getTagNo() != GeneralName.uniformResourceIdentifier) {
                                    v.add("IDP fullName contains a non-URI GeneralName");
                                } else {
                                    uris.add(org.bouncycastle.asn1.ASN1IA5String.getInstance(gn.getName()).getString());
                                }
                            }
                            List<String> expected = ctx.params().getList("expectedUris");
                            if (!expected.isEmpty() && uris.stream().noneMatch(expected::contains)) {
                                v.add("IDP fullName " + uris + " does not include the expected partition URI " + expected);
                            }
                        }
                    }
                    default -> v.add("unknown declared scope " + scope);
                }
                return RuleResult.of(v);
            });

    // ------------------------------------------------------------------ OCSP

    static ParsedOcspResponse ocsp(nixi.leafchecker.rules.RuleContext ctx) {
        return (ParsedOcspResponse) ctx.artifact();
    }

    public static final Rule OCSP_STATUS = rule("OCSP-RESPONSE-STATUS", "OCSP response is successful, id-pkix-ocsp-basic, v1")
            .types(ArtifactType.OCSP_RESPONSE).sources(RFC6960)
            .tests(T + "ocspStatus").check(ctx -> {
                ParsedOcspResponse o = ocsp(ctx);
                List<String> v = new ArrayList<>();
                if (o.responseStatus() != 0) {
                    v.add("responseStatus is " + o.responseStatus() + " (not successful)");
                } else if (!ParsedOcspResponse.OID_BASIC.equals(o.responseType())) {
                    v.add("responseType " + o.responseType() + " is not id-pkix-ocsp-basic");
                } else if (o.responseData().getVersion().getValue().intValue() != 0) {
                    v.add("ResponseData version MUST be v1");
                }
                return RuleResult.of(v);
            });

    public static final Rule OCSP_SIGALG_ALLOWED = rule("OCSP-SIGNATURE-ALG-ALLOWED", "BasicOCSPResponse signatureAlgorithm is an exact permitted encoding")
            .types(ArtifactType.OCSP_RESPONSE).phases(Phase.POST_SIGN).sources(br("7.1.3.2"))
            .tests(T + "ocspSigAlg").check(ctx -> {
                ParsedOcspResponse o = ocsp(ctx);
                if (o.signatureAlgorithm() == null) {
                    return RuleResult.notApplicable("no BasicOCSPResponse");
                }
                String hex = HexFormat.of().formatHex(Der.encode(o.signatureAlgorithm()));
                return ctx.params().getList("allowedDerHex").contains(hex) ? RuleResult.pass()
                        : RuleResult.fail("OCSP signatureAlgorithm " + hex + " is not permitted");
            });

    static List<SingleResponse> singles(ParsedOcspResponse o) {
        List<SingleResponse> out = new ArrayList<>();
        if (o.responseData() != null) {
            for (ASN1Encodable e : o.responseData().getResponses()) {
                out.add(SingleResponse.getInstance(e));
            }
        }
        return out;
    }

    static Instant gt(ASN1GeneralizedTime t) {
        try {
            return t.getDate().toInstant();
        } catch (ParseException e) {
            throw new IllegalArgumentException("bad GeneralizedTime", e);
        }
    }

    /** params: minSeconds, maxSeconds. Interval = nextUpdate - thisUpdate, inclusive (+1 s) per BR 4.9.9. */
    public static final Rule OCSP_VALIDITY_INTERVAL = rule("OCSP-VALIDITY-INTERVAL", "Each SingleResponse has nextUpdate and an interval within bounds")
            .types(ArtifactType.OCSP_RESPONSE).basis(EffectiveDateBasis.PRODUCED_AT).sources(RFC6960, br("4.9.9, 4.9.10"))
            .tests(T + "ocspValidityInterval").check(ctx -> {
                List<String> v = new ArrayList<>();
                for (SingleResponse sr : singles(ocsp(ctx))) {
                    if (sr.getNextUpdate() == null) {
                        v.add("SingleResponse lacks nextUpdate");
                        continue;
                    }
                    long secs = Duration.between(gt(sr.getThisUpdate()), gt(sr.getNextUpdate())).getSeconds() + 1;
                    long min = ctx.params().getLong("minSeconds");
                    long max = ctx.params().getLong("maxSeconds");
                    if (secs < min || secs > max) {
                        v.add("validity interval " + secs + " s is outside [" + min + ", " + max + "]");
                    }
                }
                return RuleResult.of(v);
            });

    /** params: maxFutureSkewSeconds, maxAgeSeconds. */
    public static final Rule OCSP_FRESHNESS = rule("OCSP-FRESHNESS", "producedAt/thisUpdate not in the future, response not stale or expired")
            .types(ArtifactType.OCSP_RESPONSE).sources(RFC6960, br("4.9.9"))
            .tests(T + "ocspFreshness").check(ctx -> {
                ParsedOcspResponse o = ocsp(ctx);
                Instant now = ctx.evaluationTime();
                long skew = ctx.params().getLong("maxFutureSkewSeconds");
                List<String> v = new ArrayList<>();
                ResponseData rd = o.responseData();
                if (rd == null) {
                    return RuleResult.notApplicable("no ResponseData");
                }
                if (gt(rd.getProducedAt()).isAfter(now.plusSeconds(skew))) {
                    v.add("producedAt is in the future relative to trusted time " + now);
                }
                for (SingleResponse sr : singles(o)) {
                    Instant tu = gt(sr.getThisUpdate());
                    if (tu.isAfter(now.plusSeconds(skew))) {
                        v.add("thisUpdate " + tu + " is in the future");
                    }
                    if (tu.isBefore(now.minusSeconds(ctx.params().getLong("maxAgeSeconds")))) {
                        v.add("thisUpdate " + tu + " is older than " + ctx.params().getLong("maxAgeSeconds") + " s (stale)");
                    }
                    if (sr.getNextUpdate() != null && !gt(sr.getNextUpdate()).isAfter(now)) {
                        v.add("response expired: nextUpdate " + gt(sr.getNextUpdate()) + " is not after " + now);
                    }
                }
                return RuleResult.of(v);
            });

    /** params: maxResponses. singleExtensions MUST NOT contain reasonCode (BR 7.3.2). */
    public static final Rule OCSP_SINGLE_RESPONSES = rule("OCSP-SINGLE-RESPONSES", "SingleResponses are within count limits and carry no reasonCode extension")
            .types(ArtifactType.OCSP_RESPONSE).sources(RFC6960, br("7.3, 7.3.2"))
            .tests(T + "ocspSingleResponses").check(ctx -> {
                List<SingleResponse> s = singles(ocsp(ctx));
                List<String> v = new ArrayList<>();
                if (s.isEmpty()) {
                    v.add("no SingleResponse present");
                }
                if (s.size() > ctx.params().optLong("maxResponses").orElse(1L)) {
                    v.add(s.size() + " SingleResponses exceed the profile maximum");
                }
                for (SingleResponse sr : s) {
                    if (sr.getSingleExtensions() != null && sr.getSingleExtensions().getExtension(Extension.reasonCode) != null) {
                        v.add("singleExtensions MUST NOT contain reasonCode");
                    }
                }
                return RuleResult.of(v);
            });

}
