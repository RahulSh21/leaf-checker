package nixi.leafchecker.rules.x509;

import nixi.leafchecker.model.ArtifactParseException;
import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Der;
import nixi.leafchecker.model.ParsedCertificate;
import nixi.leafchecker.model.Phase;
import nixi.leafchecker.model.RawExtension;
import nixi.leafchecker.model.Severity;
import nixi.leafchecker.model.X509Time;
import nixi.leafchecker.rules.EffectiveDateBasis;
import nixi.leafchecker.rules.Rule;
import nixi.leafchecker.rules.RuleContext;
import nixi.leafchecker.rules.RuleParams;
import nixi.leafchecker.rules.RuleResult;
import nixi.leafchecker.rules.SourceRef;
import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1IA5String;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1PrintableString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.ASN1UTF8String;
import org.bouncycastle.asn1.pkcs.RSAPublicKey;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.PolicyInformation;
import org.bouncycastle.asn1.x509.PolicyQualifierInfo;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ECParameters;

import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import static nixi.leafchecker.rules.SimpleRule.rule;
import static nixi.leafchecker.rules.SourceRef.br;
import static nixi.leafchecker.rules.SourceRef.rfc5280;

/** Java-native certificate / precertificate rules. Each rule is parameterised by its profile binding. */
public final class CertificateRules {
    private static final String T = "nixi.leafchecker.rules.CertificateRulesTest#";
    private static final HexFormat HEX = HexFormat.of();
    private static final SourceRef X690 = new SourceRef(SourceRef.X690, "02/2021", "10, 11", null, SourceRef.Verification.UNVERIFIED);
    private static final SourceRef RFC6962_31 = new SourceRef(SourceRef.RFC6962, "June 2013", "3.1, 3.3", null, SourceRef.Verification.UNVERIFIED);
    private static final SourceRef CHROME_CT = SourceRef.verified(SourceRef.CHROME_CT, SourceRef.CHROME_CT_REV, "Embedded SCTs", null);

    private CertificateRules() {}

    public static List<Rule> all() {
        return List.of(VERSION, EXT_DUPLICATE, EXT_DER_VALUES, EXT_CRITICAL_DEFAULT, EXT_UNKNOWN_CRITICAL, EXT_REQUIRED,
                EXT_FORBIDDEN, SERIAL_RFC5280, SERIAL_ENTROPY, VALIDITY_ORDER, VALIDITY_ENCODING, VALIDITY_MAX,
                NOTBEFORE_SKEW, UNIQUE_IDS, SIG_ALG_MATCH, SIG_ALG_ALLOWED, SPKI_ALLOWED, KU, EKU, BASIC_CONSTRAINTS,
                SKI, AKI, SAN_PRESENCE, SAN_TLS, SUBJECT_CN_IN_SAN, SUBJECT_ATTRIBUTES, SUBJECT_ENCODING, POLICIES,
                AIA, CDP, NAME_CONSTRAINTS, CT_POISON, CT_SCT_LIST, SMIME_MAILBOX, SMIME_KEY_USAGE, EXT_EMPTY_SEQUENCE, PROFILE_RETIRED);
    }

    // ------------------------------------------------------------------ structure & encoding

    public static final Rule VERSION = rule("X509-VERSION-V3", "Certificate version is v3")
            .sources(rfc5280("4.1.2.1"), br("7.1.2.7"))
            .tests(T + "versionV3").check(ctx -> ctx.cert().version() == 2 ? RuleResult.pass()
                    : RuleResult.fail("version is v" + (ctx.cert().version() + 1) + ", must be v3"));

    public static final Rule EXT_DUPLICATE = rule("X509-EXT-NO-DUPLICATES", "No extension appears more than once")
            .sources(rfc5280("4.2"))
            .tests(T + "duplicateExtension").check(ctx -> {
                Map<String, Integer> counts = new HashMap<>();
                ctx.cert().extensions().forEach(e -> counts.merge(e.oid(), 1, Integer::sum));
                return RuleResult.of(counts.entrySet().stream().filter(e -> e.getValue() > 1)
                        .map(e -> "extension " + e.getKey() + " appears " + e.getValue() + " times").sorted().toList());
            });

    public static final Rule EXT_DER_VALUES = rule("X509-EXT-VALUE-DER", "Every extnValue contains exactly one strict-DER value")
            .sources(rfc5280("4.1"), X690)
            .tests(T + "extensionValueNotDer").check(ctx -> {
                List<String> v = new ArrayList<>();
                for (RawExtension e : ctx.cert().extensions()) {
                    try {
                        Der.parseStrict(e.value());
                    } catch (ArtifactParseException ex) {
                        v.add("extension " + e.oid() + ": " + ex.getMessage());
                    }
                }
                return RuleResult.of(v);
            });

    public static final Rule EXT_CRITICAL_DEFAULT = rule("X509-EXT-CRITICAL-DEFAULT", "critical=FALSE is not explicitly encoded (DER DEFAULT)")
            .sources(X690, rfc5280("4.1"))
            .tests(T + "explicitCriticalFalse").check(ctx -> RuleResult.of(ctx.cert().extensions().stream()
                    .filter(RawExtension::criticalExplicitlyEncodedFalse)
                    .map(e -> "extension " + e.oid() + " encodes critical FALSE explicitly").toList()));

    private static final Set<String> KNOWN_CRITICAL = Set.of(CertUtil.KU, CertUtil.BC, CertUtil.SAN, CertUtil.NC, CertUtil.EKU,
            "2.5.29.36" /* policyConstraints */, "2.5.29.54" /* inhibitAnyPolicy */, "1.3.6.1.4.1.11129.2.4.3" /* CT poison */,
            CertUtil.CP);

    public static final Rule EXT_UNKNOWN_CRITICAL = rule("X509-EXT-UNKNOWN-CRITICAL", "No unrecognised critical extensions")
            .sources(rfc5280("4.2"))
            .tests(T + "unknownCriticalExtension").check(ctx -> {
                Set<String> allowed = new HashSet<>(KNOWN_CRITICAL);
                allowed.addAll(ctx.params().getList("additionalCriticalOids"));
                return RuleResult.of(ctx.cert().extensions().stream().filter(RawExtension::critical)
                        .filter(e -> !allowed.contains(e.oid()))
                        .map(e -> "critical extension " + e.oid() + " is not recognised by this profile").toList());
            });

    /** params: oids (list), criticalOids (list, must be critical), nonCriticalOids (list, must not be critical). */
    public static final Rule EXT_REQUIRED = rule("X509-EXT-REQUIRED", "Profile-required extensions are present with required criticality")
            .sources(rfc5280("4.2"), br("7.1.2.7.6, 7.1.2.8.2, 7.1.2.10"))
            .tests(T + "requiredExtension").check(ctx -> {
                ParsedCertificate c = ctx.cert();
                List<String> v = new ArrayList<>();
                for (String oid : ctx.params().getList("oids")) {
                    if (c.extension(oid).isEmpty()) {
                        v.add("required extension " + oid + " is absent");
                    }
                }
                for (String oid : ctx.params().getList("criticalOids")) {
                    c.extension(oid).filter(e -> !e.critical()).ifPresent(e -> v.add("extension " + oid + " MUST be critical"));
                }
                for (String oid : ctx.params().getList("nonCriticalOids")) {
                    c.extension(oid).filter(RawExtension::critical).ifPresent(e -> v.add("extension " + oid + " MUST NOT be critical"));
                }
                return RuleResult.of(v);
            });

    /** params: oids (list of forbidden), allowOnly (optional list: when present every other extension is forbidden). */
    public static final Rule EXT_FORBIDDEN = rule("X509-EXT-FORBIDDEN", "Profile-forbidden extensions are absent")
            .sources(br("7.1.2.7.6, 7.1.2.8.2"))
            .tests(T + "forbiddenExtension").check(ctx -> {
                List<String> v = new ArrayList<>();
                Set<String> forbidden = Set.copyOf(ctx.params().getList("oids"));
                List<String> only = ctx.params().getList("allowOnly");
                for (RawExtension e : ctx.cert().extensions()) {
                    if (forbidden.contains(e.oid())) {
                        v.add("extension " + e.oid() + " MUST NOT be present");
                    } else if (!only.isEmpty() && !only.contains(e.oid())) {
                        v.add("extension " + e.oid() + " is not permitted by this profile");
                    }
                }
                return RuleResult.of(v);
            });

    public static final Rule EXT_EMPTY_SEQUENCE = rule("X509-EXTENSIONS-NONEMPTY", "extensions field, when present, is non-empty")
            .sources(rfc5280("4.1"))
            .tests(T + "emptyExtensions").check(ctx -> ctx.cert().extensionsFieldPresent() && ctx.cert().extensions().isEmpty()
                    ? RuleResult.fail("extensions field present but empty (Extensions ::= SEQUENCE SIZE (1..MAX))") : RuleResult.pass());

    /** Binding is effective-dated by the overlay; when active, any artifact of the profile fails. params: reason. */
    public static final Rule PROFILE_RETIRED = rule("POLICY-PROFILE-RETIRED", "The certificate profile is no longer permitted by the governing source")
            .sources(br("7.1.2.4"))
            .tests(T + "profileRetired").check(ctx -> RuleResult.fail(ctx.params().getString("reason", "this certificate profile MUST NOT be used")));

    // ------------------------------------------------------------------ serial & validity

    public static final Rule SERIAL_RFC5280 = rule("X509-SERIAL-RFC5280", "Serial number is positive and at most 20 octets")
            .sources(rfc5280("4.1.2.2"), br("7.1.2.7"))
            .tests(T + "serialNumber").check(ctx -> {
                ParsedCertificate c = ctx.cert();
                List<String> v = new ArrayList<>();
                if (c.serial().signum() <= 0) {
                    v.add("serialNumber must be a positive integer");
                }
                if (c.serialContent().length > 20) {
                    v.add("serialNumber is " + c.serialContent().length + " octets; maximum is 20");
                }
                if (c.serial().bitLength() >= 160) {
                    v.add("serialNumber must be less than 2^159 (BR) / fit 20 octets");
                }
                return RuleResult.of(v);
            });

    public static final Rule SERIAL_ENTROPY = rule("BR-SERIAL-64BIT", "Serial number large enough to contain 64 bits of CSPRNG output")
            .sources(br("7.1.2.7"))
            .tests(T + "serialEntropy").check(ctx -> ctx.cert().serial().bitLength() < ctx.params().optLong("minBits").orElse(64L)
                    ? RuleResult.fail("serialNumber has only " + ctx.cert().serial().bitLength()
                    + " significant bits; it cannot contain 64 bits of CSPRNG output (CSPRNG use itself requires external evidence)")
                    : RuleResult.pass());

    public static final Rule VALIDITY_ORDER = rule("X509-VALIDITY-ORDER", "notBefore is not after notAfter")
            .sources(rfc5280("4.1.2.5"))
            .tests(T + "validityOrder").check(ctx -> ctx.cert().notBefore().instant().isAfter(ctx.cert().notAfter().instant())
                    ? RuleResult.fail("notBefore is after notAfter") : RuleResult.pass());

    private static final Pattern UTC = Pattern.compile("^\\d{12}Z$");
    private static final Pattern GEN = Pattern.compile("^\\d{14}Z$");

    public static final Rule VALIDITY_ENCODING = rule("X509-VALIDITY-ENCODING", "Validity times use UTCTime through 2049 and GeneralizedTime from 2050, with seconds and Z")
            .sources(rfc5280("4.1.2.5.1, 4.1.2.5.2"))
            .tests(T + "validityEncoding").check(ctx -> {
                List<String> v = new ArrayList<>();
                checkTime("notBefore", ctx.cert().notBefore(), v);
                checkTime("notAfter", ctx.cert().notAfter(), v);
                return RuleResult.of(v);
            });

    static void checkTime(String field, X509Time t, List<String> v) {
        int year = t.instant().atZone(java.time.ZoneOffset.UTC).getYear();
        if (year < 2050 && !t.utcTime()) {
            v.add(field + " before 2050 must be UTCTime");
        }
        if (year >= 2050 && t.utcTime()) {
            v.add(field + " in 2050 or later must be GeneralizedTime");
        }
        if (t.utcTime() && !UTC.matcher(t.text()).matches()) {
            v.add(field + " UTCTime must be YYMMDDHHMMSSZ");
        }
        if (!t.utcTime() && !GEN.matcher(t.text()).matches()) {
            v.add(field + " GeneralizedTime must be YYYYMMDDHHMMSSZ without fractional seconds");
        }
    }

    /** Validity Period per BR 1.6.1: notBefore..notAfter inclusive (+1 s). */
    public static Duration validityPeriod(ParsedCertificate c) {
        return Duration.between(c.notBefore().instant(), c.notAfter().instant()).plusSeconds(1);
    }

    /**
     * params: maxDays, maxSeconds or maxMonths (calendar months, UTC; e.g. CSBR 6.3.2 "135 months"). A day is 86,400
     * seconds; any excess counts as another day (BR 6.3.2).
     */
    public static final Rule VALIDITY_MAX = rule("VALIDITY-MAX", "Validity period does not exceed the profile maximum in effect")
            .sources(br("6.3.2"))
            .basis(EffectiveDateBasis.NOT_BEFORE)
            .tests(T + "validityMaximum", T + "validityMaximumEffectiveDateBoundary").check(ctx -> {
                long seconds = validityPeriod(ctx.cert()).getSeconds();
                RuleParams p = ctx.params();
                if (p.has("maxMonths")) {
                    Instant limit = ctx.cert().notBefore().instant().atZone(java.time.ZoneOffset.UTC).plusMonths(p.getLong("maxMonths")).toInstant();
                    return ctx.cert().notAfter().instant().isAfter(limit)
                            ? RuleResult.fail("notAfter " + ctx.cert().notAfter().instant() + " exceeds notBefore + " + p.getLong("maxMonths") + " months (" + limit + ")")
                            : RuleResult.pass();
                }
                long max = p.has("maxSeconds") ? p.getLong("maxSeconds") : p.getLong("maxDays") * 86_400L;
                if (seconds > max) {
                    return RuleResult.fail("validity period is " + seconds + " s (" + ((seconds + 86_399) / 86_400) + " days counting partial days); maximum is "
                            + max + " s" + (p.has("maxDays") ? " (" + p.getLong("maxDays") + " days)" : ""));
                }
                return RuleResult.pass();
            });

    /** params: maxBackdateSeconds, maxFutureSeconds. Compares notBefore to the trusted signing/issuance time. */
    public static final Rule NOTBEFORE_SKEW = rule("VALIDITY-NOTBEFORE-SIGNING-TIME", "notBefore is close to the trusted signing time")
            .sources(br("7.1.2.7 (notBefore within 48 hours), 7.1.2.8.1"))
            .tests(T + "notBeforeSkew").check(ctx -> {
                Instant nb = ctx.cert().notBefore().instant();
                Instant t = ctx.evaluationTime();
                long back = ctx.params().getLong("maxBackdateSeconds");
                long fwd = ctx.params().getLong("maxFutureSeconds");
                if (nb.isBefore(t.minusSeconds(back))) {
                    return RuleResult.fail("notBefore " + nb + " is more than " + back + " s before the trusted signing time " + t);
                }
                if (nb.isAfter(t.plusSeconds(fwd))) {
                    return RuleResult.fail("notBefore " + nb + " is more than " + fwd + " s after the trusted signing time " + t);
                }
                return RuleResult.pass();
            });

    public static final Rule UNIQUE_IDS = rule("X509-NO-UNIQUE-IDS", "issuerUniqueID and subjectUniqueID are absent")
            .sources(rfc5280("4.1.2.8"), br("7.1.2.7"))
            .tests(T + "uniqueIds").check(ctx -> ctx.cert().hasIssuerUniqueId() || ctx.cert().hasSubjectUniqueId()
                    ? RuleResult.fail("issuerUniqueID/subjectUniqueID MUST NOT be generated by conforming CAs") : RuleResult.pass());

    // ------------------------------------------------------------------ algorithms

    public static final Rule SIG_ALG_MATCH = rule("X509-SIGALG-MATCH", "signatureAlgorithm is byte-identical to tbsCertificate.signature")
            .sources(rfc5280("4.1.1.2"), br("7.1.2.7"))
            .phases(Phase.POST_SIGN)
            .tests(T + "signatureAlgorithmMismatch").check(ctx -> Arrays.equals(ctx.cert().tbsSignatureAlgorithmDer(), ctx.cert().outerSignatureAlgorithmDer())
                    ? RuleResult.pass() : RuleResult.fail("signatureAlgorithm differs from tbsCertificate.signature"));

    /** params: allowedDerHex (list of exact AlgorithmIdentifier DER encodings). */
    public static final Rule SIG_ALG_ALLOWED = rule("ALG-SIGNATURE-ALLOWED", "Signature AlgorithmIdentifier is an exact permitted encoding")
            .sources(br("7.1.3.2"))
            .tests(T + "signatureAlgorithmEncoding").check(ctx -> {
                String hex = HEX.formatHex(ctx.cert().tbsSignatureAlgorithmDer());
                return ctx.params().getList("allowedDerHex").contains(hex) ? RuleResult.pass()
                        : RuleResult.fail("signature AlgorithmIdentifier " + hex + " is not a permitted encoding");
            });

    /** params: allowedDerHex (SPKI AlgorithmIdentifier encodings), minRsaBits, requireRsaBitsMultipleOf8. */
    public static final Rule SPKI_ALLOWED = rule("ALG-SPKI-ALLOWED", "Public key algorithm, parameters and size are permitted and well-formed")
            .sources(br("6.1.5, 6.1.6, 7.1.3.1"), rfc5280("4.1.2.7"))
            .tests(T + "publicKeyRsaSize", T + "publicKeyEcParams").check(ctx -> {
                ParsedCertificate c = ctx.cert();
                List<String> v = new ArrayList<>();
                String algHex = HEX.formatHex(Der.encode(c.publicKeyInfo().getAlgorithm()));
                if (!ctx.params().getList("allowedDerHex").contains(algHex)) {
                    v.add("subjectPublicKeyInfo AlgorithmIdentifier " + algHex + " is not permitted");
                    return RuleResult.of(v);
                }
                byte[] keyBits = c.publicKeyInfo().getPublicKeyData().getBytes();
                switch (CertUtil.keyAlgorithm(c)) {
                    case "RSA" -> {
                        RSAPublicKey rsa = RSAPublicKey.getInstance(CertUtil.parse(keyBits));
                        int bits = rsa.getModulus().bitLength();
                        long min = ctx.params().optLong("minRsaBits").orElse(2048L);
                        if (bits < min) {
                            v.add("RSA modulus is " + bits + " bits; minimum " + min);
                        }
                        if (bits % 8 != 0) {
                            v.add("RSA modulus size " + bits + " is not divisible by 8");
                        }
                        BigInteger e = rsa.getPublicExponent();
                        if (!e.testBit(0) || e.compareTo(BigInteger.valueOf(3)) < 0) {
                            v.add("RSA public exponent must be odd and >= 3");
                        }
                        if (!rsa.getModulus().testBit(0)) {
                            v.add("RSA modulus is even");
                        }
                    }
                    case "EC" -> {
                        String curveOid = ASN1ObjectIdentifier.getInstance(c.publicKeyInfo().getAlgorithm().getParameters()).getId();
                        X9ECParameters params = ECNamedCurveTable.getByOID(new ASN1ObjectIdentifier(curveOid));
                        try {
                            params.getCurve().decodePoint(keyBits).normalize();
                        } catch (RuntimeException ex) {
                            v.add("EC public key is not a valid point on " + curveOid);
                        }
                    }
                    default -> { }
                }
                return RuleResult.of(v);
            });

    // ------------------------------------------------------------------ key usage / EKU / basic constraints

    /**
     * params: presence (MUST|MAY|MUST_NOT), critical (true|false|"any"), and per key type:
     * rsaPermitted/rsaRequired/rsaRequireOneOf, ecPermitted/ecRequired/ecRequireOneOf (bit names).
     */
    public static final Rule KU = rule("X509-KEY-USAGE", "keyUsage presence, criticality, encoding and bits match the profile")
            .sources(rfc5280("4.2.1.3"), br("7.1.2.7.11, 7.1.2.8.7, 7.1.2.10.7"))
            .tests(T + "keyUsage", T + "keyUsageEcEncipherment").check(ctx -> {
                ParsedCertificate c = ctx.cert();
                RuleParams p = ctx.params();
                Optional<RawExtension> ext = c.extension(CertUtil.KU);
                String presence = p.getString("presence", "MUST");
                if (ext.isEmpty()) {
                    return presence.equals("MUST") ? RuleResult.fail("keyUsage extension is absent") : RuleResult.pass();
                }
                if (presence.equals("MUST_NOT")) {
                    return RuleResult.fail("keyUsage extension MUST NOT be present");
                }
                List<String> v = new ArrayList<>();
                Object crit = p.values().get("critical");
                if (crit instanceof Boolean b && ext.get().critical() != b) {
                    v.add("keyUsage MUST" + (b ? "" : " NOT") + " be critical");
                }
                ASN1BitString bits = ASN1BitString.getInstance(CertUtil.parse(ext.get().value()));
                if (!CertUtil.namedBitStringMinimal(bits)) {
                    v.add("keyUsage BIT STRING is not minimally encoded (DER named bit list)");
                }
                List<String> set = CertUtil.keyUsageNames(bits);
                if (set.isEmpty()) {
                    v.add("keyUsage has no bits set");
                }
                String kt = CertUtil.keyAlgorithm(c).equals("RSA") ? "rsa" : "ec";
                List<String> permitted = p.getList(kt + "Permitted");
                for (String s : set) {
                    if (!permitted.contains(s)) {
                        v.add("keyUsage " + s + " is not permitted for " + kt.toUpperCase(Locale.ROOT) + " keys in this profile");
                    }
                }
                for (String r : p.getList(kt + "Required")) {
                    if (!set.contains(r)) {
                        v.add("keyUsage " + r + " is required");
                    }
                }
                List<String> oneOf = p.getList(kt + "RequireOneOf");
                if (!oneOf.isEmpty() && set.stream().noneMatch(oneOf::contains)) {
                    v.add("keyUsage must include at least one of " + oneOf);
                }
                return RuleResult.of(v);
            });

    /** params: presence, critical, required (list), permitted (list), forbidden (list), allowOthers (bool). */
    public static final Rule EKU = rule("X509-EXT-KEY-USAGE", "extKeyUsage presence and key purposes match the profile")
            .sources(rfc5280("4.2.1.12"), br("7.1.2.7.10"), SourceRef.verified(SourceRef.SBR, SourceRef.SBR_REV, "7.1.2.3(f)", null))
            .tests(T + "extendedKeyUsage").check(ctx -> {
                RuleParams p = ctx.params();
                Optional<RawExtension> ext = ctx.cert().extension(CertUtil.EKU);
                String presence = p.getString("presence", "MUST");
                if (ext.isEmpty()) {
                    return presence.equals("MUST") ? RuleResult.fail("extKeyUsage extension is absent") : RuleResult.pass();
                }
                if (presence.equals("MUST_NOT")) {
                    return RuleResult.fail("extKeyUsage MUST NOT be present");
                }
                List<String> v = new ArrayList<>();
                Object crit = p.values().get("critical");
                if (crit instanceof Boolean b && ext.get().critical() != b) {
                    v.add("extKeyUsage MUST" + (b ? "" : " NOT") + " be critical");
                }
                List<String> purposes = CertUtil.eku(ctx.cert()).orElseThrow();
                if (new HashSet<>(purposes).size() != purposes.size()) {
                    v.add("extKeyUsage contains duplicate key purposes");
                }
                for (String r : p.getList("required")) {
                    if (!purposes.contains(r)) {
                        v.add("key purpose " + r + " is required");
                    }
                }
                List<String> forbidden = p.getList("forbidden");
                List<String> permitted = p.getList("permitted");
                boolean allowOthers = p.getBool("allowOthers", false);
                for (String k : purposes) {
                    if (forbidden.contains(k)) {
                        v.add("key purpose " + k + " MUST NOT be present");
                    } else if (!allowOthers && !permitted.contains(k) && !p.getList("required").contains(k)) {
                        v.add("key purpose " + k + " is not permitted by this profile");
                    }
                }
                return RuleResult.of(v);
            });

    /** params: presence (MUST|MAY|MUST_NOT), ca (bool), critical (bool), pathLen ("absent"|number|"any"). */
    public static final Rule BASIC_CONSTRAINTS = rule("X509-BASIC-CONSTRAINTS", "basicConstraints matches the profile")
            .sources(rfc5280("4.2.1.9"), br("7.1.2.7.8, 7.1.2.10.4"))
            .tests(T + "basicConstraints").check(ctx -> {
                RuleParams p = ctx.params();
                Optional<RawExtension> ext = ctx.cert().extension(CertUtil.BC);
                String presence = p.getString("presence", "MAY");
                boolean wantCa = p.getBool("ca", false);
                if (ext.isEmpty()) {
                    return presence.equals("MUST") ? RuleResult.fail("basicConstraints extension is absent") : RuleResult.pass();
                }
                if (presence.equals("MUST_NOT")) {
                    return RuleResult.fail("basicConstraints MUST NOT be present");
                }
                List<String> v = new ArrayList<>();
                BasicConstraints bc = BasicConstraints.getInstance(CertUtil.parse(ext.get().value()));
                if (bc.isCA() != wantCa) {
                    v.add("basicConstraints cA MUST be " + wantCa);
                }
                Object crit = p.values().get("critical");
                if (crit instanceof Boolean b && ext.get().critical() != b) {
                    v.add("basicConstraints MUST" + (b ? "" : " NOT") + " be critical");
                }
                String pl = p.getString("pathLen", "any");
                BigInteger actual = bc.getPathLenConstraint();
                if (!bc.isCA() && actual != null) {
                    v.add("pathLenConstraint MUST NOT be present when cA is FALSE");
                } else if (pl.equals("absent") && actual != null) {
                    v.add("pathLenConstraint MUST NOT be present in this profile");
                } else if (!pl.equals("any") && !pl.equals("absent") && (actual == null || actual.intValue() != Integer.parseInt(pl))) {
                    v.add("pathLenConstraint MUST be " + pl);
                }
                return RuleResult.of(v);
            });

    /** params: presence (MUST|SHOULD|MAY|NOT_RECOMMENDED|MUST_NOT), requireMethod1 (bool). */
    public static final Rule SKI = rule("X509-SUBJECT-KEY-ID", "subjectKeyIdentifier presence and value")
            .sources(rfc5280("4.2.1.2"), br("7.1.2.11.4, 7.1.2.10"))
            .tests(T + "subjectKeyIdentifier").check(ctx -> {
                Optional<RawExtension> ext = ctx.cert().extension(CertUtil.SKI);
                String presence = ctx.params().getString("presence", "MAY");
                if (ext.isEmpty()) {
                    return presence.equals("MUST") ? RuleResult.fail("subjectKeyIdentifier is absent") : RuleResult.pass();
                }
                List<String> v = new ArrayList<>();
                if (presence.equals("MUST_NOT")) {
                    v.add("subjectKeyIdentifier MUST NOT be present");
                }
                if (ext.get().critical()) {
                    v.add("subjectKeyIdentifier MUST NOT be critical");
                }
                byte[] ski = CertUtil.ski(ctx.cert()).orElseThrow();
                if (ski.length == 0) {
                    v.add("subjectKeyIdentifier is empty");
                }
                if (ctx.params().getBool("requireMethod1", false) && !Arrays.equals(ski, CertUtil.keyIdMethod1(ctx.cert()))) {
                    v.add("subjectKeyIdentifier is not the RFC 5280 method (1) SHA-1 key identifier required by this profile");
                }
                return RuleResult.of(v);
            });

    /** params: presence (MUST|MAY), allowSelfSignedAbsent (bool). keyIdentifier MUST be present, issuer/serial MUST NOT. */
    public static final Rule AKI = rule("X509-AUTHORITY-KEY-ID", "authorityKeyIdentifier presence and form")
            .sources(rfc5280("4.2.1.1"), br("7.1.2.11.1"))
            .tests(T + "authorityKeyIdentifier").check(ctx -> {
                ParsedCertificate c = ctx.cert();
                Optional<RawExtension> ext = c.extension(CertUtil.AKI);
                if (ext.isEmpty()) {
                    boolean exempt = ctx.params().getBool("allowSelfSignedAbsent", false) && CertUtil.isSelfIssued(c);
                    return exempt || ctx.params().getString("presence", "MUST").equals("MAY") ? RuleResult.pass()
                            : RuleResult.fail("authorityKeyIdentifier is absent");
                }
                List<String> v = new ArrayList<>();
                if (ext.get().critical()) {
                    v.add("authorityKeyIdentifier MUST NOT be critical");
                }
                AuthorityKeyIdentifier aki = CertUtil.aki(c).orElseThrow();
                if (aki.getKeyIdentifierObject() == null) {
                    v.add("authorityKeyIdentifier keyIdentifier MUST be present");
                }
                if (aki.getAuthorityCertIssuer() != null || aki.getAuthorityCertSerialNumber() != null) {
                    v.add("authorityKeyIdentifier authorityCertIssuer/authorityCertSerialNumber MUST NOT be present");
                }
                return RuleResult.of(v);
            });

    // ------------------------------------------------------------------ names

    /** params: presence (MUST|MAY|MUST_NOT). Critical iff subject is empty (RFC 5280 4.2.1.6). */
    public static final Rule SAN_PRESENCE = rule("X509-SAN-PRESENCE", "subjectAltName presence and criticality")
            .sources(rfc5280("4.2.1.6"), br("7.1.2.7.12"))
            .tests(T + "sanPresence").check(ctx -> {
                ParsedCertificate c = ctx.cert();
                Optional<RawExtension> ext = c.extension(CertUtil.SAN);
                String presence = ctx.params().getString("presence", "MUST");
                if (ext.isEmpty()) {
                    if (presence.equals("MUST") || c.subjectIsEmpty()) {
                        return RuleResult.fail("subjectAltName is absent" + (c.subjectIsEmpty() ? " and subject is empty" : ""));
                    }
                    return RuleResult.pass();
                }
                if (presence.equals("MUST_NOT")) {
                    return RuleResult.fail("subjectAltName MUST NOT be present");
                }
                List<String> v = new ArrayList<>();
                if (c.subjectIsEmpty() && !ext.get().critical()) {
                    v.add("subjectAltName MUST be critical when subject is empty");
                }
                if (!c.subjectIsEmpty() && ext.get().critical()) {
                    v.add("subjectAltName MUST NOT be critical when subject is non-empty");
                }
                if (CertUtil.san(c).orElseThrow().length == 0) {
                    v.add("subjectAltName contains no GeneralNames");
                }
                return RuleResult.of(v);
            });

    /** params: allowWildcard (bool), wildcardOnionOnly (bool: EVG 7.1.2.1), allowIp (bool). TLS server identities only. */
    public static final Rule SAN_TLS = rule("TLS-SAN-IDENTITIES", "SAN contains only valid public dNSName/iPAddress identities")
            .sources(br("7.1.2.7.12, 3.2.2.6 (wildcard), 7.1.4.2"), rfc5280("4.2.1.6 (+RFC 8399/9549 IDN)"))
            .scope("tls-server")
            .tests(T + "tlsSanIdentities", T + "tlsSanWildcardAndIdn", T + "tlsSanReservedIp").check(ctx -> {
                Optional<GeneralName[]> san = CertUtil.san(ctx.cert());
                if (san.isEmpty()) {
                    return RuleResult.notApplicable("no subjectAltName (reported by X509-SAN-PRESENCE)");
                }
                List<String> v = new ArrayList<>();
                int identities = 0;
                Set<String> seen = new HashSet<>();
                for (GeneralName gn : san.get()) {
                    switch (gn.getTagNo()) {
                        case GeneralName.dNSName -> {
                            identities++;
                            String d = ASN1IA5String.getInstance(gn.getName()).getString();
                            if (!seen.add("dns:" + d.toLowerCase(Locale.ROOT))) {
                                v.add("duplicate dNSName " + d);
                            }
                            boolean onionOnly = ctx.params().getBool("wildcardOnionOnly", false);
                            if (onionOnly && d.startsWith("*.") && !d.toLowerCase(Locale.ROOT).endsWith(".onion")) {
                                v.add("wildcard dNSName " + d + " is not permitted (only for Onion Domain Names)");
                            }
                            v.addAll(NameChecks.dnsNameProblems(d, ctx.params().getBool("allowWildcard", true) || onionOnly));
                        }
                        case GeneralName.iPAddress -> {
                            identities++;
                            if (!ctx.params().getBool("allowIp", true)) {
                                v.add("iPAddress SAN not permitted by this profile");
                            }
                            byte[] a = ASN1OctetString.getInstance(gn.getName()).getOctets();
                            if (a.length != 4 && a.length != 16) {
                                v.add("iPAddress SAN has length " + a.length + " (must be 4 or 16)");
                            } else if (NameChecks.isReservedIp(a)) {
                                v.add("iPAddress SAN is a Reserved IP Address: " + ipString(a));
                            }
                        }
                        default -> v.add("GeneralName type [" + gn.getTagNo() + "] is not permitted in a TLS server certificate SAN");
                    }
                }
                if (identities == 0) {
                    v.add("subjectAltName contains no dNSName or iPAddress");
                }
                return RuleResult.of(v);
            });

    static String ipString(byte[] a) {
        try {
            return InetAddress.getByAddress(a).getHostAddress();
        } catch (java.net.UnknownHostException e) {
            return HEX.formatHex(a);
        }
    }

    /** CN, if present, must be exactly one value and equal one SAN dNSName/iPAddress (BR 7.1.4.3). */
    public static final Rule SUBJECT_CN_IN_SAN = rule("TLS-SUBJECT-CN-FROM-SAN", "commonName, if present, is one of the SAN values")
            .sources(br("7.1.2.7.2, 7.1.4.3"))
            .scope("tls-server")
            .tests(T + "commonNameNotInSan").check(ctx -> {
                ParsedCertificate c = ctx.cert();
                RDN[] cns = c.subject().getRDNs(org.bouncycastle.asn1.x500.style.BCStyle.CN);
                if (cns.length == 0) {
                    return RuleResult.pass();
                }
                if (cns.length > 1) {
                    return RuleResult.fail("subject contains more than one commonName");
                }
                String cn = ASN1String.class.cast(cns[0].getFirst().getValue()).getString();
                Set<String> values = new HashSet<>();
                for (GeneralName gn : CertUtil.san(c).orElse(new GeneralName[0])) {
                    if (gn.getTagNo() == GeneralName.dNSName) {
                        values.add(ASN1IA5String.getInstance(gn.getName()).getString().toLowerCase(Locale.ROOT));
                    } else if (gn.getTagNo() == GeneralName.iPAddress) {
                        values.add(ipString(ASN1OctetString.getInstance(gn.getName()).getOctets()));
                    }
                }
                return values.contains(cn.toLowerCase(Locale.ROOT)) ? RuleResult.pass()
                        : RuleResult.fail("commonName '" + cn + "' is not one of the subjectAltName values");
            });

    /** params: allowed (list of attribute OIDs), required (list), singleValued (bool, default true). */
    public static final Rule SUBJECT_ATTRIBUTES = rule("SUBJECT-ATTRIBUTES", "Subject contains only profile-permitted attributes")
            .sources(br("7.1.2.7.2-7.1.2.7.4, 7.1.2.10.2"), SourceRef.verified(SourceRef.SBR, SourceRef.SBR_REV, "7.1.4.2", null))
            .tests(T + "subjectAttributes").check(ctx -> {
                List<String> allowed = ctx.params().getList("allowed");
                List<String> required = ctx.params().getList("required");
                List<String> v = new ArrayList<>();
                Map<String, Integer> counts = new HashMap<>();
                for (RDN rdn : ctx.cert().subject().getRDNs()) {
                    if (rdn.isMultiValued() && ctx.params().getBool("singleValued", true)) {
                        v.add("multi-valued RDNs are not permitted");
                    }
                    for (AttributeTypeAndValue atv : rdn.getTypesAndValues()) {
                        String oid = atv.getType().getId();
                        counts.merge(oid, 1, Integer::sum);
                        if (!allowed.isEmpty() && !allowed.contains(oid)) {
                            v.add("subject attribute " + oid + " is not permitted by this profile");
                        }
                    }
                }
                for (String r : required) {
                    if (!counts.containsKey(r)) {
                        v.add("subject attribute " + r + " is required");
                    }
                }
                for (String once : ctx.params().getList("atMostOnce")) {
                    if (counts.getOrDefault(once, 0) > 1) {
                        v.add("subject attribute " + once + " appears more than once");
                    }
                }
                return RuleResult.of(v);
            });

    public static final Rule SUBJECT_ENCODING = rule("SUBJECT-ENCODING", "Subject attribute values are non-empty and correctly typed")
            .sources(rfc5280("4.1.2.4, Appendix A"), br("7.1.4.2"))
            .tests(T + "subjectEncoding").check(ctx -> {
                List<String> v = new ArrayList<>();
                for (RDN rdn : ctx.cert().subject().getRDNs()) {
                    for (AttributeTypeAndValue atv : rdn.getTypesAndValues()) {
                        String oid = atv.getType().getId();
                        ASN1Encodable val = atv.getValue();
                        if (!(val instanceof ASN1String s)) {
                            v.add("attribute " + oid + " value is not a string type");
                            continue;
                        }
                        String str = s.getString();
                        if (str.isBlank()) {
                            v.add("attribute " + oid + " is empty or whitespace-only");
                        }
                        if (!str.equals(str.strip())) {
                            v.add("attribute " + oid + " has leading or trailing whitespace");
                        }
                        switch (oid) {
                            case "2.5.4.6" -> { // countryName
                                if (!(val instanceof ASN1PrintableString) || !str.matches("[A-Z]{2}")) {
                                    v.add("countryName must be a two-letter upper-case PrintableString");
                                }
                            }
                            case "2.5.4.5", "1.2.840.113549.1.9.1" -> { // serialNumber, emailAddress
                                if (oid.equals("2.5.4.5") && !(val instanceof ASN1PrintableString)) {
                                    v.add("serialNumber must be a PrintableString");
                                }
                            }
                            default -> {
                                if (!(val instanceof ASN1UTF8String) && !(val instanceof ASN1PrintableString)) {
                                    v.add("attribute " + oid + " must be UTF8String or PrintableString");
                                }
                            }
                        }
                    }
                }
                return RuleResult.of(v);
            });

    // ------------------------------------------------------------------ policies / AIA / CDP / NC

    /**
     * params: presence, requiredOneOf (exactly one of these reserved OIDs must appear), required (all must appear),
     * allowedOther (list; "*" permits any documented OID), forbidAnyPolicy (bool), allowedQualifiers (list).
     */
    public static final Rule POLICIES = rule("X509-CERTIFICATE-POLICIES", "certificatePolicies asserts the profile's policy identifiers")
            .sources(rfc5280("4.2.1.4"), br("7.1.2.7.9, 7.1.6.1"))
            .tests(T + "certificatePolicies").check(ctx -> {
                RuleParams p = ctx.params();
                Optional<RawExtension> ext = ctx.cert().extension(CertUtil.CP);
                if (ext.isEmpty()) {
                    return p.getString("presence", "MUST").equals("MUST") ? RuleResult.fail("certificatePolicies is absent") : RuleResult.pass();
                }
                List<String> v = new ArrayList<>();
                CertificatePolicies cp = CertUtil.policies(ctx.cert()).orElseThrow();
                List<String> oids = Arrays.stream(cp.getPolicyInformation()).map(pi -> pi.getPolicyIdentifier().getId()).toList();
                if (new HashSet<>(oids).size() != oids.size()) {
                    v.add("certificatePolicies repeats a policy identifier");
                }
                List<String> oneOf = p.getList("requiredOneOf");
                if (!oneOf.isEmpty()) {
                    long n = oids.stream().filter(oneOf::contains).count();
                    if (n != 1) {
                        v.add("exactly one of " + oneOf + " must be asserted; found " + n);
                    }
                }
                for (String r : p.getList("required")) {
                    if (!oids.contains(r)) {
                        v.add("policy " + r + " must be asserted");
                    }
                }
                if (p.getBool("forbidAnyPolicy", true) && oids.contains(CertUtil.ANY_POLICY)) {
                    v.add("anyPolicy MUST NOT be asserted");
                }
                List<String> other = p.getList("allowedOther");
                if (!other.contains("*")) {
                    for (String o : oids) {
                        if (!oneOf.contains(o) && !p.getList("required").contains(o) && !other.contains(o)
                                && !(o.equals(CertUtil.ANY_POLICY) && !p.getBool("forbidAnyPolicy", true))) {
                            v.add("policy " + o + " is not permitted by this profile");
                        }
                    }
                }
                List<String> quals = p.getList("allowedQualifiers");
                for (PolicyInformation pi : cp.getPolicyInformation()) {
                    if (pi.getPolicyQualifiers() == null) {
                        continue;
                    }
                    for (ASN1Encodable q : pi.getPolicyQualifiers()) {
                        PolicyQualifierInfo pqi = PolicyQualifierInfo.getInstance(q);
                        String qid = pqi.getPolicyQualifierId().getId();
                        if (!quals.contains(qid)) {
                            v.add("policy qualifier " + qid + " is not permitted");
                        }
                    }
                }
                return RuleResult.of(v);
            });

    /**
     * params: presence (MUST|SHOULD|MAY|MUST_NOT), requireOcsp (bool), requireCaIssuers (bool), httpOnly (bool),
     * uriPolicy (ALL_HTTP default | ONE_HTTP: at least one http:// URI per access method, others allowed — SBR Legacy).
     */
    public static final Rule AIA = rule("X509-AIA", "authorityInformationAccess uses only permitted methods and HTTP URIs")
            .sources(rfc5280("4.2.2.1"), br("7.1.2.7.7, 7.1.2.10.3"))
            .tests(T + "authorityInformationAccess").check(ctx -> {
                RuleParams p = ctx.params();
                Optional<RawExtension> ext = ctx.cert().extension(CertUtil.AIA);
                String presence = p.getString("presence", "MAY");
                if (ext.isEmpty()) {
                    return presence.equals("MUST") || p.getBool("requireOcsp", false) || p.getBool("requireCaIssuers", false)
                            ? RuleResult.fail("authorityInformationAccess is absent") : RuleResult.pass();
                }
                List<String> v = new ArrayList<>();
                if (presence.equals("MUST_NOT")) {
                    v.add("authorityInformationAccess MUST NOT be present");
                }
                if (ext.get().critical()) {
                    v.add("authorityInformationAccess MUST NOT be critical");
                }
                AccessDescription[] ads = CertUtil.aia(ctx.cert()).orElseThrow().getAccessDescriptions();
                boolean oneHttp = p.getString("uriPolicy", "ALL_HTTP").equals("ONE_HTTP");
                Map<String, Boolean> httpSeen = new HashMap<>();
                boolean ocsp = false;
                boolean ca = false;
                Set<String> seen = new HashSet<>();
                for (AccessDescription ad : ads) {
                    String m = ad.getAccessMethod().getId();
                    if (m.equals("1.3.6.1.5.5.7.48.1")) {
                        ocsp = true;
                    } else if (m.equals("1.3.6.1.5.5.7.48.2")) {
                        ca = true;
                    } else {
                        v.add("accessMethod " + m + " is not permitted");
                    }
                    GeneralName loc = ad.getAccessLocation();
                    if (loc.getTagNo() != GeneralName.uniformResourceIdentifier) {
                        v.add("accessLocation must be a uniformResourceIdentifier");
                        continue;
                    }
                    String uri = ASN1IA5String.getInstance(loc.getName()).getString();
                    if (!seen.add(m + " " + uri)) {
                        v.add("duplicate accessLocation " + uri);
                    }
                    httpSeen.merge(m, uri.startsWith("http://"), Boolean::logicalOr);
                    if (!oneHttp && p.getBool("httpOnly", true) && !uri.startsWith("http://")) {
                        v.add("accessLocation " + uri + " must be an http:// URL");
                    }
                }
                if (oneHttp) {
                    httpSeen.forEach((m, any) -> {
                        if (!any) {
                            v.add("accessMethod " + m + " has no http:// accessLocation");
                        }
                    });
                }
                if (p.getBool("requireOcsp", false) && !ocsp) {
                    v.add("id-ad-ocsp accessMethod is required");
                }
                if (p.getBool("requireCaIssuers", false) && !ca) {
                    v.add("id-ad-caIssuers accessMethod is required");
                }
                return RuleResult.of(v);
            });

    /**
     * params: presence (MUST|MAY|MUST_NOT|BR_SUBSCRIBER). BR_SUBSCRIBER = MUST unless the certificate has an OCSP AIA
     * pointer or is short-lived (shortLivedMaxSeconds). uriPolicy: ALL_HTTP (default) | ONE_HTTP (SBR Legacy).
     */
    public static final Rule CDP = rule("X509-CRL-DISTRIBUTION-POINTS", "cRLDistributionPoints presence and form")
            .sources(rfc5280("4.2.1.13"), br("7.1.2.11.2"))
            .tests(T + "crlDistributionPoints").check(ctx -> {
                ParsedCertificate c = ctx.cert();
                RuleParams p = ctx.params();
                Optional<RawExtension> ext = c.extension(CertUtil.CDP);
                String presence = p.getString("presence", "MAY");
                boolean must = presence.equals("MUST");
                if (presence.equals("BR_SUBSCRIBER")) {
                    boolean shortLived = validityPeriod(c).getSeconds() <= p.getLong("shortLivedMaxSeconds");
                    must = !shortLived && !CertUtil.hasOcspAia(c);
                }
                if (ext.isEmpty()) {
                    return must ? RuleResult.fail("cRLDistributionPoints is required (no OCSP AIA pointer and not short-lived)") : RuleResult.pass();
                }
                List<String> v = new ArrayList<>();
                if (presence.equals("MUST_NOT")) {
                    v.add("cRLDistributionPoints MUST NOT be present");
                }
                if (ext.get().critical()) {
                    v.add("cRLDistributionPoints MUST NOT be critical");
                }
                CRLDistPoint cdp = CertUtil.cdp(c).orElseThrow();
                if (cdp.getDistributionPoints().length == 0) {
                    v.add("cRLDistributionPoints has no DistributionPoint");
                }
                boolean oneHttpCdp = p.getString("uriPolicy", "ALL_HTTP").equals("ONE_HTTP");
                boolean anyHttp = false;
                for (DistributionPoint dp : cdp.getDistributionPoints()) {
                    if (dp.getReasons() != null || dp.getCRLIssuer() != null) {
                        v.add("DistributionPoint reasons/cRLIssuer MUST NOT be present");
                    }
                    DistributionPointName n = dp.getDistributionPoint();
                    if (n == null || n.getType() != DistributionPointName.FULL_NAME) {
                        v.add("DistributionPoint must contain a fullName");
                        continue;
                    }
                    for (GeneralName gn : GeneralNames.getInstance(n.getName()).getNames()) {
                        boolean http = gn.getTagNo() == GeneralName.uniformResourceIdentifier
                                && ASN1IA5String.getInstance(gn.getName()).getString().startsWith("http://");
                        anyHttp |= http;
                        if (!http && !oneHttpCdp) {
                            v.add("DistributionPoint fullName entries must be http:// URIs");
                        }
                    }
                }
                if (oneHttpCdp && !anyHttp) {
                    v.add("cRLDistributionPoints contains no http:// URI");
                }
                return RuleResult.of(v);
            });

    /** params: presence (MAY|MUST_NOT|MUST), critical (bool). */
    public static final Rule NAME_CONSTRAINTS = rule("X509-NAME-CONSTRAINTS", "nameConstraints presence and form")
            .sources(rfc5280("4.2.1.10"), br("7.1.2.7.6, 7.1.2.10.8"))
            .tests(T + "nameConstraints").check(ctx -> {
                Optional<RawExtension> ext = ctx.cert().extension(CertUtil.NC);
                String presence = ctx.params().getString("presence", "MAY");
                if (ext.isEmpty()) {
                    return presence.equals("MUST") ? RuleResult.fail("nameConstraints is required") : RuleResult.pass();
                }
                List<String> v = new ArrayList<>();
                if (presence.equals("MUST_NOT")) {
                    v.add("nameConstraints MUST NOT be present in this profile");
                }
                if (ctx.params().getBool("critical", false) && !ext.get().critical()) {
                    v.add("nameConstraints SHOULD/MUST be critical per profile");
                }
                org.bouncycastle.asn1.x509.NameConstraints nc = org.bouncycastle.asn1.x509.NameConstraints.getInstance(CertUtil.parse(ext.get().value()));
                if (nc.getPermittedSubtrees() == null && nc.getExcludedSubtrees() == null) {
                    v.add("nameConstraints has neither permittedSubtrees nor excludedSubtrees");
                }
                return RuleResult.of(v);
            });

    // ------------------------------------------------------------------ certificate transparency

    public static final Rule CT_POISON = rule("CT-PRECERT-POISON", "Precertificate poison is critical with an ASN.1 NULL value")
            .sources(RFC6962_31)
            .types(ArtifactType.PRECERTIFICATE)
            .tests(T + "precertPoison").check(ctx -> {
                RawExtension e = ctx.cert().extension(ParsedCertificate.OID_CT_POISON).orElseThrow();
                List<String> v = new ArrayList<>();
                if (!e.critical()) {
                    v.add("CT poison extension MUST be critical");
                }
                if (!Arrays.equals(e.value(), new byte[]{0x05, 0x00})) {
                    v.add("CT poison extnValue MUST be ASN.1 NULL");
                }
                if (ctx.cert().extension(ParsedCertificate.OID_CT_SCT_LIST).isPresent()) {
                    v.add("precertificate MUST NOT contain an SCT list");
                }
                return RuleResult.of(v);
            });

    /**
     * params: required (bool), minSctsShortLived, minSctsLongLived, shortLivedMaxDays. Checks the embedded SCT list
     * structure and count. Log identity/state and SCT signatures need the trusted log list (external evidence).
     */
    public static final Rule CT_SCT_LIST = rule("CT-EMBEDDED-SCTS", "Final certificate embeds a well-formed SCT list with enough SCTs")
            .sources(RFC6962_31, CHROME_CT, br("7.1.2.11.3"))
            .types(ArtifactType.CERTIFICATE)
            .tests(T + "embeddedScts").check(ctx -> {
                ParsedCertificate c = ctx.cert();
                Optional<RawExtension> ext = c.extension(ParsedCertificate.OID_CT_SCT_LIST);
                boolean required = ctx.params().getBool("required", false);
                if (ext.isEmpty()) {
                    return required ? RuleResult.fail("embedded SCT list is required by the configured CT policy") : RuleResult.pass();
                }
                List<String> v = new ArrayList<>();
                if (ext.get().critical()) {
                    v.add("SCT list extension MUST NOT be critical");
                }
                List<byte[]> logIds;
                try {
                    logIds = parseSctLogIds(ASN1OctetString.getInstance(CertUtil.parse(ext.get().value())).getOctets());
                } catch (RuntimeException ex) {
                    return RuleResult.fail("SCT list is malformed: " + ex.getMessage());
                }
                long distinct = logIds.stream().map(HEX::formatHex).distinct().count();
                long days = (validityPeriod(c).getSeconds() + 86_399) / 86_400;
                long need = days <= ctx.params().optLong("shortLivedMaxDays").orElse(180L)
                        ? ctx.params().optLong("minSctsShortLived").orElse(2L) : ctx.params().optLong("minSctsLongLived").orElse(3L);
                if (distinct < need) {
                    v.add("embedded SCTs from " + distinct + " distinct logs; configured CT policy requires " + need + " for a " + days + "-day certificate");
                }
                return RuleResult.of(v);
            });

    /** Parses a TLS-encoded SignedCertificateTimestampList (RFC 6962 3.3) and returns the log IDs. */
    public static List<byte[]> parseSctLogIds(byte[] tls) {
        ByteBuffer b = ByteBuffer.wrap(tls);
        int total = b.getShort() & 0xffff;
        if (total != b.remaining()) {
            throw new IllegalArgumentException("SCT list length mismatch");
        }
        if (total == 0) {
            throw new IllegalArgumentException("empty SCT list");
        }
        List<byte[]> ids = new ArrayList<>();
        while (b.hasRemaining()) {
            int len = b.getShort() & 0xffff;
            if (len == 0 || len > b.remaining()) {
                throw new IllegalArgumentException("SCT length invalid");
            }
            ByteBuffer s = b.slice(b.position(), len);
            b.position(b.position() + len);
            int version = s.get() & 0xff;
            if (version != 0) {
                throw new IllegalArgumentException("unsupported SCT version " + version);
            }
            byte[] id = new byte[32];
            s.get(id);
            s.getLong(); // timestamp
            int extLen = s.getShort() & 0xffff;
            s.position(s.position() + extLen);
            s.get(); // hash
            s.get(); // signature algorithm
            int sigLen = s.getShort() & 0xffff;
            if (sigLen != s.remaining()) {
                throw new IllegalArgumentException("SCT signature length mismatch");
            }
            ids.add(id);
        }
        return ids;
    }

    // ------------------------------------------------------------------ S/MIME

    /**
     * SBR 7.1.2.3(e). params: generation (STRICT|MULTIPURPOSE|LEGACY), usage (ANY|SIGNING|KEY_MANAGEMENT|DUAL).
     * keyUsage SHALL be present; the set bits must match a signing-only, key-management-only or dual-use pattern.
     */
    public static final Rule SMIME_KEY_USAGE = rule("SMIME-KEY-USAGE", "S/MIME keyUsage matches a signing, key-management or dual-use pattern for the generation")
            .sources(SourceRef.verified(SourceRef.SBR, SourceRef.SBR_REV, "7.1.2.3(e)", null)).scope("smime")
            .tests(T + "smimeKeyUsage").check(ctx -> {
                Optional<List<String>> ku = CertUtil.keyUsage(ctx.cert());
                if (ku.isEmpty()) {
                    return RuleResult.fail("keyUsage SHALL be present");
                }
                Set<String> set = new HashSet<>(ku.get());
                String gen = ctx.params().getString("generation", "STRICT");
                String usage = ctx.params().getString("usage", "ANY");
                String alg = CertUtil.keyAlgorithm(ctx.cert());
                List<String> matched = new ArrayList<>();
                if (matches(set, Set.of("digitalSignature"), Set.of("nonRepudiation"))) {
                    matched.add("SIGNING");
                }
                if (alg.equals("RSA")) {
                    Set<String> kmOpt = gen.equals("STRICT") ? Set.of() : Set.of("dataEncipherment");
                    Set<String> dualOpt = gen.equals("STRICT") ? Set.of("nonRepudiation") : Set.of("nonRepudiation", "dataEncipherment");
                    if (matches(set, Set.of("keyEncipherment"), kmOpt)) {
                        matched.add("KEY_MANAGEMENT");
                    }
                    if (matches(set, Set.of("digitalSignature", "keyEncipherment"), dualOpt)) {
                        matched.add("DUAL");
                    }
                } else if (alg.equals("EC")) {
                    boolean eoDo = set.contains("encipherOnly") && set.contains("decipherOnly");
                    if (!eoDo && matches(set, Set.of("keyAgreement"), Set.of("encipherOnly", "decipherOnly"))) {
                        matched.add("KEY_MANAGEMENT");
                    }
                    if (!eoDo && matches(set, Set.of("digitalSignature", "keyAgreement"), Set.of("nonRepudiation", "encipherOnly", "decipherOnly"))) {
                        matched.add("DUAL");
                    }
                }
                if (matched.isEmpty()) {
                    return RuleResult.fail("keyUsage " + ku.get() + " matches no permitted " + gen + " pattern for " + alg + " keys");
                }
                if (!usage.equals("ANY") && !matched.contains(usage)) {
                    return RuleResult.fail("keyUsage " + ku.get() + " is " + matched + " but this profile requires " + usage);
                }
                return RuleResult.pass();
            });

    static boolean matches(Set<String> set, Set<String> required, Set<String> optional) {
        if (!set.containsAll(required)) {
            return false;
        }
        for (String s : set) {
            if (!required.contains(s) && !optional.contains(s)) {
                return false;
            }
        }
        return true;
    }

    /**
     * params: requireMailbox (bool), allowOtherNameTypes (bool: Legacy/Multipurpose may carry other otherName types).
     * rfc822Name must be ASCII; SmtpUTF8Mailbox (RFC 9598) for non-ASCII local parts. Only rfc822Name, otherName and
     * directoryName GeneralNames are permitted (SBR 7.1.4.2.1).
     */
    public static final Rule SMIME_MAILBOX = rule("SMIME-MAILBOX-IDENTITIES", "S/MIME mailbox identities are well-formed (incl. internationalised addresses)")
            .sources(SourceRef.verified(SourceRef.SBR, SourceRef.SBR_REV, "7.1.2.3(h), 7.1.4.2.1", null),
                    new SourceRef("RFC 9598", "May 2024", "3", null, SourceRef.Verification.UNVERIFIED), rfc5280("4.2.1.6"))
            .scope("smime")
            .tests(T + "smimeMailbox").check(ctx -> {
                Optional<GeneralName[]> san = CertUtil.san(ctx.cert());
                List<String> v = new ArrayList<>();
                int mailboxes = 0;
                for (GeneralName gn : san.orElse(new GeneralName[0])) {
                    if (gn.getTagNo() == GeneralName.rfc822Name) {
                        mailboxes++;
                        v.addAll(NameChecks.asciiMailboxProblems(ASN1IA5String.getInstance(gn.getName()).getString()));
                    } else if (gn.getTagNo() == GeneralName.otherName) {
                        ASN1Sequence on = ASN1Sequence.getInstance(gn.getName());
                        if (CertUtil.oid(on.getObjectAt(0)).equals(CertUtil.SMTP_UTF8_MAILBOX)) {
                            mailboxes++;
                            ASN1Primitive inner = ASN1TaggedObject.getInstance(on.getObjectAt(1)).getExplicitBaseObject().toASN1Primitive();
                            if (!(inner instanceof ASN1UTF8String u)) {
                                v.add("SmtpUTF8Mailbox must be a UTF8String");
                            } else {
                                v.addAll(NameChecks.smtpUtf8MailboxProblems(u.getString()));
                            }
                        } else if (!ctx.params().getBool("allowOtherNameTypes", false)) {
                            v.add("otherName of type " + CertUtil.oid(on.getObjectAt(0)) + " is not permitted in this generation");
                        }
                    } else if (gn.getTagNo() != GeneralName.directoryName) {
                        v.add("GeneralName type [" + gn.getTagNo() + "] is not permitted in an S/MIME subjectAltName");
                    }
                }
                if (ctx.params().getBool("requireMailbox", true) && mailboxes == 0) {
                    v.add("no rfc822Name or SmtpUTF8Mailbox in subjectAltName");
                }
                return RuleResult.of(v);
            });

}
