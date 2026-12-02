package nixi.leafchecker.linking;

import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.ParsedCertificate;
import nixi.leafchecker.model.RawExtension;
import nixi.leafchecker.rules.ContextKey;
import nixi.leafchecker.rules.CtLogList;
import nixi.leafchecker.rules.IssuerContext;
import nixi.leafchecker.rules.Rule;
import nixi.leafchecker.rules.RuleResult;
import nixi.leafchecker.rules.SourceRef;
import nixi.leafchecker.rules.x509.CertUtil;
import nixi.leafchecker.rules.x509.CertificateRules;
import nixi.leafchecker.rules.x509.Sct;
import org.bouncycastle.asn1.ASN1OctetString;

import java.security.MessageDigest;
import java.security.Signature;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static nixi.leafchecker.rules.SimpleRule.rule;
import static nixi.leafchecker.rules.SourceRef.br;

/** Certificate Transparency: SCT signature verification against the pinned log list and the configured CT policy. */
public final class CtRules {
    private static final String T = "nixi.leafchecker.linking.CtRulesTest#";
    private static final SourceRef RFC6962 = new SourceRef(SourceRef.RFC6962, "June 2013", "3.2, 3.3", null, SourceRef.Verification.UNVERIFIED);
    private static final SourceRef CHROME = SourceRef.verified(SourceRef.CHROME_CT, SourceRef.CHROME_CT_REV, "Embedded SCTs", null);

    private CtRules() {}

    public static List<Rule> all() {
        return List.of(SCT_VERIFIED, PRECERT_SIGNING_CA_PROHIBITED);
    }

    static byte[] derOf(org.bouncycastle.asn1.ASN1Encodable e) {
        return nixi.leafchecker.model.Der.encode(e);
    }

    static byte[] sha256(byte[] b) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(b);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * params: minSctsShortLived, minSctsLongLived, shortLivedMaxDays, minOperators, countableStates (list),
     * currentStates (list: at least one SCT must come from a log in one of these states), maxFutureSkewSeconds.
     * Every SCT from a known log must verify; SCTs from unknown logs or outside a log's temporal interval do not count.
     */
    public static final Rule SCT_VERIFIED = rule("CT-SCT-VERIFIED", "Embedded SCTs verify against the pinned CT log list and satisfy the CT policy")
            .types(ArtifactType.CERTIFICATE).requires(ContextKey.ISSUER, ContextKey.CT_LOG_LIST).sources(RFC6962, CHROME, br("7.1.2.11.3"))
            .tests(T + "validSctsSatisfyPolicy", T + "forgedSctFails", T + "unknownLogsDoNotCount", T + "operatorDiversity", T + "sctAfterPrecertSigningCa")
            .check(ctx -> {
                ParsedCertificate c = ctx.cert();
                Optional<RawExtension> ext = c.extension(ParsedCertificate.OID_CT_SCT_LIST);
                if (ext.isEmpty()) {
                    return RuleResult.fail("no embedded SCT list");
                }
                List<Sct> scts;
                try {
                    scts = Sct.parseList(CertUtil.decode(ext.get().value(), ASN1OctetString::getInstance).getOctets());
                } catch (RuntimeException e) {
                    return RuleResult.fail("SCT list is malformed: " + e.getMessage());
                }
                CtLogList logs = ctx.ctLogList().orElseThrow();
                IssuerContext issuer = ctx.issuer().orElseThrow();
                byte[] issuerKeyHash = sha256(derOf(issuer.certificate().publicKeyInfo()));
                byte[] tbsForLog = TbsCompare.withoutExtensions(c.tbsDer(), Set.of(ParsedCertificate.OID_CT_SCT_LIST));
                Instant now = ctx.evaluationTime();
                long skew = ctx.params().optLong("maxFutureSkewSeconds").orElse(300L);
                List<String> countable = ctx.params().getList("countableStates").isEmpty()
                        ? List.of("qualified", "usable", "readonly", "retired") : ctx.params().getList("countableStates");
                List<String> current = ctx.params().getList("currentStates").isEmpty()
                        ? List.of("qualified", "usable", "readonly") : ctx.params().getList("currentStates");
                List<String> v = new ArrayList<>();
                List<String> notes = new ArrayList<>();
                Set<String> distinctLogs = new HashSet<>();
                Set<String> operators = new HashSet<>();
                boolean anyCurrent = false;
                for (Sct s : scts) {
                    Optional<CtLogList.Log> log = logs.find(s.logId());
                    String id = java.util.HexFormat.of().formatHex(s.logId()).substring(0, 16);
                    if (log.isEmpty()) {
                        notes.add("SCT from log " + id + "… is not in the pinned log list (not counted)");
                        continue;
                    }
                    CtLogList.Log l = log.get();
                    Instant ts = Instant.ofEpochMilli(s.timestamp());
                    if (ts.isAfter(now.plusSeconds(skew))) {
                        v.add("SCT from " + l.description() + " has a future timestamp " + ts);
                        continue;
                    }
                    if (s.hashAlgorithm() != 4 || (s.signatureAlgorithm() != 3 && s.signatureAlgorithm() != 1)) {
                        v.add("SCT from " + l.description() + " uses unsupported algorithms " + s.hashAlgorithm() + "/" + s.signatureAlgorithm());
                        continue;
                    }
                    try {
                        Signature sig = Signature.getInstance(s.signatureAlgorithm() == 3 ? "SHA256withECDSA" : "SHA256withRSA");
                        sig.initVerify(l.key());
                        sig.update(Sct.precertSignedData(s.timestamp(), issuerKeyHash, tbsForLog, s.extensions()));
                        if (!sig.verify(s.signature())) {
                            v.add("SCT signature from " + l.description() + " does not verify for this certificate");
                            continue;
                        }
                    } catch (java.security.GeneralSecurityException e) {
                        v.add("SCT signature from " + l.description() + " cannot be verified: " + e.getClass().getSimpleName());
                        continue;
                    }
                    if ((l.temporalStart() != null && c.notAfter().instant().isBefore(l.temporalStart()))
                            || (l.temporalEnd() != null && !c.notAfter().instant().isBefore(l.temporalEnd()))) {
                        notes.add("log " + l.description() + " does not accept this notAfter (temporal interval); not counted");
                        continue;
                    }
                    if (!countable.contains(l.state())) {
                        notes.add("log " + l.description() + " is " + l.state() + "; not counted");
                        continue;
                    }
                    if (l.state().equals("retired") && l.stateSince() != null && !ts.isBefore(l.stateSince())) {
                        notes.add("SCT from retired log " + l.description() + " was issued after retirement; not counted");
                        continue;
                    }
                    distinctLogs.add(l.logIdHex());
                    operators.add(l.operator());
                    anyCurrent |= current.contains(l.state());
                }
                long days = (CertificateRules.validityPeriod(c).getSeconds() + 86_399) / 86_400;
                long need = days <= ctx.params().optLong("shortLivedMaxDays").orElse(180L)
                        ? ctx.params().optLong("minSctsShortLived").orElse(2L) : ctx.params().optLong("minSctsLongLived").orElse(3L);
                if (distinctLogs.size() < need) {
                    v.add("only " + distinctLogs.size() + " verified SCTs from distinct countable logs; " + need + " required for a " + days + "-day certificate");
                }
                if (operators.size() < ctx.params().optLong("minOperators").orElse(2L)) {
                    v.add("verified SCTs come from " + operators.size() + " log operator(s); " + ctx.params().optLong("minOperators").orElse(2L) + " required");
                }
                if (!distinctLogs.isEmpty() && !anyCurrent) {
                    v.add("no verified SCT from a log that is currently " + current);
                }
                if (v.isEmpty()) {
                    return RuleResult.pass();
                }
                List<String> all = new ArrayList<>(v);
                all.addAll(notes);
                return RuleResult.fail(all);
            });

    /** BR 7.1.2.4: effective 2026-03-15 Precertificate Signing CAs MUST NOT be used to issue Precertificates. */
    public static final Rule PRECERT_SIGNING_CA_PROHIBITED = rule("BR-NO-PRECERT-SIGNING-CA", "Precertificate is not issued by a Precertificate Signing CA (prohibited from 2026-03-15)")
            .types(ArtifactType.PRECERTIFICATE).requires(ContextKey.ISSUER).sources(br("7.1.2.4"))
            .tests(T + "precertSigningCaProhibited").check(ctx -> {
                List<String> eku = CertUtil.eku(ctx.issuer().orElseThrow().certificate()).orElse(List.of());
                return eku.contains(IssuerContext.PRECERT_SIGNING_EKU)
                        ? RuleResult.fail("precertificate issued by a Precertificate Signing CA; prohibited for issuance on or after 2026-03-15 (BR 7.1.2.4)")
                        : RuleResult.pass();
            });
}
