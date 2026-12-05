package nixi.leafchecker.rules.x509;

import nixi.leafchecker.model.ParsedCertificate;
import nixi.leafchecker.model.RawExtension;
import nixi.leafchecker.rules.Rule;
import nixi.leafchecker.rules.RuleParams;
import nixi.leafchecker.rules.RuleResult;
import nixi.leafchecker.rules.SourceRef;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1IA5String;
import org.bouncycastle.asn1.ASN1PrintableString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.ASN1UTF8String;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x509.GeneralName;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import static nixi.leafchecker.rules.SimpleRule.rule;
import static nixi.leafchecker.rules.SourceRef.br;

/** Subject distinguished-name rules shared by TLS (BR/EVG), code signing (CSBR) and S/MIME (SBR) profiles. */
public final class SubjectRules {
    private static final String T = "nixi.leafchecker.rules.SubjectRulesTest#";
    public static final String C = "2.5.4.6", ST = "2.5.4.8", L = "2.5.4.7", O = "2.5.4.10", OU = "2.5.4.11", CN = "2.5.4.3",
            SERIAL = "2.5.4.5", STREET = "2.5.4.9", POSTAL = "2.5.4.17", GIVEN = "2.5.4.42", SURNAME = "2.5.4.4", PSEUDONYM = "2.5.4.65",
            TITLE = "2.5.4.12", EMAIL = "1.2.840.113549.1.9.1", ORG_ID = "2.5.4.97", BUSINESS_CATEGORY = "2.5.4.15",
            DC = "0.9.2342.19200300.100.1.25", JUR_L = "1.3.6.1.4.1.311.60.2.1.1", JUR_ST = "1.3.6.1.4.1.311.60.2.1.2",
            JUR_C = "1.3.6.1.4.1.311.60.2.1.3", CABF_ORG_ID_EXT = "2.23.140.3.1";

    private static final SourceRef EVG = SourceRef.verified("CA/B Forum EV Guidelines", "2.0.4 (cabforum/servercert@3574ae80)", "7.1.4.2, 7.1.2.2", null);
    private static final SourceRef SBR = SourceRef.verified(SourceRef.SBR, SourceRef.SBR_REV, "7.1.4.2", null);

    private SubjectRules() {}

    public static List<Rule> all() {
        return List.of(SUBJECT_PROFILE, BR_ENCODING_ORDER, EV_BUSINESS_CATEGORY, ORGANIZATION_IDENTIFIER, SMIME_SUBJECT);
    }

    /** Attribute values in subject order. */
    static List<Map.Entry<String, ASN1Encodable>> attributes(ParsedCertificate c) {
        List<Map.Entry<String, ASN1Encodable>> out = new ArrayList<>();
        for (RDN rdn : c.subject().getRDNs()) {
            for (AttributeTypeAndValue atv : rdn.getTypesAndValues()) {
                out.add(Map.entry(atv.getType().getId(), atv.getValue()));
            }
        }
        return out;
    }

    static Optional<String> first(ParsedCertificate c, String oid) {
        return attributes(c).stream().filter(e -> e.getKey().equals(oid)).map(e -> str(e.getValue())).findFirst();
    }

    static String str(ASN1Encodable e) {
        return e instanceof ASN1String s ? s.getString() : e.toString();
    }

    private static final Pattern METADATA_ONLY = Pattern.compile("^[\\s.\\-_/\\\\?]*$|^(n/?a|none|null|not applicable|-+)$", Pattern.CASE_INSENSITIVE);

    /**
     * params: required (oids), requireOneOf (groups "oidA|oidB": at least one of each group), forbidden (oids),
     * allowOnly (oids; when non-empty every other attribute is a violation), atMostOnce (oids),
     * noMetadataOnly (bool, default true).
     */
    public static final Rule SUBJECT_PROFILE = rule("SUBJECT-PROFILE", "Subject attributes satisfy the profile's required/forbidden/permitted table")
            .sources(br("7.1.2.7.2-7.1.2.7.4"), EVG, SourceRef.verified(SourceRef.CSBR, SourceRef.CSBR_REV, "7.1.4.2.2-7.1.4.2.4", null), SBR)
            .tests(T + "subjectProfileRequiredAndForbidden", T + "subjectProfileOneOfAndAllowOnly", T + "subjectProfileMetadataOnly")
            .check(ctx -> {
                RuleParams p = ctx.params();
                ParsedCertificate c = ctx.cert();
                Map<String, Integer> counts = new HashMap<>();
                List<String> v = new ArrayList<>();
                boolean noMeta = p.getBool("noMetadataOnly", true);
                for (Map.Entry<String, ASN1Encodable> e : attributes(c)) {
                    counts.merge(e.getKey(), 1, Integer::sum);
                    if (noMeta && METADATA_ONLY.matcher(str(e.getValue()).strip()).matches()) {
                        v.add("subject attribute " + e.getKey() + " contains only metadata or an 'absent' indicator");
                    }
                }
                for (String r : p.getList("required")) {
                    if (!counts.containsKey(r)) {
                        v.add("subject attribute " + r + " is required");
                    }
                }
                for (String group : p.getList("requireOneOf")) {
                    String[] alts = group.split("\\|");
                    boolean any = false;
                    for (String a : alts) {
                        any |= counts.containsKey(a);
                    }
                    if (!any) {
                        v.add("subject must contain at least one of " + String.join(", ", alts));
                    }
                }
                for (String f : p.getList("forbidden")) {
                    if (counts.containsKey(f)) {
                        v.add("subject attribute " + f + " MUST NOT be present");
                    }
                }
                List<String> only = p.getList("allowOnly");
                if (!only.isEmpty()) {
                    for (String a : counts.keySet()) {
                        if (!only.contains(a)) {
                            v.add("subject attribute " + a + " is not permitted by this profile");
                        }
                    }
                }
                for (String once : p.getList("atMostOnce")) {
                    if (counts.getOrDefault(once, 0) > 1) {
                        v.add("subject attribute " + once + " appears more than once");
                    }
                }
                return RuleResult.of(v.stream().distinct().sorted().toList());
            });

    record Enc(boolean printableOnly, boolean ia5Only, int maxLength) {}

    /** BR 7.1.4.2: encoding, maximum length (characters) and, for the first table, relative order. */
    private static final Map<String, Enc> ORDERED = new LinkedHashMap<>();
    private static final Map<String, Enc> OTHER = new LinkedHashMap<>();

    static {
        ORDERED.put(DC, new Enc(false, true, 63));
        ORDERED.put(C, new Enc(true, false, 2));
        ORDERED.put(ST, new Enc(false, false, 128));
        ORDERED.put(L, new Enc(false, false, 128));
        ORDERED.put(POSTAL, new Enc(false, false, 40));
        ORDERED.put(STREET, new Enc(false, false, 128));
        ORDERED.put(O, new Enc(false, false, 64));
        ORDERED.put(SURNAME, new Enc(false, false, 64));
        ORDERED.put(GIVEN, new Enc(false, false, 64));
        ORDERED.put(OU, new Enc(false, false, 64));
        ORDERED.put(CN, new Enc(false, false, 64));
        OTHER.put(BUSINESS_CATEGORY, new Enc(false, false, 128));
        OTHER.put(JUR_C, new Enc(true, false, 2));
        OTHER.put(JUR_ST, new Enc(false, false, 128));
        OTHER.put(JUR_L, new Enc(false, false, 128));
        OTHER.put(SERIAL, new Enc(true, false, 64));
        OTHER.put(ORG_ID, new Enc(false, false, Integer.MAX_VALUE));
    }

    public static final Rule BR_ENCODING_ORDER = rule("SUBJECT-BR-ENCODING-ORDER", "Subject attributes use BR 7.1.4.2 encodings, lengths and relative order")
            .sources(br("7.1.4.2"))
            .tests(T + "brEncodingOrder").check(ctx -> {
                List<String> v = new ArrayList<>();
                int lastIndex = -1;
                List<String> order = new ArrayList<>(ORDERED.keySet());
                for (Map.Entry<String, ASN1Encodable> e : attributes(ctx.cert())) {
                    String oid = e.getKey();
                    Enc enc = ORDERED.getOrDefault(oid, OTHER.get(oid));
                    if (enc == null) {
                        continue;
                    }
                    ASN1Encodable val = e.getValue();
                    boolean ok = enc.ia5Only() ? val instanceof ASN1IA5String
                            : enc.printableOnly() ? val instanceof ASN1PrintableString
                            : val instanceof ASN1UTF8String || val instanceof ASN1PrintableString;
                    if (!ok) {
                        v.add("attribute " + oid + " uses a non-permitted string type");
                    }
                    if (str(val).codePointCount(0, str(val).length()) > enc.maxLength()) {
                        v.add("attribute " + oid + " exceeds " + enc.maxLength() + " characters");
                    }
                    int idx = order.indexOf(oid);
                    if (idx >= 0) {
                        if (idx < lastIndex) {
                            v.add("attribute " + oid + " is out of the BR 7.1.4.2 relative order");
                        }
                        lastIndex = Math.max(lastIndex, idx);
                    }
                }
                return RuleResult.of(v.stream().distinct().toList());
            });

    private static final Set<String> CATEGORIES = Set.of("Private Organization", "Government Entity", "Business Entity", "Non-Commercial Entity");

    public static final Rule EV_BUSINESS_CATEGORY = rule("EV-BUSINESS-CATEGORY", "businessCategory is one of the four EV values and jurisdictionCountryName is a two-letter code")
            .sources(EVG, SourceRef.verified(SourceRef.CSBR, SourceRef.CSBR_REV, "7.1.4.2.4", null))
            .tests(T + "evBusinessCategory").check(ctx -> {
                List<String> v = new ArrayList<>();
                Optional<String> bc = first(ctx.cert(), BUSINESS_CATEGORY);
                if (bc.isEmpty()) {
                    v.add("businessCategory is required");
                } else if (!CATEGORIES.contains(bc.get())) {
                    v.add("businessCategory '" + bc.get() + "' is not one of " + CATEGORIES);
                }
                Optional<String> jc = first(ctx.cert(), JUR_C);
                if (jc.isEmpty()) {
                    v.add("jurisdictionCountryName is required");
                } else if (!jc.get().matches("[A-Z]{2}")) {
                    v.add("jurisdictionCountryName must be a two-letter ISO 3166-1 code");
                }
                if (first(ctx.cert(), JUR_L).isPresent() && first(ctx.cert(), JUR_ST).isEmpty()) {
                    v.add("jurisdictionLocalityName present without jurisdictionStateOrProvinceName");
                }
                return RuleResult.of(v);
            });

    private static final Pattern ORG_ID_FORMAT = Pattern.compile("^([A-Z]{3})([A-Z]{2})(\\+[A-Z0-9]{1,3})?-(.+)$");
    private static final Pattern ORG_ID_NO_REF = Pattern.compile("^(GOV|INT)([A-Z]{2})(\\+[A-Z0-9]{1,3})?$");

    /**
     * params: requireCabfExtension (bool: EVG 7.1.2.2 requires the cabfOrganizationIdentifier extension when the
     * attribute is present), allowNoReference (bool: SBR GOV/INT forms without a reference).
     */
    public static final Rule ORGANIZATION_IDENTIFIER = rule("SUBJECT-ORGANIZATION-IDENTIFIER", "organizationIdentifier follows the Registration Scheme syntax (and matches the CABF extension)")
            .sources(EVG, SBR)
            .tests(T + "organizationIdentifier").check(ctx -> {
                ParsedCertificate c = ctx.cert();
                Optional<String> oi = first(c, ORG_ID);
                Optional<RawExtension> ext = c.extension(CABF_ORG_ID_EXT);
                List<String> v = new ArrayList<>();
                if (oi.isEmpty()) {
                    if (ext.isPresent()) {
                        v.add("cabfOrganizationIdentifier extension present without subject organizationIdentifier");
                    }
                    return RuleResult.of(v);
                }
                var m = ORG_ID_FORMAT.matcher(oi.get());
                boolean noRef = ctx.params().getBool("allowNoReference", false) && ORG_ID_NO_REF.matcher(oi.get()).matches();
                if (!m.matches() && !noRef) {
                    return RuleResult.fail("organizationIdentifier '" + oi.get() + "' does not match SSSCC[+SSS]-reference");
                }
                Optional<String> country = first(c, C);
                if (m.matches() && country.isPresent() && !Set.of("LEI", "INT").contains(m.group(1)) && !m.group(1).equals("VAT")
                        && !m.group(2).equals(country.get())) {
                    v.add("organizationIdentifier country " + m.group(2) + " differs from countryName " + country.get());
                }
                if (ctx.params().getBool("requireCabfExtension", false)) {
                    if (ext.isEmpty()) {
                        v.add("cabfOrganizationIdentifier extension (2.23.140.3.1) MUST be present when organizationIdentifier is present");
                    } else if (m.matches()) {
                        ASN1Sequence s = CertUtil.decode(ext.get().value(), ASN1Sequence::getInstance);
                        if (s.size() < 3 || s.size() > 4 || (s.size() == 4 && !(s.getObjectAt(2) instanceof ASN1TaggedObject))) {
                            return RuleResult.fail("cabfOrganizationIdentifier extension is malformed (EVG 9.8.2: 3 or 4 components)");
                        }
                        String scheme = str(s.getObjectAt(0));
                        String cc = str(s.getObjectAt(1));
                        ASN1Encodable last = s.getObjectAt(s.size() - 1);
                        String ref = str(last);
                        String sp = s.size() == 4 ? str(ASN1PrintableString.getInstance((ASN1TaggedObject) s.getObjectAt(2), false)) : null;
                        if (!scheme.equals(m.group(1)) || !cc.equals(m.group(2)) || !ref.equals(m.group(4))
                                || (m.group(3) == null) != (sp == null) || (sp != null && !("+" + sp).equals(m.group(3)))) {
                            v.add("cabfOrganizationIdentifier extension does not match subject organizationIdentifier");
                        }
                        if (ext.get().critical()) {
                            v.add("cabfOrganizationIdentifier extension MUST NOT be critical");
                        }
                    }
                }
                return RuleResult.of(v);
            });

    /**
     * S/MIME naming consistency (SBR 7.1.4.2.1-7.1.4.2.6). params: type (MAILBOX|ORGANIZATION|SPONSOR|INDIVIDUAL),
     * requireNameOrPseudonym (bool, Multipurpose/Strict sponsor and individual).
     */
    public static final Rule SMIME_SUBJECT = rule("SMIME-SUBJECT-CONSISTENCY", "S/MIME commonName, pseudonym, personal name and emailAddress are consistent with the SAN")
            .sources(SBR).scope("smime")
            .tests(T + "smimeSubjectConsistency").check(ctx -> {
                ParsedCertificate c = ctx.cert();
                String type = ctx.params().getString("type", "MAILBOX");
                List<String> v = new ArrayList<>();
                List<String> mailboxes = new ArrayList<>();
                for (GeneralName gn : CertUtil.san(c).orElse(new GeneralName[0])) {
                    if (gn.getTagNo() == GeneralName.rfc822Name) {
                        mailboxes.add(ASN1IA5String.getInstance(gn.getName()).getString().toLowerCase(Locale.ROOT));
                    } else if (gn.getTagNo() == GeneralName.otherName) {
                        CertUtil.OtherName on = CertUtil.otherName(gn);
                        if (on.typeId().equals(CertUtil.SMTP_UTF8_MAILBOX)) {
                            mailboxes.add(str(on.value()).toLowerCase(Locale.ROOT));
                        }
                    }
                }
                for (Map.Entry<String, ASN1Encodable> e : attributes(c)) {
                    if (e.getKey().equals(EMAIL) && !mailboxes.contains(str(e.getValue()).toLowerCase(Locale.ROOT))) {
                        v.add("subject emailAddress is not repeated in subjectAltName");
                    }
                }
                Optional<String> cn = first(c, CN);
                Optional<String> pseudonym = first(c, PSEUDONYM);
                boolean personal = first(c, GIVEN).isPresent() || first(c, SURNAME).isPresent();
                if (pseudonym.isPresent() && personal) {
                    v.add("pseudonym MUST NOT be present together with givenName/surname");
                }
                if (ctx.params().getBool("requireNameOrPseudonym", false) && !personal && pseudonym.isEmpty()) {
                    v.add("givenName and/or surname, or pseudonym, is required for this generation");
                }
                if (cn.isPresent()) {
                    String value = cn.get();
                    boolean isMailbox = mailboxes.contains(value.toLowerCase(Locale.ROOT));
                    switch (type) {
                        case "MAILBOX" -> {
                            if (!isMailbox) {
                                v.add("commonName must be a Mailbox Address from subjectAltName");
                            }
                        }
                        case "ORGANIZATION" -> {
                            if (!isMailbox && !first(c, O).map(value::equals).orElse(false)) {
                                v.add("commonName must be the organizationName or a Mailbox Address from subjectAltName");
                            }
                        }
                        default -> {
                            if (pseudonym.isPresent() && !value.contains(pseudonym.get()) && !isMailbox) {
                                v.add("commonName containing a pseudonym must contain the subject pseudonym");
                            }
                        }
                    }
                }
                return RuleResult.of(v);
            });
}
