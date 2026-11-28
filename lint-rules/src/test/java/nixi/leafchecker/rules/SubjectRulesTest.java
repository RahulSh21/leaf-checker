package nixi.leafchecker.rules;

import nixi.leafchecker.model.ParsedCertificate;
import nixi.leafchecker.testkit.DemoFixtures;
import nixi.leafchecker.testkit.Exts;
import nixi.leafchecker.testkit.Keys;
import nixi.leafchecker.testkit.Parse;
import nixi.leafchecker.testkit.TbsCertBuilder;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static nixi.leafchecker.rules.x509.SubjectRules.*;
import static org.assertj.core.api.Assertions.assertThat;

class SubjectRulesTest {
    static DemoFixtures fx;
    static final Instant NOW = Instant.parse("2026-11-20T10:00:00Z");

    @BeforeAll
    static void init() {
        fx = new DemoFixtures(DemoFixtures.locateKeys());
    }

    /** Builds a subject from (oid, value) pairs in order; C, jurisdictionC and serialNumber are PrintableString, DC IA5String. */
    static TbsCertBuilder subj(String... kv) {
        X500NameBuilder nb = new X500NameBuilder(BCStyle.INSTANCE);
        for (int i = 0; i < kv.length; i += 2) {
            nb.addRDN(new ASN1ObjectIdentifier(kv[i]), enc(kv[i], kv[i + 1]));
        }
        return fx.tlsServer(Keys.p256().getPublic(), NOW, false, 0).subject(nb.build());
    }

    static ASN1Encodable enc(String oid, String v) {
        if (oid.equals(C) || oid.equals(JUR_C) || oid.equals(SERIAL)) {
            return new DERPrintableString(v);
        }
        if (oid.equals(DC) || oid.equals(EMAIL)) {
            return new DERIA5String(v);
        }
        return new DERUTF8String(v);
    }

    static RuleStatus st(Rule r, TbsCertBuilder b, Object... kv) {
        return R.eval(r, Parse.tbs(b.buildTbs()), kv).status();
    }

    static RuleResult res(Rule r, TbsCertBuilder b, Object... kv) {
        return R.eval(r, Parse.tbs(b.buildTbs()), kv);
    }

    static byte[] cabfOrgId(String scheme, String country, String state, String ref) {
        List<ASN1Encodable> v = new java.util.ArrayList<>(List.of(new DERPrintableString(scheme), new DERPrintableString(country)));
        if (state != null) {
            v.add(new DERTaggedObject(false, 0, new DERPrintableString(state)));
        }
        v.add(new DERUTF8String(ref));
        return Exts.der(new DERSequence(v.toArray(new ASN1Encodable[0])));
    }

    static TbsCertBuilder ov() {
        return subj(C, "IN", ST, "Delhi", L, "New Delhi", O, "Synthetic Demo Pvt Ltd", CN, DemoFixtures.DOMAIN);
    }

    static TbsCertBuilder ev() {
        return subj(C, "IN", ST, "Delhi", L, "New Delhi", O, "Synthetic Demo Pvt Ltd", CN, DemoFixtures.DOMAIN,
                BUSINESS_CATEGORY, "Private Organization", JUR_C, "IN", SERIAL, "U72900DL2020PTC000001");
    }

    @Test
    void subjectProfileRequiredAndForbidden() {
        Object[] ovParams = {"required", List.of(C, O), "requireOneOf", List.of(ST + "|" + L), "forbidden", List.of(SURNAME, GIVEN, OU)};
        assertThat(st(SUBJECT_PROFILE, ov(), ovParams)).isEqualTo(RuleStatus.PASS);
        // missing O
        assertThat(res(SUBJECT_PROFILE, subj(C, "IN", L, "New Delhi", CN, DemoFixtures.DOMAIN), ovParams).messages())
                .anyMatch(m -> m.contains(O) && m.contains("required"));
        // OU is forbidden for OV (BR 7.1.2.7.4)
        assertThat(st(SUBJECT_PROFILE, subj(C, "IN", L, "New Delhi", O, "Synthetic Demo Pvt Ltd", OU, "IT", CN, DemoFixtures.DOMAIN), ovParams)).isEqualTo(RuleStatus.FAIL);
        // atMostOnce
        assertThat(st(SUBJECT_PROFILE, subj(C, "IN", L, "A", O, "X", O, "Y"), "atMostOnce", List.of(O))).isEqualTo(RuleStatus.FAIL);
    }

    @Test
    void subjectProfileOneOfAndAllowOnly() {
        Object[] p = {"requireOneOf", List.of(ST + "|" + L)};
        assertThat(st(SUBJECT_PROFILE, subj(C, "IN", ST, "Delhi", O, "X"), p)).isEqualTo(RuleStatus.PASS);
        assertThat(st(SUBJECT_PROFILE, subj(C, "IN", L, "New Delhi", O, "X"), p)).isEqualTo(RuleStatus.PASS);
        assertThat(st(SUBJECT_PROFILE, subj(C, "IN", O, "X"), p)).isEqualTo(RuleStatus.FAIL);
        // DV allows only C and CN
        assertThat(st(SUBJECT_PROFILE, subj(C, "IN", CN, DemoFixtures.DOMAIN), "allowOnly", List.of(C, CN))).isEqualTo(RuleStatus.PASS);
        assertThat(res(SUBJECT_PROFILE, subj(C, "IN", O, "X", CN, DemoFixtures.DOMAIN), "allowOnly", List.of(C, CN)).messages())
                .anyMatch(m -> m.contains(O) && m.contains("not permitted"));
    }

    @Test
    void subjectProfileMetadataOnly() {
        assertThat(st(SUBJECT_PROFILE, subj(C, "IN", L, "N/A", O, "X"))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SUBJECT_PROFILE, subj(C, "IN", L, "-", O, "X"))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SUBJECT_PROFILE, subj(C, "IN", L, " . ", O, "X"))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SUBJECT_PROFILE, subj(C, "IN", L, "N/A", O, "X"), "noMetadataOnly", false)).isEqualTo(RuleStatus.PASS);
        assertThat(st(SUBJECT_PROFILE, subj(C, "IN", L, "Navi Mumbai", O, "X"))).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void brEncodingOrder() {
        assertThat(st(BR_ENCODING_ORDER, ov())).isEqualTo(RuleStatus.PASS);
        assertThat(st(BR_ENCODING_ORDER, ev())).isEqualTo(RuleStatus.PASS);
        // CN before O violates the relative order
        assertThat(res(BR_ENCODING_ORDER, subj(C, "IN", CN, DemoFixtures.DOMAIN, O, "X")).messages()).anyMatch(m -> m.contains("relative order"));
        // countryName as UTF8String
        X500NameBuilder nb = new X500NameBuilder(BCStyle.INSTANCE);
        nb.addRDN(new ASN1ObjectIdentifier(C), new DERUTF8String("IN"));
        nb.addRDN(new ASN1ObjectIdentifier(CN), new DERUTF8String(DemoFixtures.DOMAIN));
        assertThat(res(BR_ENCODING_ORDER, subj().subject(nb.build())).messages()).anyMatch(m -> m.contains("string type"));
        // O longer than 64 characters
        assertThat(res(BR_ENCODING_ORDER, subj(C, "IN", O, "x".repeat(65))).messages()).anyMatch(m -> m.contains("exceeds 64"));
        // exactly 64 is fine
        assertThat(st(BR_ENCODING_ORDER, subj(C, "IN", O, "x".repeat(64)))).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void evBusinessCategory() {
        assertThat(st(EV_BUSINESS_CATEGORY, ev())).isEqualTo(RuleStatus.PASS);
        for (String cat : List.of("Government Entity", "Business Entity", "Non-Commercial Entity")) {
            assertThat(st(EV_BUSINESS_CATEGORY, subj(C, "IN", O, "X", BUSINESS_CATEGORY, cat, JUR_C, "IN"))).as(cat).isEqualTo(RuleStatus.PASS);
        }
        assertThat(st(EV_BUSINESS_CATEGORY, subj(C, "IN", O, "X", BUSINESS_CATEGORY, "Private Company", JUR_C, "IN"))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(EV_BUSINESS_CATEGORY, subj(C, "IN", O, "X", JUR_C, "IN"))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(EV_BUSINESS_CATEGORY, subj(C, "IN", O, "X", BUSINESS_CATEGORY, "Private Organization", JUR_C, "IND"))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(EV_BUSINESS_CATEGORY, subj(C, "IN", O, "X", BUSINESS_CATEGORY, "Private Organization"))).isEqualTo(RuleStatus.FAIL);
        // jurisdictionLocality requires jurisdictionStateOrProvince
        assertThat(st(EV_BUSINESS_CATEGORY, subj(C, "IN", O, "X", BUSINESS_CATEGORY, "Private Organization", JUR_C, "IN", JUR_L, "Mumbai"))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(EV_BUSINESS_CATEGORY, subj(C, "IN", O, "X", BUSINESS_CATEGORY, "Private Organization", JUR_C, "IN", JUR_ST, "Maharashtra", JUR_L, "Mumbai"))).isEqualTo(RuleStatus.PASS);
    }

    @Test
    void organizationIdentifier() {
        TbsCertBuilder withId = subj(C, "IN", O, "X", ORG_ID, "NTRIN-U72900DL2020PTC000001");
        assertThat(st(ORGANIZATION_IDENTIFIER, ov())).isEqualTo(RuleStatus.PASS);   // absent: nothing to check
        assertThat(st(ORGANIZATION_IDENTIFIER, withId)).isEqualTo(RuleStatus.PASS);
        assertThat(st(ORGANIZATION_IDENTIFIER, subj(C, "IN", ORG_ID, "NTR-IN-123"))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(ORGANIZATION_IDENTIFIER, subj(C, "IN", ORG_ID, "NTRUS-123"))).isEqualTo(RuleStatus.FAIL);   // country mismatch
        assertThat(st(ORGANIZATION_IDENTIFIER, subj(C, "IN", ORG_ID, "VATDE-123"))).isEqualTo(RuleStatus.PASS);   // VAT exempt from match
        // GOV/INT without reference only where allowed (S/MIME)
        assertThat(st(ORGANIZATION_IDENTIFIER, subj(C, "IN", ORG_ID, "GOVIN"))).isEqualTo(RuleStatus.FAIL);
        assertThat(st(ORGANIZATION_IDENTIFIER, subj(C, "IN", ORG_ID, "GOVIN"), "allowNoReference", true)).isEqualTo(RuleStatus.PASS);
        // EV: cabfOrganizationIdentifier extension required and must match
        assertThat(st(ORGANIZATION_IDENTIFIER, withId, "requireCabfExtension", true)).isEqualTo(RuleStatus.FAIL);
        TbsCertBuilder good = withId.copy().ext(CABF_ORG_ID_EXT, false, cabfOrgId("NTR", "IN", null, "U72900DL2020PTC000001"));
        assertThat(st(ORGANIZATION_IDENTIFIER, good, "requireCabfExtension", true)).isEqualTo(RuleStatus.PASS);
        TbsCertBuilder wrong = withId.copy().ext(CABF_ORG_ID_EXT, false, cabfOrgId("NTR", "IN", null, "U72900DL2020PTC999999"));
        assertThat(st(ORGANIZATION_IDENTIFIER, wrong, "requireCabfExtension", true)).isEqualTo(RuleStatus.FAIL);
        TbsCertBuilder critical = withId.copy().ext(CABF_ORG_ID_EXT, true, cabfOrgId("NTR", "IN", null, "U72900DL2020PTC000001"));
        assertThat(st(ORGANIZATION_IDENTIFIER, critical, "requireCabfExtension", true)).isEqualTo(RuleStatus.FAIL);
        TbsCertBuilder withState = subj(C, "IN", ORG_ID, "NTRIN+MH-123").ext(CABF_ORG_ID_EXT, false, cabfOrgId("NTR", "IN", "MH", "123"));
        assertThat(st(ORGANIZATION_IDENTIFIER, withState, "requireCabfExtension", true)).isEqualTo(RuleStatus.PASS);
        // extension without the attribute
        assertThat(st(ORGANIZATION_IDENTIFIER, ov().ext(CABF_ORG_ID_EXT, false, cabfOrgId("NTR", "IN", null, "1")))).isEqualTo(RuleStatus.FAIL);
    }

    static TbsCertBuilder smime(String mailbox, String... kv) {
        return subj(kv).removeExt(Exts.SAN).ext(Exts.SAN, false, Exts.sanEmail(mailbox));
    }

    @Test
    void smimeSubjectConsistency() {
        String mb = "alice@synthetic-demo-nixi.in";
        assertThat(st(SMIME_SUBJECT, smime(mb, CN, mb), "type", "MAILBOX")).isEqualTo(RuleStatus.PASS);
        assertThat(st(SMIME_SUBJECT, smime(mb, CN, "Alice"), "type", "MAILBOX")).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SMIME_SUBJECT, smime(mb, CN, "ALICE@synthetic-demo-nixi.in"), "type", "MAILBOX")).isEqualTo(RuleStatus.PASS);
        // emailAddress must repeat a SAN mailbox
        assertThat(st(SMIME_SUBJECT, smime(mb, EMAIL, "bob@synthetic-demo-nixi.in"), "type", "MAILBOX")).isEqualTo(RuleStatus.FAIL);
        // organization: CN = O or mailbox
        assertThat(st(SMIME_SUBJECT, smime(mb, O, "Synthetic Demo", CN, "Synthetic Demo"), "type", "ORGANIZATION")).isEqualTo(RuleStatus.PASS);
        assertThat(st(SMIME_SUBJECT, smime(mb, O, "Synthetic Demo", CN, "Other Org"), "type", "ORGANIZATION")).isEqualTo(RuleStatus.FAIL);
        // individual / sponsor: pseudonym excludes given/surname; name or pseudonym required in Multipurpose/Strict
        assertThat(st(SMIME_SUBJECT, smime(mb, GIVEN, "Alice", SURNAME, "Rao", CN, "Alice Rao"), "type", "INDIVIDUAL", "requireNameOrPseudonym", true)).isEqualTo(RuleStatus.PASS);
        assertThat(st(SMIME_SUBJECT, smime(mb, CN, mb), "type", "INDIVIDUAL", "requireNameOrPseudonym", true)).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SMIME_SUBJECT, smime(mb, CN, mb), "type", "INDIVIDUAL", "requireNameOrPseudonym", false)).isEqualTo(RuleStatus.PASS);
        assertThat(st(SMIME_SUBJECT, smime(mb, PSEUDONYM, "Al", GIVEN, "Alice", CN, "Al"), "type", "SPONSOR")).isEqualTo(RuleStatus.FAIL);
        assertThat(st(SMIME_SUBJECT, smime(mb, PSEUDONYM, "Al", CN, "Al"), "type", "SPONSOR", "requireNameOrPseudonym", true)).isEqualTo(RuleStatus.PASS);
        assertThat(st(SMIME_SUBJECT, smime(mb, PSEUDONYM, "Al", CN, "Bob"), "type", "SPONSOR")).isEqualTo(RuleStatus.FAIL);
    }
}
