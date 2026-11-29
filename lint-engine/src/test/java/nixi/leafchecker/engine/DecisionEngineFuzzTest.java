package nixi.leafchecker.engine;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import com.code_intelligence.jazzer.junit.FuzzTest;
import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Form;
import nixi.leafchecker.model.Phase;
import nixi.leafchecker.testkit.DemoFixtures;
import nixi.leafchecker.testkit.Exts;
import nixi.leafchecker.testkit.Keys;
import nixi.leafchecker.testkit.ProfileFixtures;
import nixi.leafchecker.testkit.TbsCertBuilder;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;

import java.time.Clock;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Structure-aware fuzzing of the whole decision pipeline: a valid certificate whose extensions and subject attributes
 * are replaced by fuzzer-chosen, DER-valid but semantically arbitrary structures (or raw bytes), linted under every
 * activatable leaf profile with all native rules. Invariants: evaluate never throws; no rule crashes ("rule could not
 * complete"); an extension value that is not DER never yields PASS.
 */
class DecisionEngineFuzzTest {
    static final DemoFixtures FX = new DemoFixtures(DemoFixtures.locateKeys());
    static final DecisionEngine ENGINE = TestEngines.engine(new TestEngines.StubEngine(), Clock.systemUTC());
    static final List<String> PROFILES = List.of("tls-server-dv", "tls-server-ov", "tls-server-ev", "code-signing-ev", "tsa",
            "smime-mv-strict", "smime-ov-multipurpose", "smime-sv-strict", "smime-iv-legacy", "tls-client", "ocsp-responder-cert", "subordinate-ca");
    static final List<String> EXT = List.of(Exts.KU, Exts.EKU, Exts.BC, Exts.SKI, Exts.AKI, Exts.SAN, Exts.CP, Exts.AIA, Exts.CDP, Exts.SCT, Exts.NC,
            "2.23.140.3.1", "2.5.29.9", "1.3.6.1.5.5.7.1.3", "2.5.29.36", "2.5.29.54", "1.3.6.1.5.5.7.48.1.5", "1.3.6.1.4.1.11129.2.4.3");
    static final List<String> ATTR = List.of(ProfileFixtures.C, ProfileFixtures.ST, ProfileFixtures.L, ProfileFixtures.O, ProfileFixtures.OU, ProfileFixtures.CN,
            ProfileFixtures.SERIAL, ProfileFixtures.GIVEN, ProfileFixtures.SURNAME, ProfileFixtures.ORG_ID, ProfileFixtures.BUSINESS_CATEGORY,
            ProfileFixtures.JUR_C, ProfileFixtures.EMAIL, ProfileFixtures.PSEUDONYM, "0.9.2342.19200300.100.1.25");

    static ASN1Encodable value(FuzzedDataProvider d, int depth) {
        int k = d.consumeInt(0, depth > 3 ? 6 : 9);
        return switch (k) {
            case 0 -> new ASN1Integer(d.consumeLong());
            case 1 -> new DEROctetString(d.consumeBytes(d.consumeInt(0, 40)));
            case 2 -> new DERIA5String(d.consumeAsciiString(40));
            case 3 -> new DERUTF8String(d.consumeString(40));
            case 4 -> new ASN1ObjectIdentifier("1.3.6.1." + d.consumeInt(0, 99999) + "." + d.consumeInt(0, 99));
            case 5 -> {
                byte[] bits = d.consumeBytes(d.consumeInt(0, 4));
                yield new DERBitString(bits, bits.length == 0 ? 0 : d.consumeInt(0, 7));
            }
            case 6 -> new DERPrintableString(d.consumeAsciiString(10).replaceAll("[^A-Za-z0-9 ]", "A"));
            case 7 -> new DERTaggedObject(d.consumeBoolean(), d.consumeInt(0, 8), value(d, depth + 1));
            default -> {
                ASN1EncodableVector v = new ASN1EncodableVector();
                int n = d.consumeInt(0, 4);
                for (int i = 0; i < n; i++) {
                    v.add(value(d, depth + 1));
                }
                yield new DERSequence(v);
            }
        };
    }

    @FuzzTest(maxDuration = "60s")
    void pipelineNeverCrashes(FuzzedDataProvider d) {
        String profile = "synthetic-demo-" + PROFILES.get(d.consumeInt(0, PROFILES.size() - 1));
        TbsCertBuilder b = FX.tlsServer(Keys.p256().getPublic(), DemoFixtures.nowSeconds(), false, 0);
        boolean nonDer = false;
        int mutations = d.consumeInt(1, 4);
        for (int i = 0; i < mutations; i++) {
            String oid = EXT.get(d.consumeInt(0, EXT.size() - 1));
            boolean raw = d.consumeInt(0, 9) == 0;
            byte[] v = raw ? d.consumeBytes(d.consumeInt(0, 64)) : Exts.der(value(d, 0));
            if (raw) {
                try {
                    nixi.leafchecker.model.Der.parseStrict(v);
                } catch (Exception e) {
                    nonDer = true;
                }
            }
            b.replaceExt(oid, d.consumeBoolean(), v);
        }
        if (d.consumeBoolean()) {
            X500NameBuilder nb = new X500NameBuilder(BCStyle.INSTANCE);
            int n = d.consumeInt(1, 6);
            for (int i = 0; i < n; i++) {
                nb.addRDN(new ASN1ObjectIdentifier(ATTR.get(d.consumeInt(0, ATTR.size() - 1))), value(d, 3));
            }
            b.subject(nb.build());
        }
        byte[] tbs;
        try {
            tbs = b.buildTbs();
        } catch (RuntimeException e) {
            return; // the builder cannot encode this combination
        }
        LintDecision dec = ENGINE.evaluate(new LintRequest(TestEngines.der(ArtifactType.CERTIFICATE, Form.TBS, tbs), Phase.PRE_SIGN, profile,
                null, null, null, null, null, null, null, true), TestEngines.CA);
        assertThat(dec.indeterminateReasons()).noneMatch(r -> r.contains("rule could not complete") || r.contains("internal evaluation error"));
        if (nonDer) {
            assertThat(dec.verdict()).isNotEqualTo(Verdict.PASS);
        }
    }
}
