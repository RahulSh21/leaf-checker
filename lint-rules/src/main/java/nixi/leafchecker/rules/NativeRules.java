package nixi.leafchecker.rules;

import nixi.leafchecker.rules.revocation.RevocationRules;
import nixi.leafchecker.rules.x509.CertificateRules;

import java.util.ArrayList;
import java.util.List;

/** All Java-native artifact rules in this module. */
public final class NativeRules {
    private NativeRules() {}

    public static List<Rule> all() {
        List<Rule> l = new ArrayList<>(CertificateRules.all());
        l.addAll(nixi.leafchecker.rules.x509.SubjectRules.all());
        l.addAll(RevocationRules.all());
        return List.copyOf(l);
    }
}
