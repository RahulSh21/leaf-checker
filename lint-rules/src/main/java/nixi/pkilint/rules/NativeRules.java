package nixi.pkilint.rules;

import nixi.pkilint.rules.revocation.RevocationRules;
import nixi.pkilint.rules.x509.CertificateRules;

import java.util.ArrayList;
import java.util.List;

/** All Java-native artifact rules in this module. */
public final class NativeRules {
    private NativeRules() {}

    public static List<Rule> all() {
        List<Rule> l = new ArrayList<>(CertificateRules.all());
        l.addAll(RevocationRules.all());
        return List.copyOf(l);
    }
}
