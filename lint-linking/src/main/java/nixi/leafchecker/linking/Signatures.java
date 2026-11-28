package nixi.leafchecker.linking;

import org.bouncycastle.asn1.x509.AlgorithmIdentifier;

import java.security.PublicKey;
import java.security.Signature;
import java.util.Map;
import java.util.Optional;

/** JCA signature verification for the algorithms this platform accepts. */
public final class Signatures {
    private static final Map<String, String> JCA = Map.of(
            "1.2.840.113549.1.1.11", "SHA256withRSA",
            "1.2.840.113549.1.1.12", "SHA384withRSA",
            "1.2.840.113549.1.1.13", "SHA512withRSA",
            "1.2.840.10045.4.3.2", "SHA256withECDSA",
            "1.2.840.10045.4.3.3", "SHA384withECDSA",
            "1.2.840.10045.4.3.4", "SHA512withECDSA",
            "1.3.101.112", "Ed25519");

    private Signatures() {}

    public static Optional<String> jcaName(AlgorithmIdentifier alg) {
        return Optional.ofNullable(JCA.get(alg.getAlgorithm().getId()));
    }

    public static final String RSASSA_PSS = "1.2.840.113549.1.1.10";

    /** @return true/false for verified/not verified; empty when the algorithm is unsupported. */
    public static Optional<Boolean> verify(AlgorithmIdentifier alg, PublicKey key, byte[] data, byte[] sig) {
        boolean pss = RSASSA_PSS.equals(alg.getAlgorithm().getId());
        Optional<String> name = pss ? Optional.of("RSASSA-PSS") : jcaName(alg);
        if (name.isEmpty()) {
            return Optional.empty();
        }
        try {
            Signature s = Signature.getInstance(name.get());
            if (pss) {
                if (alg.getParameters() == null) {
                    return Optional.of(false);
                }
                java.security.AlgorithmParameters ap = java.security.AlgorithmParameters.getInstance("RSASSA-PSS");
                ap.init(alg.getParameters().toASN1Primitive().getEncoded("DER"));
                s.setParameter(ap.getParameterSpec(java.security.spec.PSSParameterSpec.class));
            }
            s.initVerify(key);
            s.update(data);
            return Optional.of(s.verify(sig));
        } catch (java.security.SignatureException e) {
            return Optional.of(false);
        } catch (java.io.IOException e) {
            return Optional.of(false);
        } catch (java.security.GeneralSecurityException e) {
            return Optional.empty();
        }
    }

    /** Expected signature algorithm family for an issuer key (BR 7.1.3.2): RSA keys -> RSA; P-256 -> SHA-256, etc. */
    public static Optional<String> consistencyProblem(AlgorithmIdentifier sigAlg, PublicKey issuerKey) {
        String oid = sigAlg.getAlgorithm().getId();
        String alg = issuerKey.getAlgorithm();
        if (alg.equals("RSA")) {
            return oid.startsWith("1.2.840.113549.1.1.") ? Optional.empty() : Optional.of("RSA issuer key but signature algorithm " + oid);
        }
        if (alg.equals("EC")) {
            int bits = ((java.security.interfaces.ECPublicKey) issuerKey).getParams().getCurve().getField().getFieldSize();
            String expected = switch (bits) {
                case 256 -> "1.2.840.10045.4.3.2";
                case 384 -> "1.2.840.10045.4.3.3";
                case 521 -> "1.2.840.10045.4.3.4";
                default -> null;
            };
            if (expected == null) {
                return Optional.of("issuer EC key on unsupported curve (" + bits + " bits)");
            }
            return oid.equals(expected) ? Optional.empty() : Optional.of("issuer P-" + bits + " key requires signature algorithm " + expected + ", found " + oid);
        }
        return Optional.of("unsupported issuer key algorithm " + alg);
    }
}
