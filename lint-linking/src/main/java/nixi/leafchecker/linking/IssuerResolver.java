package nixi.leafchecker.linking;

import nixi.leafchecker.model.ParsedArtifact;
import nixi.leafchecker.model.ParsedCertificate;
import nixi.leafchecker.model.ParsedCrl;
import nixi.leafchecker.model.ParsedOcspResponse;
import nixi.leafchecker.rules.IssuerContext;
import nixi.leafchecker.rules.x509.CertUtil;
import org.bouncycastle.asn1.ocsp.ResponderID;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;

import java.security.MessageDigest;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertStore;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXCertPathBuilderResult;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Resolves the authorised signer of an artifact using only the approved issuer bundle (no network, no AIA chasing).
 * Handles rollover (same name, different keys, disambiguated by AKI and issuance windows), cross-certificates
 * (same name and key, different issuers) and ambiguity (reported, never guessed).
 */
public final class IssuerResolver {

    public IssuerResolution resolve(IssuerBundle bundle, ParsedArtifact artifact, String profileId, Instant time,
                                    Optional<String> declaredSignerSha256, Optional<ParsedCertificate> target) {
        try {
            return resolveUnchecked(bundle, artifact, profileId, time, declaredSignerSha256, target);
        } catch (IllegalArgumentException | IllegalStateException | ClassCastException e) {
            return new IssuerResolution(IssuerResolution.Status.MALFORMED, null, "linking data is malformed: " + e.getMessage());
        }
    }

    private IssuerResolution resolveUnchecked(IssuerBundle bundle, ParsedArtifact artifact, String profileId, Instant time,
                                              Optional<String> declaredSignerSha256, Optional<ParsedCertificate> target) {
        byte[] issuerDer;
        byte[] keyId;
        switch (artifact) {
            case ParsedCertificate c -> {
                issuerDer = c.issuerDer();
                keyId = CertUtil.aki(c).map(AuthorityKeyIdentifier::getKeyIdentifier).orElse(null);
            }
            case ParsedCrl crl -> {
                issuerDer = crl.issuerDer();
                keyId = crl.extension(CertUtil.AKI).map(e -> CertUtil.decode(e.value(), AuthorityKeyIdentifier::getInstance).getKeyIdentifier()).orElse(null);
            }
            case ParsedOcspResponse o -> {
                if (target.isPresent()) {
                    issuerDer = target.get().issuerDer();
                    keyId = CertUtil.aki(target.get()).map(AuthorityKeyIdentifier::getKeyIdentifier).orElse(null);
                } else {
                    return resolveOcspWithoutTarget(bundle, o, profileId, time, declaredSignerSha256);
                }
            }
        }
        List<IssuerBundle.Entry> byName = bundle.entries().stream().filter(IssuerBundle.Entry::isCaRole)
                .filter(e -> Arrays.equals(e.parsed().subjectDer(), issuerDer)).toList();
        return choose(bundle, byName, keyId, profileId, time, declaredSignerSha256, "issuer name");
    }

    private IssuerResolution resolveOcspWithoutTarget(IssuerBundle bundle, ParsedOcspResponse o, String profileId, Instant time,
                                                      Optional<String> declared) {
        if (o.responseData() == null) {
            return new IssuerResolution(IssuerResolution.Status.MISSING_INPUT, null, "OCSP response has no ResponseData");
        }
        ResponderID rid = o.responseData().getResponderID();
        byte[] keyHash = rid.getKeyHash();
        List<IssuerBundle.Entry> byResponder = bundle.entries().stream().filter(IssuerBundle.Entry::isCaRole).filter(e -> {
            if (keyHash != null) {
                return MessageDigest.isEqual(sha1(e.parsed().publicKeyInfo().getPublicKeyData().getBytes()), keyHash);
            }
            return rid.getName() != null && Arrays.equals(e.parsed().subjectDer(), der(rid.getName()));
        }).toList();
        if (!byResponder.isEmpty()) {
            return choose(bundle, byResponder, null, profileId, time, declared, "responderID");
        }
        return new IssuerResolution(IssuerResolution.Status.MISSING_INPUT, null,
                "OCSP responder is not a bundle CA; supply the target certificate to identify the issuing CA");
    }

    private IssuerResolution choose(IssuerBundle bundle, List<IssuerBundle.Entry> candidates, byte[] keyId, String profileId,
                                    Instant time, Optional<String> declared, String matchedOn) {
        if (candidates.isEmpty()) {
            return new IssuerResolution(IssuerResolution.Status.NOT_FOUND, null,
                    "no CA in approved bundle " + bundle.ref() + " matches the " + matchedOn);
        }
        List<IssuerBundle.Entry> c = candidates;
        if (keyId != null) {
            c = c.stream().filter(e -> CertUtil.ski(e.parsed()).map(s -> Arrays.equals(s, keyId)).orElse(false)).toList();
            if (c.isEmpty()) {
                return new IssuerResolution(IssuerResolution.Status.NOT_FOUND, null,
                        "authorityKeyIdentifier matches no CA key in bundle " + bundle.ref() + " with that name");
            }
        }
        if (declared.isPresent()) {
            String d = declared.get().toLowerCase(java.util.Locale.ROOT);
            Optional<IssuerBundle.Entry> named = bundle.entries().stream().filter(e -> e.sha256().equals(d)).findFirst();
            if (named.isEmpty()) {
                return new IssuerResolution(IssuerResolution.Status.SIGNER_MISMATCH, null, "declared signer " + d + " is not in approved bundle " + bundle.ref());
            }
            IssuerBundle.Entry n = named.get();
            Optional<IssuerBundle.Entry> match = c.stream().filter(e -> e.sameKey(n)).findFirst();
            if (match.isEmpty()) {
                return new IssuerResolution(IssuerResolution.Status.SIGNER_MISMATCH, null,
                        "declared signer " + d + " does not match the artifact's issuer name/authorityKeyIdentifier");
            }
            c = c.stream().filter(e -> e.sameKey(n)).toList();
        }
        // Group by public key: cross-certificates share the key and are not ambiguous.
        Map<String, List<IssuerBundle.Entry>> byKey = new LinkedHashMap<>();
        for (IssuerBundle.Entry e : c) {
            byKey.computeIfAbsent(java.util.HexFormat.of().formatHex(e.x509().getPublicKey().getEncoded()), k -> new ArrayList<>()).add(e);
        }
        if (byKey.size() > 1) {
            // Rollover with identical names and no AKI/declared signer: try to disambiguate by issuance window + authorisation.
            List<List<IssuerBundle.Entry>> eligible = byKey.values().stream()
                    .filter(g -> g.stream().anyMatch(e -> e.authorizedProfiles().contains(profileId) && e.windowContains(time))).toList();
            if (eligible.size() != 1) {
                return new IssuerResolution(IssuerResolution.Status.AMBIGUOUS, null, byKey.size()
                        + " distinct CA keys match the " + matchedOn + " and nothing disambiguates them (add authorityKeyIdentifier or declare signerCertSha256)");
            }
            byKey = Map.of("k", eligible.get(0));
        }
        List<IssuerBundle.Entry> group = byKey.values().iterator().next();
        List<IssuerBundle.Entry> authorized = group.stream().filter(e -> e.authorizedProfiles().contains(profileId)).toList();
        if (authorized.isEmpty()) {
            return new IssuerResolution(IssuerResolution.Status.NOT_AUTHORIZED, null, "CA " + group.get(0).name()
                    + " is not authorised for profile " + profileId + " in bundle " + bundle.ref());
        }
        List<IssuerBundle.Entry> inWindow = authorized.stream().filter(e -> e.windowContains(time)).toList();
        if (inWindow.isEmpty()) {
            return new IssuerResolution(IssuerResolution.Status.OUTSIDE_WINDOW, null, "CA " + authorized.get(0).name()
                    + " is outside its approved issuance window at " + time);
        }
        IssuerBundle.Entry primary = inWindow.stream().filter(e -> e.role() != IssuerBundle.Role.CROSS).findFirst().orElse(inWindow.get(0));
        List<X509Certificate> cross = group.stream().filter(e -> e != primary).map(IssuerBundle.Entry::x509).toList();
        List<X509Certificate> path = buildPath(bundle, primary.x509(), time);
        List<byte[]> responders = bundle.entries().stream().filter(e -> e.role() == IssuerBundle.Role.OCSP_RESPONDER)
                .filter(e -> Arrays.equals(e.parsed().issuerDer(), primary.parsed().subjectDer())).map(e -> e.parsed().der()).toList();
        List<nixi.leafchecker.model.ParsedCertificate> pscs = bundle.entries().stream().filter(e -> e.role() == IssuerBundle.Role.PRECERT_SIGNING)
                .filter(e -> Arrays.equals(e.parsed().issuerDer(), primary.parsed().subjectDer())).map(IssuerBundle.Entry::parsed).toList();
        IssuerContext ctx = new IssuerContext(primary.parsed(), primary.x509(), primary.sha256(), bundle.ref(),
                Set.copyOf(primary.authorizedProfiles()), path, cross, responders, pscs);
        return new IssuerResolution(IssuerResolution.Status.RESOLVED, ctx, "resolved " + primary.name() + " via " + matchedOn
                + (cross.isEmpty() ? "" : " (" + cross.size() + " cross-certificate(s) share the key)"));
    }

    /** Issuer..anchor path via JCA PKIX at {@code time}; empty list when no valid path exists. */
    public static List<X509Certificate> buildPath(IssuerBundle bundle, X509Certificate target, Instant time) {
        try {
            Set<TrustAnchor> anchors = bundle.anchors().stream().map(a -> new TrustAnchor(a, null)).collect(Collectors.toSet());
            if (anchors.isEmpty()) {
                return List.of();
            }
            for (X509Certificate a : bundle.anchors()) {
                if (a.equals(target)) {
                    a.checkValidity(Date.from(time));
                    return List.of(a);
                }
            }
            X509CertSelector sel = new X509CertSelector();
            sel.setCertificate(target);
            PKIXBuilderParameters params = new PKIXBuilderParameters(anchors, sel);
            params.setRevocationEnabled(false); // revocation of CA certs is checked by CRL/OCSP linting, never fetched here
            params.setDate(Date.from(time));
            List<X509Certificate> all = bundle.entries().stream().filter(IssuerBundle.Entry::isCaRole).map(IssuerBundle.Entry::x509).toList();
            params.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(all)));
            PKIXCertPathBuilderResult r = (PKIXCertPathBuilderResult) CertPathBuilder.getInstance("PKIX").build(params);
            List<X509Certificate> out = new ArrayList<>();
            r.getCertPath().getCertificates().forEach(c -> out.add((X509Certificate) c));
            out.add(r.getTrustAnchor().getTrustedCert());
            return List.copyOf(out);
        } catch (java.security.GeneralSecurityException | IllegalArgumentException e) {
            return List.of(); // no valid path: reported by LINK-PKIX-PATH
        }
    }

    static byte[] sha1(byte[] b) {
        try {
            return MessageDigest.getInstance("SHA-1").digest(b);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] der(org.bouncycastle.asn1.ASN1Encodable e) {
        return nixi.leafchecker.model.Der.encode(e);
    }

}
