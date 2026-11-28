package nixi.leafchecker.rules;

import nixi.leafchecker.model.ParsedArtifact;
import nixi.leafchecker.model.ParsedCertificate;
import nixi.leafchecker.model.Phase;

import java.math.BigInteger;
import java.time.Instant;
import java.util.EnumMap;
import java.util.Map;
import java.util.Optional;

/** Immutable per-rule evaluation context. */
public final class RuleContext {
    private final ParsedArtifact artifact;
    private final Phase phase;
    private final Instant evaluationTime;
    private final RuleParams params;
    private final String profileId;
    private final Map<ContextKey, Object> context;

    public RuleContext(ParsedArtifact artifact, Phase phase, Instant evaluationTime, RuleParams params, String profileId,
                       Map<ContextKey, Object> context) {
        this.artifact = artifact;
        this.phase = phase;
        this.evaluationTime = evaluationTime;
        this.params = params;
        this.profileId = profileId;
        this.context = context.isEmpty() ? Map.of() : Map.copyOf(new EnumMap<>(context));
    }

    public RuleContext withParams(RuleParams p) {
        return new RuleContext(artifact, phase, evaluationTime, p, profileId, context);
    }

    public ParsedArtifact artifact() { return artifact; }
    public Phase phase() { return phase; }
    public Instant evaluationTime() { return evaluationTime; }
    public RuleParams params() { return params; }
    public String profileId() { return profileId; }

    public boolean has(ContextKey key) {
        return context.containsKey(key);
    }

    public Optional<Object> get(ContextKey key) {
        return Optional.ofNullable(context.get(key));
    }

    public Optional<IssuerContext> issuer() {
        return Optional.ofNullable((IssuerContext) context.get(ContextKey.ISSUER));
    }

    public Optional<ParsedCertificate> precertificate() {
        return Optional.ofNullable((ParsedCertificate) context.get(ContextKey.PRECERTIFICATE));
    }

    public Optional<ParsedCertificate> targetCertificate() {
        return Optional.ofNullable((ParsedCertificate) context.get(ContextKey.TARGET_CERTIFICATE));
    }

    public Optional<BigInteger> previousCrlNumber() {
        return Optional.ofNullable((BigInteger) context.get(ContextKey.PREVIOUS_CRL_NUMBER));
    }

    @SuppressWarnings("unchecked")
    public Optional<Map<String, Object>> approval() {
        return Optional.ofNullable((Map<String, Object>) context.get(ContextKey.APPROVAL));
    }

    public Optional<CtLogList> ctLogList() {
        return Optional.ofNullable((CtLogList) context.get(ContextKey.CT_LOG_LIST));
    }

    public ParsedCertificate cert() {
        return (ParsedCertificate) artifact;
    }
}
