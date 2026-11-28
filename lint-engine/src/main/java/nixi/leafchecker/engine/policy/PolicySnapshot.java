package nixi.leafchecker.engine.policy;

import nixi.leafchecker.linking.IssuerBundle;
import nixi.leafchecker.rules.RuleRegistry;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;

/** Immutable, fully validated policy. Requests capture one snapshot and use it throughout. */
public record PolicySnapshot(String version, String sha256, Instant loadedAt, Map<String, Profile> profiles,
                             Map<String, Overlay> overlays, Map<String, IssuerBundle> bundles, RuleRegistry rules,
                             nixi.leafchecker.rules.CtLogList ctLogList) {
    public PolicySnapshot {
        profiles = Map.copyOf(profiles);
        overlays = Map.copyOf(overlays);
        bundles = Map.copyOf(bundles);
    }

    public Optional<Profile> profile(String id) {
        return Optional.ofNullable(profiles.get(id));
    }
}
