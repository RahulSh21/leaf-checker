package nixi.leafchecker.rules;

import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Phase;
import nixi.leafchecker.model.Severity;

import java.util.List;
import java.util.Set;

/**
 * Static declaration of a rule. Profile overlays bind rules to profiles, choose parameters and may narrow severity
 * and effective dates per source; everything else is fixed here.
 *
 * @param id               stable ID, never reused
 * @param title            short description
 * @param sources          default governing sources (overlays add profile-specific citations)
 * @param basis            default effective-date basis
 * @param artifactTypes    artifact types the rule examines
 * @param phases           phases in which the rule runs
 * @param requiredContext  context the rule needs; when missing the rule is INDETERMINATE
 * @param optionalContext  context the rule uses when the profile requires it (declared per binding)
 * @param defaultSeverity  severity when an overlay does not override
 * @param profileScope     profile families the rule may be bound to ("*" for any)
 * @param tests            test methods that exercise the rule ("Class#method")
 */
public record RuleDescriptor(String id, String title, List<SourceRef> sources, EffectiveDateBasis basis,
                             Set<ArtifactType> artifactTypes, Set<Phase> phases, Set<ContextKey> requiredContext,
                             Set<ContextKey> optionalContext, Severity defaultSeverity, Set<String> profileScope,
                             List<String> tests) {
    public RuleDescriptor {
        sources = List.copyOf(sources);
        artifactTypes = Set.copyOf(artifactTypes);
        phases = Set.copyOf(phases);
        requiredContext = Set.copyOf(requiredContext);
        optionalContext = Set.copyOf(optionalContext);
        profileScope = Set.copyOf(profileScope);
        tests = List.copyOf(tests);
    }
}
