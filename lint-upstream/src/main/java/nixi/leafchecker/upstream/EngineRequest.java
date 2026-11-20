package nixi.leafchecker.upstream;

import nixi.leafchecker.model.ArtifactType;
import nixi.leafchecker.model.Form;

import java.util.Set;

/**
 * @param der             exact DER bytes of the artifact (TBS or signed)
 * @param engineProfile   upstream profile name (e.g. "tbr_leaf_tlsserver_dv")
 * @param requiredLinters linters whose completion must be proven
 */
public record EngineRequest(ArtifactType type, Form form, byte[] der, String engineProfile, Set<String> requiredLinters) {
    public EngineRequest {
        der = der.clone();
        requiredLinters = Set.copyOf(requiredLinters);
    }
}
