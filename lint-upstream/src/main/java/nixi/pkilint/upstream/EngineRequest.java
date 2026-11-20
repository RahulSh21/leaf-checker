package nixi.pkilint.upstream;

import nixi.pkilint.model.ArtifactType;
import nixi.pkilint.model.Form;

import java.util.Set;

/**
 * @param der             exact DER bytes of the artifact (TBS or signed)
 * @param engineProfile   upstream profile name (e.g. pkimetal "tbr_leaf_tlsserver_dv")
 * @param requiredLinters linters whose completion must be proven
 */
public record EngineRequest(ArtifactType type, Form form, byte[] der, String engineProfile, Set<String> requiredLinters) {
    public EngineRequest {
        der = der.clone();
        requiredLinters = Set.copyOf(requiredLinters);
    }
}
