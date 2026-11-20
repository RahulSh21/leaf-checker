package nixi.leafchecker.upstream;

import java.util.List;
import java.util.Map;

/**
 * @param reachable       engine answered
 * @param version         engine version
 * @param linterVersions  available linters and versions (instances > 0)
 * @param profileProblems per engine profile, the reasons it cannot be served as configured (empty list = OK)
 */
public record EngineHealth(String engine, boolean reachable, String version, Map<String, String> linterVersions,
                           Map<String, List<String>> profileProblems, String error) {
    public boolean profileOk(String profile) {
        return reachable && profileProblems.getOrDefault(profile, List.of("profile not verified")).isEmpty();
    }
}
