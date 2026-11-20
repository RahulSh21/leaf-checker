package nixi.leafchecker.upstream;

import nixi.leafchecker.model.Finding;

import java.util.List;
import java.util.Map;

/**
 * Result from one upstream engine call.
 *
 * @param completed        true only when the engine proved completion of every required linter with the requested profile
 * @param problems         reasons completion could not be proven (empty when completed)
 * @param linters          per-linter status
 */
public record EngineResult(String engine, String engineVersion, String requestedProfile, String selectedProfile,
                           boolean completed, List<String> problems, Map<String, LinterStatus> linters,
                           List<Finding> findings, long elapsedMillis) {
    public record LinterStatus(String name, String version, boolean used, boolean completed, boolean required, String problem) {}

    public EngineResult {
        problems = List.copyOf(problems);
        linters = Map.copyOf(linters);
        findings = List.copyOf(findings);
    }

    public static EngineResult unavailable(String engine, String profile, String problem, long elapsed) {
        return new EngineResult(engine, null, profile, null, false, List.of(problem), Map.of(), List.of(), elapsed);
    }
}
