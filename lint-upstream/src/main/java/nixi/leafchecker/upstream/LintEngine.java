package nixi.leafchecker.upstream;

import java.time.Duration;

/** An upstream linting engine. Implementations must never report {@code completed=true} without proof. */
public interface LintEngine {
    String name();

    EngineResult lint(EngineRequest request, Duration timeout);

    /** Verifies at startup / on demand that the engine serves the given profile with the given linters. */
    EngineHealth verify(java.util.Map<String, java.util.Set<String>> profileToRequiredLinters, Duration timeout);
}
