package nixi.leafchecker.upstream;

import java.util.Map;
import java.util.stream.Collectors;

/**
 * The only place that knows the external engine's upstream wire names, which its protocol requires. Everything else in
 * Leaf Checker uses neutral identifiers; the mapping to the upstream projects is documented in /NOTICE.
 */
public final class EngineProtocol {
    /** Engine identifier used in Leaf Checker policies, findings and reports. */
    public static final String ENGINE_ID = "external-engine";

    /** Name the upstream engine uses for its own meta/fatal findings. */
    private static final String UPSTREAM_SELF = "pkimetal";

    /** Upstream linter name -> neutral Leaf Checker identifier. Linters not listed keep their upstream name. */
    private static final Map<String, String> UPSTREAM_TO_NEUTRAL = Map.of(
            "zlint", "linter-a",
            "pkilint", "linter-b");
    private static final Map<String, String> NEUTRAL_TO_UPSTREAM = UPSTREAM_TO_NEUTRAL.entrySet().stream()
            .collect(Collectors.toUnmodifiableMap(Map.Entry::getValue, Map.Entry::getKey));

    private EngineProtocol() {}

    /** Upstream self name, for tests that construct raw engine responses. */
    static String upstreamSelf() {
        return UPSTREAM_SELF;
    }

    public static boolean isEngineSelf(String upstreamLinter) {
        return UPSTREAM_SELF.equals(upstreamLinter);
    }

    public static String toNeutral(String upstreamLinter) {
        return UPSTREAM_TO_NEUTRAL.getOrDefault(upstreamLinter, upstreamLinter);
    }

    public static String toUpstream(String neutralLinter) {
        return NEUTRAL_TO_UPSTREAM.getOrDefault(neutralLinter, neutralLinter);
    }
}
