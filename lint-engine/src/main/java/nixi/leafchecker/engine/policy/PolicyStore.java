package nixi.leafchecker.engine.policy;

import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicReference;

/** Holds the active snapshot. Reloads are validated in full before an atomic swap; in-flight requests keep their snapshot. */
public final class PolicyStore {
    private final PolicyLoader loader;
    private final Path dir;
    private final AtomicReference<PolicySnapshot> current = new AtomicReference<>();

    public PolicyStore(PolicyLoader loader, Path dir) throws PolicyException {
        this.loader = loader;
        this.dir = dir;
        current.set(loader.load(dir));
    }

    public PolicySnapshot current() {
        return current.get();
    }

    /** @return the new snapshot; on failure throws and the previous snapshot remains active */
    public synchronized PolicySnapshot reload() throws PolicyException {
        PolicySnapshot next = loader.load(dir);
        current.set(next);
        return next;
    }
}
