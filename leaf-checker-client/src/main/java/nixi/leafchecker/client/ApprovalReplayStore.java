package nixi.leafchecker.client;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Records approval ids ({@code jti}) that have been used to sign, so an approval authorizes exactly one signing
 * operation. {@link #consume} must be atomic. The in-memory implementation serves a single CA signing process; a
 * clustered CA must back this with a shared store whose insert fails on a duplicate key (for example a database table
 * with a unique constraint on jti, rows kept until expiry).
 */
public interface ApprovalReplayStore {
    /** @return true if {@code jti} was not used before and is now recorded until {@code expires}; false on reuse */
    boolean consume(String jti, Instant expires, Instant now);

    static ApprovalReplayStore inMemory() {
        return new InMemory();
    }

    final class InMemory implements ApprovalReplayStore {
        private final Map<String, Instant> used = new ConcurrentHashMap<>();

        @Override
        public boolean consume(String jti, Instant expires, Instant now) {
            if (used.size() > 1024) {
                used.values().removeIf(e -> e.isBefore(now));
            }
            return used.putIfAbsent(jti, expires) == null;
        }
    }
}
