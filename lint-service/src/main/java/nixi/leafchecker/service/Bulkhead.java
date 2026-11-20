package nixi.leafchecker.service;

import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.stereotype.Component;

import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

/** Bounded concurrency with a bounded wait; excess load is rejected (503) instead of queuing without limit. */
@Component
public class Bulkhead {
    private final Semaphore permits;
    private final long waitMillis;
    private final AtomicInteger waiting = new AtomicInteger();
    private final int maxWaiting;

    public Bulkhead(LintProperties p, MeterRegistry meters) {
        this.permits = new Semaphore(p.maxConcurrent(), true);
        this.waitMillis = p.queueWait().toMillis();
        this.maxWaiting = p.maxConcurrent() * 4;
        meters.gauge("nixi_lint_inflight", permits, s -> p.maxConcurrent() - s.availablePermits());
        meters.gauge("nixi_lint_waiting", waiting);
    }

    public static final class Rejected extends RuntimeException {
        Rejected(String m) {
            super(m);
        }
    }

    public <T> T run(Supplier<T> work) {
        if (waiting.incrementAndGet() > maxWaiting) {
            waiting.decrementAndGet();
            throw new Rejected("lint queue full");
        }
        boolean acquired;
        try {
            acquired = permits.tryAcquire(waitMillis, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new Rejected("interrupted while waiting");
        } finally {
            waiting.decrementAndGet();
        }
        if (!acquired) {
            throw new Rejected("no lint capacity within " + waitMillis + " ms");
        }
        try {
            return work.get();
        } finally {
            permits.release();
        }
    }
}
