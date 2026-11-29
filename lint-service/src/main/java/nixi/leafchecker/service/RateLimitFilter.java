package nixi.leafchecker.service;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Per-caller token-bucket rate limiting: authenticated callers by client id ({@code nixi.lint.rate-limit-per-minute},
 * burst {@code rate-limit-burst}); unauthenticated requests by remote address ({@code unauthenticated-rate-limit-per-minute}).
 * Exceeding the limit returns 429 with Retry-After. Health probes are exempt. A value of 0 disables the limit.
 */
final class RateLimitFilter extends OncePerRequestFilter {
    static final int MAX_TRACKED = 10_000;

    private final double authPerSecond;
    private final double authBurst;
    private final double anonPerSecond;
    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();
    private final java.util.function.LongSupplier nanos;

    RateLimitFilter(LintProperties p) {
        this(p, System::nanoTime);
    }

    RateLimitFilter(LintProperties p, java.util.function.LongSupplier nanos) {
        this.authPerSecond = p.rateLimitPerMinute() / 60.0;
        this.authBurst = p.rateLimitBurst() > 0 ? p.rateLimitBurst() : Math.max(1, p.rateLimitPerMinute() / 6.0);
        this.anonPerSecond = p.unauthenticatedRateLimitPerMinute() / 60.0;
        this.nanos = nanos;
    }

    static final class Bucket {
        double tokens;
        long last;

        Bucket(double tokens, long last) {
            this.tokens = tokens;
            this.last = last;
        }
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest req) {
        return req.getRequestURI().startsWith("/actuator/health");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
        Authentication a = SecurityContextHolder.getContext().getAuthentication();
        boolean authenticated = a != null && a.isAuthenticated() && !(a instanceof org.springframework.security.authentication.AnonymousAuthenticationToken);
        double rate = authenticated ? authPerSecond : anonPerSecond;
        double burst = authenticated ? authBurst : Math.max(1, anonPerSecond * 10);
        if (rate <= 0) {
            chain.doFilter(req, res);
            return;
        }
        String key = authenticated ? "c:" + a.getName() : "a:" + req.getRemoteAddr();
        long now = nanos.getAsLong();
        if (buckets.size() > MAX_TRACKED) {
            buckets.clear(); // bounded memory; clearing only resets limits
        }
        Bucket b = buckets.computeIfAbsent(key, k -> new Bucket(burst, now));
        double wait;
        synchronized (b) {
            b.tokens = Math.min(burst, b.tokens + (now - b.last) / 1e9 * rate);
            b.last = now;
            if (b.tokens >= 1) {
                b.tokens -= 1;
                wait = 0;
            } else {
                wait = (1 - b.tokens) / rate;
            }
        }
        if (wait > 0) {
            res.setHeader("Retry-After", Long.toString((long) Math.ceil(wait)));
            SecurityConfig.problem(res, 429, "RATE_LIMITED", "request rate limit exceeded");
            return;
        }
        chain.doFilter(req, res);
    }
}
