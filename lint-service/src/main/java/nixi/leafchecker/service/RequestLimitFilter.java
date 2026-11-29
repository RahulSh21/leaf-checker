package nixi.leafchecker.service;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;

/**
 * Rejects request bodies larger than {@code nixi.lint.max-request-bytes} (413) before any parsing. Requests without a
 * valid bearer token get only {@code nixi.lint.max-unauthenticated-request-bytes}, so unauthenticated callers cannot
 * make the service buffer large bodies.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class RequestLimitFilter extends OncePerRequestFilter {
    private final int authenticatedMax;
    private final int unauthenticatedMax;
    private final java.util.List<LintProperties.Client> clients;

    public RequestLimitFilter(LintProperties p) {
        this.authenticatedMax = p.maxRequestBytes();
        this.unauthenticatedMax = Math.min(p.effectiveMaxUnauthenticatedRequestBytes(), p.maxRequestBytes());
        this.clients = p.clients() == null ? java.util.List.of() : p.clients();
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
        if (!"POST".equals(req.getMethod())) {
            chain.doFilter(req, res);
            return;
        }
        int max = SecurityConfig.authenticate(req.getHeader("Authorization"), clients).isPresent() ? authenticatedMax : unauthenticatedMax;
        long declared = req.getContentLengthLong();
        if (declared > max) {
            SecurityConfig.problem(res, 413, "REQUEST_TOO_LARGE", "request body exceeds " + max + " bytes");
            return;
        }
        InputStream in = req.getInputStream();
        byte[] body = in.readNBytes(max + 1);
        if (body.length > max) {
            SecurityConfig.problem(res, 413, "REQUEST_TOO_LARGE", "request body exceeds " + max + " bytes");
            return;
        }
        chain.doFilter(new Cached(req, body), res);
    }

    static final class Cached extends HttpServletRequestWrapper {
        private final byte[] body;

        Cached(HttpServletRequest r, byte[] body) {
            super(r);
            this.body = body;
        }

        @Override
        public ServletInputStream getInputStream() {
            ByteArrayInputStream b = new ByteArrayInputStream(body);
            return new ServletInputStream() {
                @Override public boolean isFinished() { return b.available() == 0; }
                @Override public boolean isReady() { return true; }
                @Override public void setReadListener(ReadListener l) { throw new UnsupportedOperationException(); }
                @Override public int read() { return b.read(); }
                @Override public int read(byte[] buf, int off, int len) { return b.read(buf, off, len); }
            };
        }

        @Override
        public int getContentLength() {
            return body.length;
        }

        @Override
        public long getContentLengthLong() {
            return body.length;
        }
    }
}
