package nixi.leafchecker.service;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import nixi.leafchecker.model.Hashes;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;

/**
 * Service-to-service authentication: bearer tokens whose SHA-256 is configured per client, mapped to roles.
 * Tokens are compared in constant time and never logged.
 */
@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http, LintProperties props) throws Exception {
        // CSRF protection is not applicable: the API is stateless (no session, no cookies) and every request carries an
        // explicit bearer token that a browser never attaches automatically.
        http.csrf(c -> c.disable())
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .httpBasic(h -> h.disable())
                .formLogin(f -> f.disable())
                .addFilterBefore(new BearerFilter(props.clients() == null ? List.of() : props.clients()), UsernamePasswordAuthenticationFilter.class)
                .addFilterAfter(new RateLimitFilter(props), BearerFilter.class)
                .headers(h -> h
                        .contentSecurityPolicy(c -> c.policyDirectives("default-src 'none'; frame-ancestors 'none'; base-uri 'none'"))
                        .referrerPolicy(r -> r.policy(org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER))
                        .frameOptions(f -> f.deny())
                        .crossOriginResourcePolicy(c -> c.policy(
                                org.springframework.security.web.header.writers.CrossOriginResourcePolicyHeaderWriter.CrossOriginResourcePolicy.SAME_ORIGIN))
                        .httpStrictTransportSecurity(t -> t.includeSubDomains(true).maxAgeInSeconds(31536000))
                        .cacheControl(c -> {}))
                .authorizeHttpRequests(a -> a
                        .dispatcherTypeMatchers(jakarta.servlet.DispatcherType.ERROR).permitAll()
                        .requestMatchers("/actuator/health", "/actuator/health/**").permitAll()
                        .requestMatchers(HttpMethod.GET, "/v1/openapi.yaml", "/v1/approval-keys").permitAll()
                        .requestMatchers("/actuator/prometheus").hasRole("ADMIN")
                        .requestMatchers("/v1/admin/**").hasRole("ADMIN")
                        .requestMatchers("/v1/**").hasRole("LINT")
                        .anyRequest().denyAll())
                .exceptionHandling(e -> e
                        .authenticationEntryPoint((req, res, ex) -> problem(res, 401, "UNAUTHENTICATED", "valid bearer token required"))
                        .accessDeniedHandler((req, res, ex) -> problem(res, 403, "FORBIDDEN", "caller lacks the required role")));
        return http.build();
    }

    static void problem(HttpServletResponse res, int status, String code, String msg) throws IOException {
        res.setStatus(status);
        res.setContentType("application/problem+json");
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setCharacterEncoding("UTF-8");
        String body = "{\"status\":" + status + ",\"code\":\"" + jsonEscape(code) + "\",\"message\":\"" + jsonEscape(msg) + "\"}";
        res.getOutputStream().write(body.getBytes(StandardCharsets.UTF_8));
    }

    /** Minimal JSON string escaping (quotes, backslash, control characters, and < > & so the body is inert as HTML). */
    static String jsonEscape(String s) {
        StringBuilder b = new StringBuilder(s.length() + 8);
        for (char ch : s.toCharArray()) {
            switch (ch) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                default -> {
                    if (ch < 0x20 || ch == '<' || ch == '>' || ch == '&') {
                        b.append(String.format("\\u%04x", (int) ch));
                    } else {
                        b.append(ch);
                    }
                }
            }
        }
        return b.toString();
    }

    /** Constant-time match of a bearer token against the configured SHA-256 hashes; every configured client is compared. */
    static java.util.Optional<LintProperties.Client> authenticate(String header, List<LintProperties.Client> clients) {
        if (header == null || header.length() > 4096 || !header.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return java.util.Optional.empty();
        }
        byte[] presented = HexFormat.of().parseHex(Hashes.sha256Hex(header.substring(7).trim().getBytes(StandardCharsets.UTF_8)));
        LintProperties.Client match = null;
        for (LintProperties.Client c : clients) {
            if (c.tokenSha256() != null && c.tokenSha256().length() == 64
                    && MessageDigest.isEqual(presented, HexFormat.of().parseHex(c.tokenSha256())) && match == null) {
                match = c;
            }
        }
        return java.util.Optional.ofNullable(match);
    }

    static final class BearerFilter extends OncePerRequestFilter {
        private final List<LintProperties.Client> clients;

        BearerFilter(List<LintProperties.Client> clients) {
            this.clients = clients;
        }

        @Override
        protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
            authenticate(req.getHeader("Authorization"), clients).ifPresent(c -> {
                var auth = new UsernamePasswordAuthenticationToken(c.id(), null,
                        c.roles().stream().map(r -> new SimpleGrantedAuthority("ROLE_" + r)).toList());
                SecurityContextHolder.getContext().setAuthentication(auth);
            });
            chain.doFilter(req, res);
        }
    }
}
