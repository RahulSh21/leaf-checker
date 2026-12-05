package nixi.leafchecker.service;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.List;
import java.util.Set;

/**
 * Service configuration (prefix {@code nixi.lint}). Secrets are never configured in plain text: client tokens are
 * configured as SHA-256 hashes and the approval key is read from a file.
 */
@ConfigurationProperties(prefix = "nixi.lint")
public record LintProperties(
        String serviceId,
        String policyDir,
        String engineUrl,
        Duration engineConnectTimeout,
        Duration engineTimeout,
        Duration requestDeadline,
        int maxConcurrent,
        Duration queueWait,
        int maxRequestBytes,
        int maxArtifactBytes,
        Duration maxClockSkew,
        Duration approvalTtl,
        Duration postSignGrace,
        Set<String> allowedActivations,
        String approvalKeyFile,
        boolean allowEphemeralApprovalKey,
        String auditFile,
        List<Client> clients,
        int maxCrlBytes,
        int maxUnauthenticatedRequestBytes,
        int rateLimitPerMinute,
        int rateLimitBurst,
        int unauthenticatedRateLimitPerMinute,
        String approvalPkcs11Config,
        String approvalPkcs11PinFile,
        String approvalPkcs11KeyAlias,
        boolean approvalPkcs11AllowUnprotectedKey) {

    public boolean approvalKeyInHsm() {
        return approvalPkcs11Config != null && !approvalPkcs11Config.isBlank();
    }

    public int effectiveMaxCrlBytes() {
        return maxCrlBytes > 0 ? maxCrlBytes : maxArtifactBytes;
    }

    public int effectiveMaxUnauthenticatedRequestBytes() {
        return maxUnauthenticatedRequestBytes > 0 ? maxUnauthenticatedRequestBytes : 4096;
    }

    /** @param tokenSha256 hex SHA-256 of the bearer token; roles from {LINT, APPROVE, REPLAY, ADMIN} */
    public record Client(String id, String tokenSha256, Set<String> roles) {}
}
