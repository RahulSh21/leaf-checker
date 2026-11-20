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
        List<Client> clients) {

    /** @param tokenSha256 hex SHA-256 of the bearer token; roles from {LINT, APPROVE, REPLAY, ADMIN} */
    public record Client(String id, String tokenSha256, Set<String> roles) {}
}
