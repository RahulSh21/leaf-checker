package nixi.leafchecker.engine;

import java.util.Set;

/** Authenticated caller. Roles: LINT (submit), APPROVE (may receive signing approvals), REPLAY (historic evaluation time), ADMIN. */
public record Caller(String id, Set<String> roles) {
    public static final String LINT = "LINT", APPROVE = "APPROVE", REPLAY = "REPLAY", ADMIN = "ADMIN";

    public Caller {
        roles = Set.copyOf(roles);
    }

    public boolean has(String role) {
        return roles.contains(role);
    }
}
