package nixi.leafchecker.linking;

import nixi.leafchecker.rules.IssuerContext;

/** Result of resolving the signer for an artifact. */
public record IssuerResolution(Status status, IssuerContext issuer, String message) {
    public enum Status {
        /** Exactly one authorised signer key resolved. */
        RESOLVED,
        /** Linking is not applicable for this profile (e.g. self-signed root). */
        SELF_SIGNED,
        /** No CA in the approved bundle matches: confirmed violation. */
        NOT_FOUND,
        /** The workflow-declared signer does not match the artifact: confirmed violation. */
        SIGNER_MISMATCH,
        /** The matching CA is not authorised for this profile: confirmed violation. */
        NOT_AUTHORIZED,
        /** The matching CA is outside its issuance window (rollover): confirmed violation. */
        OUTSIDE_WINDOW,
        /** More than one distinct key could be the signer and nothing disambiguates: cannot complete. */
        AMBIGUOUS,
        /** Required linking input (e.g. target certificate) missing: cannot complete. */
        MISSING_INPUT,
        /** The artifact's linking data (e.g. authorityKeyIdentifier) is malformed: confirmed violation. */
        MALFORMED
    }

    public boolean blocking() {
        return switch (status) {
            case NOT_FOUND, SIGNER_MISMATCH, NOT_AUTHORIZED, OUTSIDE_WINDOW, MALFORMED -> true;
            default -> false;
        };
    }
}
