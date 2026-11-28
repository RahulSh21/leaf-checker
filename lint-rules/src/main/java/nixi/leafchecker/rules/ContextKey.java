package nixi.leafchecker.rules;

/** Inputs, beyond the artifact itself, that a rule needs to complete. */
public enum ContextKey {
    /** The issuing CA resolved from the immutable issuer bundle. */
    ISSUER,
    /** Outcome of issuer resolution (always supplied by the engine; see LINK-ISSUER-RESOLVED). */
    ISSUER_RESOLUTION,
    /** The signed precertificate corresponding to a final certificate. */
    PRECERTIFICATE,
    /** The certificate whose status an OCSP response asserts. */
    TARGET_CERTIFICATE,
    /** CRL number of the previously published CRL in the same scope. */
    PREVIOUS_CRL_NUMBER,
    /** Claims of the pre-sign approval that authorised the signing operation. */
    APPROVAL,
    /** Trusted CT log list pinned in the policy snapshot. */
    CT_LOG_LIST
}
