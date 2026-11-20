package nixi.leafchecker.rules;

/** Which time a source's effective date is compared against. */
public enum EffectiveDateBasis {
    /** Certificate notBefore (bounded by the backdating rule against the trusted issuance time). */
    NOT_BEFORE,
    /** Trusted workflow time resolved for the request. */
    ISSUANCE_TIME,
    /** CRL thisUpdate. */
    THIS_UPDATE,
    /** OCSP producedAt. */
    PRODUCED_AT
}
