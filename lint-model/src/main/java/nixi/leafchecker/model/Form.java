package nixi.leafchecker.model;

/** Whether the submitted bytes are the to-be-signed structure or the complete signed structure. */
public enum Form {
    /** TBSCertificate, TBSCertList or OCSP ResponseData. */
    TBS,
    /** Certificate, CertificateList or OCSPResponse. */
    SIGNED
}
