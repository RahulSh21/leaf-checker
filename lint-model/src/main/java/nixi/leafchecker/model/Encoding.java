package nixi.leafchecker.model;

/** Transport encoding of the submitted artifact bytes. */
public enum Encoding {
    /** Base64 of the DER bytes (no PEM armour). */
    BASE64_DER,
    /** PEM armoured DER (exactly one block). */
    PEM,
    /** Raw DER bytes (CLI / library use only). */
    DER
}
