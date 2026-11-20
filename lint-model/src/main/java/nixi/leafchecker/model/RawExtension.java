package nixi.leafchecker.model;

/** An extension exactly as encoded, preserving order and duplicates. {@code value} is the extnValue OCTET STRING contents. */
public record RawExtension(String oid, boolean critical, boolean criticalExplicitlyEncodedFalse, byte[] value, int index) {
}
