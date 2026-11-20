package nixi.leafchecker.model;

import java.time.Instant;

/** A decoded X.509 Time preserving the original ASN.1 type and text. */
public record X509Time(Instant instant, boolean utcTime, String text) {
}
