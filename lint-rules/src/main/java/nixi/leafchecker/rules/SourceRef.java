package nixi.leafchecker.rules;

/**
 * Citation of a governing source.
 *
 * @param document     e.g. "CA/B Forum TLS Baseline Requirements"
 * @param revision     e.g. "2.3.1 (git 3574ae80)"
 * @param section      e.g. "6.3.2"
 * @param effective    effective date stated by the source (ISO date) or null
 * @param verification VERIFIED_TEXT (checked against the source text), UNVERIFIED (not checked against full text),
 *                     or SYNTHETIC (demo-only, not a real requirement)
 */
public record SourceRef(String document, String revision, String section, String effective, Verification verification) {
    public enum Verification { VERIFIED_TEXT, UNVERIFIED, SYNTHETIC }

    public static SourceRef verified(String doc, String rev, String section, String effective) {
        return new SourceRef(doc, rev, section, effective, Verification.VERIFIED_TEXT);
    }

    // Revisions of sources whose text was read for this release (see docs/SOURCES.md).
    public static final String RFC5280 = "RFC 5280";
    public static final String RFC5280_REV = "May 2008 (+ RFC 6818, RFC 8398, RFC 8399, RFC 9549, RFC 9598 where cited)";
    public static final String BR = "CA/B Forum TLS Baseline Requirements";
    public static final String BR_REV = "2.3.1 (cabforum/servercert@3574ae80)";
    public static final String SBR = "CA/B Forum S/MIME Baseline Requirements";
    public static final String SBR_REV = "1.0.16 (cabforum/smime@466cb409)";
    public static final String CSBR = "CA/B Forum Code Signing Baseline Requirements";
    public static final String CSBR_REV = "3.11.0 (cabforum/code-signing@cbf97739)";
    public static final String CHROME_CT = "Chrome Certificate Transparency Policy";
    public static final String CHROME_CT_REV = "chromium/ct-policy@72e28560";
    public static final String RFC6962 = "RFC 6962";
    public static final String RFC6960 = "RFC 6960";
    public static final String RFC3161 = "RFC 3161";
    public static final String X690 = "ITU-T X.690 (DER)";

    public static SourceRef rfc5280(String section) {
        return new SourceRef(RFC5280, RFC5280_REV, section, "2008-05-01", Verification.UNVERIFIED);
    }

    public static SourceRef br(String section) {
        return verified(BR, BR_REV, section, null);
    }
}
