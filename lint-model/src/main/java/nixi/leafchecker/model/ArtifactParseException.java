package nixi.leafchecker.model;

/** The artifact bytes are not a valid artifact of the declared type/form. This is an artifact defect, not an API error. */
public final class ArtifactParseException extends Exception {
    public enum Code { EMPTY, TOO_LARGE, BAD_TRANSPORT_ENCODING, NOT_DER, TRAILING_DATA, STRUCTURE, TYPE_MISMATCH }

    private final Code code;

    public ArtifactParseException(Code code, String message) {
        super(message);
        this.code = code;
    }

    public ArtifactParseException(Code code, String message, Throwable cause) {
        super(message, cause);
        this.code = code;
    }

    public Code code() {
        return code;
    }
}
