package nixi.leafchecker.engine;

/** The API request itself is invalid (as opposed to an invalid artifact, which yields a FAIL decision). */
public final class RequestException extends RuntimeException {
    private final String code;
    private final int httpStatus;

    public RequestException(String code, int httpStatus, String message) {
        super(message);
        this.code = code;
        this.httpStatus = httpStatus;
    }

    public String code() {
        return code;
    }

    public int httpStatus() {
        return httpStatus;
    }

    public static RequestException bad(String code, String msg) {
        return new RequestException(code, 400, msg);
    }
}
