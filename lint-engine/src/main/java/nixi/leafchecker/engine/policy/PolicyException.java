package nixi.leafchecker.engine.policy;

/** Policy snapshot failed validation; the previous snapshot (if any) stays active. */
public final class PolicyException extends Exception {
    public PolicyException(String message) {
        super(message);
    }

    public PolicyException(String message, Throwable cause) {
        super(message, cause);
    }
}
