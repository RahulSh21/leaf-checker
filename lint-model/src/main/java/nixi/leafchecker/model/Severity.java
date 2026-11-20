package nixi.leafchecker.model;

/** Normalised severity. Whether a finding blocks is decided by the rule binding, not by severity alone. */
public enum Severity {
    FATAL, ERROR, WARNING, NOTICE, INFO;

    public boolean atLeast(Severity other) {
        return this.ordinal() <= other.ordinal();
    }
}
