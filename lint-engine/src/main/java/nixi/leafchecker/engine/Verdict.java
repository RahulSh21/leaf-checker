package nixi.leafchecker.engine;

/** FAIL: confirmed blocking violation. INDETERMINATE: none known but a required check did not complete. PASS: all required checks completed and passed. */
public enum Verdict { PASS, FAIL, INDETERMINATE }
