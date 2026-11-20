package nixi.leafchecker.model;

/**
 * Workflow phase. PRE_SIGN gates the CA signing operation and requires {@link Form#TBS};
 * POST_SIGN gates release/publication of the signed artifact and requires {@link Form#SIGNED}.
 */
public enum Phase {
    PRE_SIGN(Form.TBS),
    POST_SIGN(Form.SIGNED);

    private final Form requiredForm;

    Phase(Form requiredForm) {
        this.requiredForm = requiredForm;
    }

    public Form requiredForm() {
        return requiredForm;
    }
}
