package nixi.leafchecker.model;

import java.util.Objects;

/** Submitted artifact. {@code original} holds the exact submitted bytes and is never modified. */
public record ArtifactInput(ArtifactType declaredType, Form form, Encoding encoding, byte[] original) {
    public ArtifactInput {
        Objects.requireNonNull(declaredType);
        Objects.requireNonNull(form);
        Objects.requireNonNull(encoding);
        Objects.requireNonNull(original);
        original = original.clone();
    }

    @Override
    public byte[] original() {
        return original.clone();
    }
}
