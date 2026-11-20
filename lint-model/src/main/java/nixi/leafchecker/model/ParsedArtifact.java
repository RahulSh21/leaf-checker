package nixi.leafchecker.model;

/** Parsed view of an artifact. Every implementation keeps the original submitted bytes. */
public sealed interface ParsedArtifact permits ParsedCertificate, ParsedCrl, ParsedOcspResponse {
    ArtifactType type();

    Form form();

    /** Exact bytes as submitted (before transport decoding). */
    byte[] originalBytes();

    /** DER of the submitted structure (TBS or signed). */
    byte[] der();

    /** DER of the to-be-signed portion. */
    byte[] tbsDer();

    default String sha256() {
        return Hashes.sha256Hex(der());
    }

    default String tbsSha256() {
        return Hashes.sha256Hex(tbsDer());
    }
}
