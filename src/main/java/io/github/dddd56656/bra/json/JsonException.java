package io.github.dddd56656.bra.json;

/**
 * Thrown when input violates RFC 8259 syntax or parser safety bounds.
 */
public final class JsonException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    public JsonException(String message) {
        super(message);
    }

    public JsonException(String message, Throwable cause) {
        super(message, cause);
    }
}
