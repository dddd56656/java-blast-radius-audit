package io.github.dddd56656.bra.model;

/**
 * Thrown when a topology manifest or policy fails schema validation.
 */
public final class ValidationException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    public ValidationException(String message) {
        super(message);
    }

    public ValidationException(String message, Throwable cause) {
        super(message, cause);
    }
}
