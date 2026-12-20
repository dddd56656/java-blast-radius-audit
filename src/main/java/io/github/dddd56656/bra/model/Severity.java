package io.github.dddd56656.bra.model;

/**
 * Rule finding severity.
 */
public enum Severity {
    ERROR("ERROR", "error"),
    WARN("WARN", "warning");

    private final String label;
    private final String sarifLevel;

    Severity(String label, String sarifLevel) {
        this.label = label;
        this.sarifLevel = sarifLevel;
    }

    public String label() {
        return label;
    }

    public String sarifLevel() {
        return sarifLevel;
    }
}
