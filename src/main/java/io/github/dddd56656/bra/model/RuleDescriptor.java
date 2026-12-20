package io.github.dddd56656.bra.model;

/**
 * Metadata describing a deterministic blast-radius audit rule.
 */
public record RuleDescriptor(
        String id,
        Severity severity,
        String title,
        String description,
        String remediation,
        String helpUri
) {
}
