package io.github.dddd56656.bra.model;

import java.util.List;

/**
 * Validated suppression policy (schema version 1).
 */
public record Policy(int schemaVersion, List<Suppression> suppressions) {
    public static final int SUPPORTED_SCHEMA_VERSION = 1;

    public Policy {
        suppressions = List.copyOf(suppressions);
    }

    public static Policy empty() {
        return new Policy(SUPPORTED_SCHEMA_VERSION, List.of());
    }
}
