package io.github.dddd56656.bra.model;

import java.util.Locale;

/**
 * Directed and shared-fate edge kinds in the topology graph.
 */
public enum EdgeKind {
    RUNS_IN("runs_in"),
    BILLED_BY("billed_by"),
    USES_KEY("uses_key"),
    USES_SA("uses_sa"),
    DEPENDS_ON("depends_on"),
    SHARES_VPC("shares_vpc"),
    SHARES_DATA("shares_data"),
    FALLBACK_TO("fallback_to");

    private final String wire;

    EdgeKind(String wire) {
        this.wire = wire;
    }

    public String wireName() {
        return wire;
    }

    public boolean isSymmetricSharedFate() {
        return this == SHARES_VPC || this == SHARES_DATA;
    }

    public boolean isHardHostingEdge() {
        return this == RUNS_IN || this == BILLED_BY;
    }

    public static EdgeKind fromWire(String raw) {
        if (raw == null) {
            throw new ValidationException("Edge kind must not be null");
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        for (EdgeKind kind : values()) {
            if (kind.wire.equals(norm)) {
                return kind;
            }
        }
        throw new ValidationException("Unknown edge kind: " + raw);
    }
}
