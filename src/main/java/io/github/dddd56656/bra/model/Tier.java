package io.github.dddd56656.bra.model;

import java.util.Locale;

/**
 * Criticality tier for nodes and workloads.
 */
public enum Tier {
    CORE("core"),
    SUPPORTING("supporting"),
    EXPERIMENTAL("experimental");

    private final String wire;

    Tier(String wire) {
        this.wire = wire;
    }

    public String wireName() {
        return wire;
    }

    public static Tier fromWire(String raw) {
        if (raw == null) {
            throw new ValidationException("Tier must not be null");
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        for (Tier tier : values()) {
            if (tier.wire.equals(norm)) {
                return tier;
            }
        }
        throw new ValidationException("Unknown tier: " + raw);
    }
}
