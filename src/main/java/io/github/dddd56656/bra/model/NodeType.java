package io.github.dddd56656.bra.model;

import java.util.Locale;

/**
 * Supported topology node types.
 */
public enum NodeType {
    ORG("org"),
    BILLING_ACCOUNT("billing_account"),
    PROJECT("project"),
    WORKLOAD("workload"),
    API_KEY("api_key"),
    SERVICE_ACCOUNT("service_account"),
    SHARED_RESOURCE("shared_resource"),
    PROVIDER("provider"),
    BACKUP("backup"),
    CONTACT("contact");

    private final String wire;

    NodeType(String wire) {
        this.wire = wire;
    }

    public String wireName() {
        return wire;
    }

    public static NodeType fromWire(String raw) {
        if (raw == null) {
            throw new ValidationException("Node type must not be null");
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        for (NodeType type : values()) {
            if (type.wire.equals(norm)) {
                return type;
            }
        }
        throw new ValidationException("Unknown node type: " + raw);
    }
}
