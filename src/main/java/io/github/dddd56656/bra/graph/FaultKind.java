package io.github.dddd56656.bra.graph;

import io.github.dddd56656.bra.model.NodeType;

/**
 * Fault scenario category inferred from the fault root node type.
 */
public enum FaultKind {
    ORG_LOCK("org_lock"),
    BILLING_FREEZE("billing_freeze"),
    PROJECT_SUSPENSION("project_suspension"),
    CREDENTIAL_REVOKE("credential_revoke"),
    PROVIDER_OUTAGE("provider_outage"),
    SHARED_RESOURCE_FAILURE("shared_resource_failure"),
    BACKUP_FAILURE("backup_failure"),
    WORKLOAD_FAILURE("workload_failure");

    private final String wire;

    FaultKind(String wire) {
        this.wire = wire;
    }

    public String wireName() {
        return wire;
    }

    public static FaultKind forNodeType(NodeType type) {
        return switch (type) {
            case ORG -> ORG_LOCK;
            case BILLING_ACCOUNT -> BILLING_FREEZE;
            case PROJECT -> PROJECT_SUSPENSION;
            case API_KEY, SERVICE_ACCOUNT -> CREDENTIAL_REVOKE;
            case PROVIDER -> PROVIDER_OUTAGE;
            case SHARED_RESOURCE -> SHARED_RESOURCE_FAILURE;
            case BACKUP -> BACKUP_FAILURE;
            case WORKLOAD, CONTACT -> WORKLOAD_FAILURE;
        };
    }
}
