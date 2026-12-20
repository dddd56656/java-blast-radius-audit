package io.github.dddd56656.bra.model;

import java.time.LocalDate;
import java.util.List;

/**
 * Immutable node in a cloud/AI topology manifest.
 */
public record TopologyNode(
        String id,
        NodeType type,
        Tier tier,
        boolean aiFacing,
        boolean multiTenant,
        String provider,
        String orgId,
        String billingId,
        String projectId,
        List<String> scopes,
        Integer rotationDays,
        LocalDate expiresAt,
        boolean hasSpendLimit,
        boolean hasRateLimit,
        boolean hasAbuseFilter,
        Integer maxRetries,
        String backoff,
        String appealContact,
        String runbookUrl,
        boolean breakGlass,
        boolean dataEscapeHatch,
        boolean externalBackup,
        boolean perTenantQuota
) {
    public TopologyNode {
        scopes = List.copyOf(scopes);
    }

    public boolean isCoreWorkload() {
        return type == NodeType.WORKLOAD && tier == Tier.CORE;
    }

    public boolean isExperimentalOrNonCoreAiWorkload() {
        return type == NodeType.WORKLOAD
                && (tier == Tier.EXPERIMENTAL || (aiFacing && tier != Tier.CORE));
    }

    public boolean isCredential() {
        return type == NodeType.API_KEY || type == NodeType.SERVICE_ACCOUNT;
    }
}
