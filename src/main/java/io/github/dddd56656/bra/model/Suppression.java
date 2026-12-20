package io.github.dddd56656.bra.model;

import java.time.LocalDate;

/**
 * Time-boxed suppression rule entry in a policy file.
 */
public record Suppression(
        String ruleId,
        String nodeId,
        String reason,
        LocalDate expiresOn,
        String owner
) {
    public boolean isExpired(LocalDate asOfDate) {
        return asOfDate.isAfter(expiresOn);
    }

    public boolean matches(String findingRuleId, String findingNodeId) {
        return ruleId.equals(findingRuleId) && nodeId.equals(findingNodeId);
    }
}
