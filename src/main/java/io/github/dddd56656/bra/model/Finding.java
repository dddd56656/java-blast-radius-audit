package io.github.dddd56656.bra.model;

import java.time.LocalDate;
import java.util.Objects;

/**
 * Immutable audit finding produced by a rule evaluation.
 */
public record Finding(
        String ruleId,
        Severity severity,
        String nodeId,
        String message,
        String evidence,
        boolean suppressed,
        String suppressionOwner,
        String suppressionReason,
        LocalDate suppressionExpiresOn
) implements Comparable<Finding> {
    public Finding(String ruleId, Severity severity, String nodeId, String message, String evidence) {
        this(ruleId, severity, nodeId, message, evidence, false, null, null, null);
    }

    public Finding withSuppression(Suppression suppression) {
        return new Finding(
                ruleId,
                severity,
                nodeId,
                message,
                evidence,
                true,
                suppression.owner(),
                suppression.reason(),
                suppression.expiresOn()
        );
    }

    public String fingerprint() {
        return ruleId + "::" + nodeId;
    }

    @Override
    public int compareTo(Finding other) {
        int c = this.ruleId.compareTo(other.ruleId);
        if (c != 0) {
            return c;
        }
        c = this.nodeId.compareTo(other.nodeId);
        if (c != 0) {
            return c;
        }
        return Objects.compare(this.evidence, other.evidence, String::compareTo);
    }
}
