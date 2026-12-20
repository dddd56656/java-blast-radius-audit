package io.github.dddd56656.bra.rules;

import io.github.dddd56656.bra.model.Finding;
import io.github.dddd56656.bra.model.Severity;
import io.github.dddd56656.bra.model.Suppression;

import java.time.LocalDate;
import java.util.List;

/**
 * Aggregated result of running AuditEngine against a topology manifest and optional policy.
 */
public record AuditReport(
        String manifestSource,
        int schemaVersion,
        LocalDate asOfDate,
        int totalNodes,
        int totalEdges,
        int totalCoreWorkloads,
        List<Finding> activeFindings,
        List<Finding> suppressedFindings,
        List<Suppression> expiredSuppressions,
        List<String> articulationPoints,
        double maxSingleFaultImpactPct,
        List<String> worstFaultNodes
) {
    public AuditReport {
        activeFindings = List.copyOf(activeFindings);
        suppressedFindings = List.copyOf(suppressedFindings);
        expiredSuppressions = List.copyOf(expiredSuppressions);
        articulationPoints = List.copyOf(articulationPoints);
        worstFaultNodes = List.copyOf(worstFaultNodes);
    }

    public long errorCount() {
        return activeFindings.stream().filter(f -> f.severity() == Severity.ERROR).count();
    }

    public long warnCount() {
        return activeFindings.stream().filter(f -> f.severity() == Severity.WARN).count();
    }

    public boolean hasActiveFindings() {
        return !activeFindings.isEmpty();
    }
}
