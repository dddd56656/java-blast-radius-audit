package io.github.dddd56656.bra.report;

import io.github.dddd56656.bra.graph.BlastGraph;
import io.github.dddd56656.bra.model.Finding;
import io.github.dddd56656.bra.rules.AuditReport;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Compares baseline and candidate AuditReport instances to detect blast-radius regressions.
 */
public record ManifestDiff(
        String verdict,
        int baseFindingCount,
        int candidateFindingCount,
        int deltaFindingCount,
        double baseMaxCoreImpactPct,
        double candidateMaxCoreImpactPct,
        double maxCoreImpactDeltaPct,
        List<Finding> newFindings,
        List<Finding> resolvedFindings
) {
    public ManifestDiff {
        newFindings = List.copyOf(newFindings);
        resolvedFindings = List.copyOf(resolvedFindings);
    }

    public boolean isRegressed() {
        return "regressed".equals(verdict);
    }

    public static ManifestDiff compare(AuditReport base, AuditReport candidate) {
        Map<String, Finding> baseMap = indexByFingerprint(base.activeFindings());
        Map<String, Finding> candMap = indexByFingerprint(candidate.activeFindings());

        List<Finding> added = new ArrayList<>();
        for (Map.Entry<String, Finding> entry : candMap.entrySet()) {
            if (!baseMap.containsKey(entry.getKey())) {
                added.add(entry.getValue());
            }
        }
        List<Finding> resolved = new ArrayList<>();
        for (Map.Entry<String, Finding> entry : baseMap.entrySet()) {
            if (!candMap.containsKey(entry.getKey())) {
                resolved.add(entry.getValue());
            }
        }
        Collections.sort(added);
        Collections.sort(resolved);

        int baseCount = base.activeFindings().size();
        int candCount = candidate.activeFindings().size();
        int deltaCount = candCount - baseCount;
        double impactDelta = BlastGraph.round2(candidate.maxSingleFaultImpactPct() - base.maxSingleFaultImpactPct());

        String verdict;
        if (!added.isEmpty() || impactDelta > 0.0) {
            verdict = "regressed";
        } else if (!resolved.isEmpty() || impactDelta < 0.0) {
            verdict = "improved";
        } else {
            verdict = "unchanged";
        }

        return new ManifestDiff(
                verdict,
                baseCount,
                candCount,
                deltaCount,
                base.maxSingleFaultImpactPct(),
                candidate.maxSingleFaultImpactPct(),
                impactDelta,
                added,
                resolved
        );
    }

    private static Map<String, Finding> indexByFingerprint(List<Finding> findings) {
        Map<String, Finding> map = new LinkedHashMap<>();
        for (Finding f : findings) {
            map.putIfAbsent(f.fingerprint(), f);
        }
        return map;
    }
}
