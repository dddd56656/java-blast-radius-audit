package io.github.dddd56656.bra.graph;

import java.util.List;

/**
 * Result of simulating a single fault root via deterministic BFS propagation.
 */
public record SimulationResult(
        String faultNode,
        FaultKind faultKind,
        List<String> affectedNodes,
        List<String> affectedCoreWorkloads,
        List<String> survivingCoreWorkloads,
        int totalCoreWorkloads,
        double coreImpactPct,
        List<String> usedFallbacks,
        List<String> blockedFallbacks
) {
    public SimulationResult {
        affectedNodes = List.copyOf(affectedNodes);
        affectedCoreWorkloads = List.copyOf(affectedCoreWorkloads);
        survivingCoreWorkloads = List.copyOf(survivingCoreWorkloads);
        usedFallbacks = List.copyOf(usedFallbacks);
        blockedFallbacks = List.copyOf(blockedFallbacks);
    }
}
