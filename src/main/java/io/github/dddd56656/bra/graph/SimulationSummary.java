package io.github.dddd56656.bra.graph;

import java.util.List;

/**
 * Aggregated blast-radius simulation results across one or more fault roots.
 */
public record SimulationSummary(
        double maxSingleFaultImpactPct,
        List<String> worstFaultNodes,
        List<SimulationResult> results
) {
    public SimulationSummary {
        worstFaultNodes = List.copyOf(worstFaultNodes);
        results = List.copyOf(results);
    }
}
