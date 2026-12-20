package io.github.dddd56656.bra;

import io.github.dddd56656.bra.graph.BlastGraph;
import io.github.dddd56656.bra.graph.SimulationResult;
import io.github.dddd56656.bra.json.JsonParser;
import io.github.dddd56656.bra.model.ManifestValidator;
import io.github.dddd56656.bra.model.TopologyManifest;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BlastGraphTest {

    @Test
    void iterativeTarjanHandles5000NodeChainWithoutStackOverflow() {
        int n = 5000;
        int[][] adj = new int[n][];
        for (int i = 0; i < n; i++) {
            if (i == 0) {
                adj[i] = new int[]{1};
            } else if (i == n - 1) {
                adj[i] = new int[]{n - 2};
            } else {
                adj[i] = new int[]{i - 1, i + 1};
            }
        }
        boolean[] cuts = BlastGraph.findArticulationPointsIndexed(adj);
        assertFalse(cuts[0]);
        assertFalse(cuts[n - 1]);
        int cutCount = 0;
        for (int i = 1; i < n - 1; i++) {
            assertTrue(cuts[i], "Interior node " + i + " must be an articulation point");
            cutCount++;
        }
        assertEquals(n - 2, cutCount);
    }

    @Test
    void iterativeTarjanHandlesCycleBowtieAndRootStar() {
        // Triangle 0-1-2-0: no articulation points
        int[][] tri = {{1, 2}, {0, 2}, {0, 1}};
        boolean[] triCuts = BlastGraph.findArticulationPointsIndexed(tri);
        for (boolean c : triCuts) {
            assertFalse(c);
        }

        // Bowtie (0-1-2-0) joined at 2 to (2-3-4-2): only node 2 is cut vertex
        int[][] bowtie = {{1, 2}, {0, 2}, {0, 1, 3, 4}, {2, 4}, {2, 3}};
        boolean[] bowCuts = BlastGraph.findArticulationPointsIndexed(bowtie);
        assertFalse(bowCuts[0]);
        assertFalse(bowCuts[1]);
        assertTrue(bowCuts[2]);
        assertFalse(bowCuts[3]);
        assertFalse(bowCuts[4]);

        // Root star: 0 connected to 1, 2, 3 -> node 0 is cut vertex
        int[][] star = {{1, 2, 3}, {0}, {0}, {0}};
        boolean[] starCuts = BlastGraph.findArticulationPointsIndexed(star);
        assertTrue(starCuts[0]);
        assertFalse(starCuts[1]);
    }

    @Test
    void simulationHonorsIndependentFallbackOnDependencyOutageAndBlocksSameDomain() {
        String json = """
                {
                  "schema_version": 1,
                  "nodes": [
                    { "id": "prov-a", "type": "provider", "provider": "llm-a" },
                    { "id": "prov-b", "type": "provider", "provider": "llm-b", "org_id": "org-b", "project_id": "proj-b", "billing_id": "bill-b" },
                    { "id": "prov-a-fake", "type": "provider", "provider": "llm-a", "org_id": "org-a", "project_id": "proj-a2", "billing_id": "bill-a" },
                    { "id": "core-resilient", "type": "workload", "tier": "core", "provider": "aws", "org_id": "org-aws", "project_id": "proj-aws", "billing_id": "bill-aws" },
                    { "id": "core-fragile", "type": "workload", "tier": "core", "provider": "llm-a", "org_id": "org-a", "project_id": "proj-a", "billing_id": "bill-a" }
                  ],
                  "edges": [
                    { "from": "core-resilient", "to": "prov-a", "kind": "depends_on" },
                    { "from": "core-resilient", "to": "prov-b", "kind": "fallback_to" },
                    { "from": "core-fragile", "to": "prov-a", "kind": "depends_on" },
                    { "from": "core-fragile", "to": "prov-a-fake", "kind": "fallback_to" }
                  ]
                }
                """;
        TopologyManifest manifest = ManifestValidator.parseManifest(JsonParser.parse(json));
        BlastGraph graph = new BlastGraph(manifest);
        SimulationResult res = graph.simulateFault("prov-a");
        assertEquals(Set.of("core-resilient"), Set.copyOf(res.survivingCoreWorkloads()));
        assertEquals(Set.of("core-fragile"), Set.copyOf(res.affectedCoreWorkloads()));
        assertEquals(50.0, res.coreImpactPct(), 1e-6);
        assertEquals(1, res.usedFallbacks().size());
        assertTrue(res.usedFallbacks().get(0).contains("core-resilient->prov-b"));
    }

    @Test
    void simulationKillsHostedWorkloadWhenOwnProjectIsSuspended() {
        String json = """
                {
                  "schema_version": 1,
                  "nodes": [
                    { "id": "proj-a", "type": "project", "project_id": "p-a", "org_id": "o-a", "billing_id": "b-a", "provider": "gcp" },
                    { "id": "proj-b", "type": "project", "project_id": "p-b", "org_id": "o-b", "billing_id": "b-b", "provider": "aws" },
                    { "id": "core-a", "type": "workload", "tier": "core", "project_id": "p-a", "org_id": "o-a", "billing_id": "b-a", "provider": "gcp" },
                    { "id": "core-b", "type": "workload", "tier": "core", "project_id": "p-b", "org_id": "o-b", "billing_id": "b-b", "provider": "aws" }
                  ],
                  "edges": [
                    { "from": "core-a", "to": "proj-a", "kind": "runs_in" },
                    { "from": "core-b", "to": "proj-b", "kind": "runs_in" },
                    { "from": "core-a", "to": "core-b", "kind": "fallback_to" }
                  ]
                }
                """;
        TopologyManifest manifest = ManifestValidator.parseManifest(JsonParser.parse(json));
        BlastGraph graph = new BlastGraph(manifest);
        SimulationResult res = graph.simulateFault("proj-a");
        assertEquals(Set.of("core-a"), Set.copyOf(res.affectedCoreWorkloads()));
        assertEquals(Set.of("core-b"), Set.copyOf(res.survivingCoreWorkloads()));
        assertEquals(50.0, res.coreImpactPct(), 1e-6);
    }
}
