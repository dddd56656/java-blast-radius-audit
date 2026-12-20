package io.github.dddd56656.bra.graph;

import io.github.dddd56656.bra.model.EdgeKind;
import io.github.dddd56656.bra.model.NodeType;
import io.github.dddd56656.bra.model.TopologyEdge;
import io.github.dddd56656.bra.model.TopologyManifest;
import io.github.dddd56656.bra.model.TopologyNode;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Directed shared-fate graph, iterative Tarjan articulation-point detector,
 * and deterministic BFS blast-radius simulator.
 */
public final class BlastGraph {
    public record DomainScope(
            Set<String> projectIds,
            Set<String> billingIds,
            Set<String> orgIds,
            Set<String> providers
    ) {
        public DomainScope {
            projectIds = Collections.unmodifiableSet(new TreeSet<>(projectIds));
            billingIds = Collections.unmodifiableSet(new TreeSet<>(billingIds));
            orgIds = Collections.unmodifiableSet(new TreeSet<>(orgIds));
            providers = Collections.unmodifiableSet(new TreeSet<>(providers));
        }

        public boolean hasAnyLabel() {
            return !projectIds.isEmpty() || !billingIds.isEmpty() || !orgIds.isEmpty() || !providers.isEmpty();
        }

        public List<String> sharedDomainsWith(DomainScope other) {
            List<String> shared = new ArrayList<>();
            addIntersections(shared, "project_id", projectIds, other.projectIds);
            addIntersections(shared, "billing_id", billingIds, other.billingIds);
            addIntersections(shared, "org_id", orgIds, other.orgIds);
            addIntersections(shared, "provider", providers, other.providers);
            return shared;
        }

        private static void addIntersections(List<String> out, String label, Set<String> a, Set<String> b) {
            for (String v : a) {
                if (b.contains(v)) {
                    out.add(label + "=" + v);
                }
            }
        }
    }

    private record PropagationEdge(String target, EdgeKind kind) {
    }

    private final TopologyManifest manifest;
    private final Map<String, List<TopologyEdge>> outgoing;
    private final Map<String, List<TopologyEdge>> incoming;
    private final Map<String, List<PropagationEdge>> failureDependents;
    private final Map<String, List<String>> undirectedCoupling;
    private final Map<String, DomainScope> domains;
    private final List<String> sortedNodeIds;

    public BlastGraph(TopologyManifest manifest) {
        this.manifest = manifest;
        TreeSet<String> idSet = new TreeSet<>(manifest.nodesById().keySet());
        this.sortedNodeIds = List.copyOf(idSet);

        Map<String, List<TopologyEdge>> out = new LinkedHashMap<>();
        Map<String, List<TopologyEdge>> in = new LinkedHashMap<>();
        Map<String, List<PropagationEdge>> failDep = new LinkedHashMap<>();
        Map<String, TreeSet<String>> undirSets = new LinkedHashMap<>();
        for (String id : sortedNodeIds) {
            out.put(id, new ArrayList<>());
            in.put(id, new ArrayList<>());
            failDep.put(id, new ArrayList<>());
            undirSets.put(id, new TreeSet<>());
        }

        for (TopologyEdge edge : manifest.edges()) {
            out.get(edge.from()).add(edge);
            in.get(edge.to()).add(edge);
            if (edge.kind() != EdgeKind.FALLBACK_TO) {
                // If 'to' fails, 'from' is affected.
                failDep.get(edge.to()).add(new PropagationEdge(edge.from(), edge.kind()));
                if (edge.kind().isSymmetricSharedFate()) {
                    failDep.get(edge.from()).add(new PropagationEdge(edge.to(), edge.kind()));
                }
                undirSets.get(edge.from()).add(edge.to());
                undirSets.get(edge.to()).add(edge.from());
            }
        }

        Map<String, List<String>> undir = new LinkedHashMap<>();
        for (String id : sortedNodeIds) {
            undir.put(id, List.copyOf(undirSets.get(id)));
            failDep.get(id).sort((a, b) -> {
                int c = a.target().compareTo(b.target());
                return c != 0 ? c : a.kind().compareTo(b.kind());
            });
        }

        this.outgoing = out;
        this.incoming = in;
        this.failureDependents = failDep;
        this.undirectedCoupling = undir;
        this.domains = computeDomains();
    }

    public TopologyManifest manifest() {
        return manifest;
    }

    public List<TopologyEdge> outgoing(String nodeId) {
        return outgoing.getOrDefault(nodeId, List.of());
    }

    public List<TopologyEdge> incoming(String nodeId) {
        return incoming.getOrDefault(nodeId, List.of());
    }

    public DomainScope domainOf(String nodeId) {
        return domains.getOrDefault(nodeId, new DomainScope(Set.of(), Set.of(), Set.of(), Set.of()));
    }

    public List<String> fallbackTargets(String nodeId) {
        TreeSet<String> targets = new TreeSet<>();
        for (TopologyEdge edge : outgoing(nodeId)) {
            if (edge.kind() == EdgeKind.FALLBACK_TO) {
                targets.add(edge.to());
            }
        }
        return List.copyOf(targets);
    }

    public List<String> sharedDomains(String nodeA, String nodeB) {
        return domainOf(nodeA).sharedDomainsWith(domainOf(nodeB));
    }

    public boolean isIndependentFallback(String primaryId, String fallbackId) {
        if (primaryId.equals(fallbackId)) {
            return false;
        }
        DomainScope primary = domainOf(primaryId);
        DomainScope fallback = domainOf(fallbackId);
        if (!fallback.hasAnyLabel()) {
            return false;
        }
        return primary.sharedDomainsWith(fallback).isEmpty();
    }

    /**
     * Iterative (stack-safe) Tarjan articulation-point computation over the undirected coupling graph.
     * Safe for deep chains of 5000+ nodes without risking StackOverflowError.
     */
    public Set<String> findArticulationPoints() {
        int n = sortedNodeIds.size();
        if (n < 3) {
            return Set.of();
        }
        Map<String, Integer> indexOf = new HashMap<>(n * 2);
        for (int i = 0; i < n; i++) {
            indexOf.put(sortedNodeIds.get(i), i);
        }
        int[][] adj = new int[n][];
        for (int i = 0; i < n; i++) {
            List<String> nbrs = undirectedCoupling.get(sortedNodeIds.get(i));
            int[] arr = new int[nbrs.size()];
            for (int j = 0; j < nbrs.size(); j++) {
                arr[j] = indexOf.get(nbrs.get(j));
            }
            adj[i] = arr;
        }

        boolean[] isArticulation = findArticulationPointsIndexed(adj);
        TreeSet<String> result = new TreeSet<>();
        for (int i = 0; i < n; i++) {
            if (isArticulation[i]) {
                result.add(sortedNodeIds.get(i));
            }
        }
        return Collections.unmodifiableSet(result);
    }

    /**
     * Exposed package-private/public helper for verifying iterative Tarjan directly on adjacency arrays.
     */
    public static boolean[] findArticulationPointsIndexed(int[][] adj) {
        int n = adj.length;
        int[] disc = new int[n];
        int[] low = new int[n];
        int[] parent = new int[n];
        int[] childCount = new int[n];
        int[] nextIdx = new int[n];
        boolean[] isArticulation = new boolean[n];
        Arrays.fill(disc, -1);
        Arrays.fill(parent, -1);

        int timer = 0;
        Deque<Integer> stack = new ArrayDeque<>();
        for (int start = 0; start < n; start++) {
            if (disc[start] != -1) {
                continue;
            }
            disc[start] = timer;
            low[start] = timer;
            timer++;
            stack.push(start);

            while (!stack.isEmpty()) {
                int u = stack.peek();
                int idx = nextIdx[u];
                if (idx < adj[u].length) {
                    nextIdx[u] = idx + 1;
                    int v = adj[u][idx];
                    if (disc[v] == -1) {
                        parent[v] = u;
                        childCount[u]++;
                        disc[v] = timer;
                        low[v] = timer;
                        timer++;
                        stack.push(v);
                    } else if (v != parent[u]) {
                        if (disc[v] < low[u]) {
                            low[u] = disc[v];
                        }
                    }
                } else {
                    stack.pop();
                    int p = parent[u];
                    if (p != -1) {
                        if (low[u] < low[p]) {
                            low[p] = low[u];
                        }
                        if (parent[p] != -1 && low[u] >= disc[p]) {
                            isArticulation[p] = true;
                        }
                    }
                }
            }
            if (childCount[start] >= 2) {
                isArticulation[start] = true;
            }
        }
        return isArticulation;
    }

    /**
     * Counts how many distinct connected components of (G \ {cutNode}) contain at least one core workload.
     */
    public int coreComponentsSeparatedBy(String cutNode) {
        Set<String> visited = new HashSet<>();
        visited.add(cutNode);
        int componentsWithCore = 0;
        for (String neighbor : undirectedCoupling.getOrDefault(cutNode, List.of())) {
            if (visited.contains(neighbor)) {
                continue;
            }
            boolean hasCore = false;
            Deque<String> queue = new ArrayDeque<>();
            queue.add(neighbor);
            visited.add(neighbor);
            while (!queue.isEmpty()) {
                String curr = queue.poll();
                TopologyNode node = manifest.node(curr);
                if (node != null && node.isCoreWorkload()) {
                    hasCore = true;
                }
                for (String nxt : undirectedCoupling.getOrDefault(curr, List.of())) {
                    if (visited.add(nxt)) {
                        queue.add(nxt);
                    }
                }
            }
            if (hasCore) {
                componentsWithCore++;
            }
        }
        return componentsWithCore;
    }

    public int coreWorkloadFanIn(String nodeId) {
        int count = 0;
        Set<String> seen = new HashSet<>();
        for (TopologyEdge edge : incoming(nodeId)) {
            if (edge.kind() == EdgeKind.FALLBACK_TO) {
                continue;
            }
            TopologyNode src = manifest.node(edge.from());
            if (src != null && src.isCoreWorkload() && seen.add(src.id())) {
                count++;
            }
        }
        return count;
    }

    public SimulationResult simulateFault(String faultNodeId) {
        TopologyNode faultNode = manifest.node(faultNodeId);
        if (faultNode == null) {
            throw new IllegalArgumentException("Unknown fault node id: " + faultNodeId);
        }
        FaultKind kind = FaultKind.forNodeType(faultNode.type());
        Set<String> hardSeeds = computeHardSeeds(faultNode);

        // Phase 1: unconditional blast radius ignoring fallbacks, to determine which fallback targets stay alive.
        Set<String> unconditionalFailed = new TreeSet<>(hardSeeds);
        Deque<String> phase1 = new ArrayDeque<>(hardSeeds);
        while (!phase1.isEmpty()) {
            String curr = phase1.poll();
            for (PropagationEdge dep : failureDependents.getOrDefault(curr, List.of())) {
                if (unconditionalFailed.add(dep.target())) {
                    phase1.add(dep.target());
                }
            }
        }

        // Phase 2: BFS propagation honoring independent, alive fallback_to edges on soft dependencies.
        Set<String> affected = new TreeSet<>(hardSeeds);
        Deque<String> queue = new ArrayDeque<>(hardSeeds);
        TreeSet<String> usedFallbacks = new TreeSet<>();
        TreeSet<String> blockedFallbacks = new TreeSet<>();
        DomainScope faultScope = domainOf(faultNode.id());

        while (!queue.isEmpty()) {
            String failed = queue.poll();
            for (PropagationEdge dep : failureDependents.getOrDefault(failed, List.of())) {
                String candidate = dep.target();
                if (affected.contains(candidate)) {
                    continue;
                }
                if (dep.kind().isHardHostingEdge() || dep.kind().isSymmetricSharedFate()) {
                    affected.add(candidate);
                    queue.add(candidate);
                    continue;
                }
                List<String> fbs = fallbackTargets(candidate);
                if (!fbs.isEmpty()) {
                    String chosen = null;
                    for (String fb : fbs) {
                        boolean alive = !unconditionalFailed.contains(fb);
                        boolean indepFromPrimary = isIndependentFallback(candidate, fb);
                        boolean indepFromFault = domainOf(fb).sharedDomainsWith(faultScope).isEmpty();
                        if (alive && indepFromPrimary && indepFromFault) {
                            chosen = fb;
                            break;
                        } else {
                            String reason = !alive ? "target_down"
                                    : (!indepFromPrimary ? "shares_primary_domain" : "shares_fault_domain");
                            blockedFallbacks.add(candidate + "->" + fb + "(" + reason + ")");
                        }
                    }
                    if (chosen != null) {
                        usedFallbacks.add(candidate + "->" + chosen);
                        continue;
                    }
                }
                affected.add(candidate);
                queue.add(candidate);
            }
        }

        List<String> affectedCore = new ArrayList<>();
        List<String> survivingCore = new ArrayList<>();
        for (String id : sortedNodeIds) {
            TopologyNode node = manifest.node(id);
            if (node.isCoreWorkload()) {
                if (affected.contains(id)) {
                    affectedCore.add(id);
                } else {
                    survivingCore.add(id);
                }
            }
        }
        int totalCore = affectedCore.size() + survivingCore.size();
        double impactPct = totalCore == 0 ? 0.0 : round2((affectedCore.size() * 100.0) / totalCore);

        return new SimulationResult(
                faultNodeId,
                kind,
                List.copyOf(affected),
                List.copyOf(affectedCore),
                List.copyOf(survivingCore),
                totalCore,
                impactPct,
                List.copyOf(usedFallbacks),
                List.copyOf(blockedFallbacks)
        );
    }

    public SimulationSummary simulateAllFaults() {
        List<SimulationResult> results = new ArrayList<>();
        double maxPct = 0.0;
        List<String> worst = new ArrayList<>();
        for (String id : sortedNodeIds) {
            TopologyNode node = manifest.node(id);
            if (node.type() == NodeType.CONTACT) {
                continue;
            }
            SimulationResult res = simulateFault(id);
            results.add(res);
            if (res.coreImpactPct() > maxPct) {
                maxPct = res.coreImpactPct();
                worst.clear();
                worst.add(id);
            } else if (res.coreImpactPct() == maxPct && maxPct > 0.0) {
                worst.add(id);
            }
        }
        return new SimulationSummary(maxPct, worst, results);
    }

    private Set<String> computeHardSeeds(TopologyNode faultNode) {
        TreeSet<String> seeds = new TreeSet<>();
        seeds.add(faultNode.id());
        DomainScope faultScope = domainOf(faultNode.id());
        switch (faultNode.type()) {
            case PROJECT -> {
                for (String id : sortedNodeIds) {
                    if (!disjoint(domainOf(id).projectIds(), faultScope.projectIds())) {
                        seeds.add(id);
                    }
                }
            }
            case BILLING_ACCOUNT -> {
                for (String id : sortedNodeIds) {
                    if (!disjoint(domainOf(id).billingIds(), faultScope.billingIds())) {
                        seeds.add(id);
                    }
                }
            }
            case ORG -> {
                for (String id : sortedNodeIds) {
                    if (!disjoint(domainOf(id).orgIds(), faultScope.orgIds())) {
                        seeds.add(id);
                    }
                }
            }
            case PROVIDER -> {
                for (String id : sortedNodeIds) {
                    if (!disjoint(domainOf(id).providers(), faultScope.providers())) {
                        seeds.add(id);
                    }
                }
            }
            default -> {
                // Single-node fault root only
            }
        }
        return seeds;
    }

    private Map<String, DomainScope> computeDomains() {
        Map<String, Set<String>> proj = new LinkedHashMap<>();
        Map<String, Set<String>> bill = new LinkedHashMap<>();
        Map<String, Set<String>> org = new LinkedHashMap<>();
        Map<String, Set<String>> prov = new LinkedHashMap<>();

        for (TopologyNode n : manifest.nodes()) {
            Set<String> p = new TreeSet<>();
            Set<String> b = new TreeSet<>();
            Set<String> o = new TreeSet<>();
            Set<String> pr = new TreeSet<>();
            if (n.projectId() != null) {
                p.add(n.projectId());
            } else if (n.type() == NodeType.PROJECT) {
                p.add(n.id());
            }
            if (n.billingId() != null) {
                b.add(n.billingId());
            } else if (n.type() == NodeType.BILLING_ACCOUNT) {
                b.add(n.id());
            }
            if (n.orgId() != null) {
                o.add(n.orgId());
            } else if (n.type() == NodeType.ORG) {
                o.add(n.id());
            }
            if (n.provider() != null) {
                pr.add(n.provider());
            } else if (n.type() == NodeType.PROVIDER) {
                pr.add(n.id());
            }
            proj.put(n.id(), p);
            bill.put(n.id(), b);
            org.put(n.id(), o);
            prov.put(n.id(), pr);
        }

        // Fixed-point propagation along runs_in and billed_by edges (never fallback_to).
        boolean changed = true;
        int guard = sortedNodeIds.size() + 2;
        while (changed && guard-- > 0) {
            changed = false;
            for (TopologyEdge edge : manifest.edges()) {
                if (edge.kind() == EdgeKind.RUNS_IN) {
                    TopologyNode target = manifest.node(edge.to());
                    if (target.type() == NodeType.PROJECT) {
                        changed |= proj.get(edge.from()).addAll(proj.get(edge.to()));
                    }
                    if (target.type() == NodeType.PROJECT || target.type() == NodeType.ORG) {
                        changed |= org.get(edge.from()).addAll(org.get(edge.to()));
                        changed |= prov.get(edge.from()).addAll(prov.get(edge.to()));
                    }
                    if (target.type() == NodeType.PROJECT) {
                        changed |= bill.get(edge.from()).addAll(bill.get(edge.to()));
                    }
                } else if (edge.kind() == EdgeKind.BILLED_BY) {
                    changed |= bill.get(edge.from()).addAll(bill.get(edge.to()));
                    changed |= org.get(edge.from()).addAll(org.get(edge.to()));
                    changed |= prov.get(edge.from()).addAll(prov.get(edge.to()));
                }
            }
        }

        Map<String, DomainScope> resolved = new LinkedHashMap<>();
        for (String id : sortedNodeIds) {
            resolved.put(id, new DomainScope(proj.get(id), bill.get(id), org.get(id), prov.get(id)));
        }
        return Collections.unmodifiableMap(resolved);
    }

    public static boolean disjoint(Set<String> a, Set<String> b) {
        if (a.isEmpty() || b.isEmpty()) {
            return true;
        }
        for (String s : a) {
            if (b.contains(s)) {
                return false;
            }
        }
        return true;
    }

    public static double round2(double value) {
        return Math.round(value * 100.0) / 100.0;
    }

    public List<String> sortedNodeIds() {
        return sortedNodeIds;
    }
}
