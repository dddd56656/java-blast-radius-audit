package io.github.dddd56656.bra.rules;

import io.github.dddd56656.bra.graph.BlastGraph;
import io.github.dddd56656.bra.graph.SimulationSummary;
import io.github.dddd56656.bra.model.EdgeKind;
import io.github.dddd56656.bra.model.Finding;
import io.github.dddd56656.bra.model.NodeType;
import io.github.dddd56656.bra.model.Policy;
import io.github.dddd56656.bra.model.Severity;
import io.github.dddd56656.bra.model.Suppression;
import io.github.dddd56656.bra.model.Tier;
import io.github.dddd56656.bra.model.TopologyEdge;
import io.github.dddd56656.bra.model.TopologyManifest;
import io.github.dddd56656.bra.model.TopologyNode;

import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;

/**
 * Deterministic evaluator for rules BRA001..BRA012 with time-boxed policy suppression handling.
 */
public final class AuditEngine {
    private static final Set<String> OVERBROAD_SCOPES = Set.of(
            "*", "owner", "editor", "admin", "roles/owner", "roles/editor", "roles/admin"
    );
    private static final int MAX_ROTATION_DAYS = 90;
    private static final int MAX_SAFE_RETRIES = 5;

    private AuditEngine() {
    }

    public static AuditReport audit(TopologyManifest manifest, String manifestSource, Policy policy) {
        return audit(manifest, manifestSource, policy, LocalDate.now(ZoneOffset.UTC));
    }

    public static AuditReport audit(
            TopologyManifest manifest,
            String manifestSource,
            Policy policy,
            LocalDate asOfDate
    ) {
        Policy effectivePolicy = policy == null ? Policy.empty() : policy;
        BlastGraph graph = new BlastGraph(manifest);
        SimulationSummary sim = graph.simulateAllFaults();
        Set<String> articulationPoints = graph.findArticulationPoints();

        List<Finding> rawFindings = new ArrayList<>();
        List<TopologyNode> nodes = manifest.nodes();
        List<TopologyNode> coreWorkloads = manifest.coreWorkloads();
        List<TopologyNode> riskyAiOrExp = nodes.stream()
                .filter(TopologyNode::isExperimentalOrNonCoreAiWorkload)
                .toList();

        // BRA001: Core production workload shares project_id with experimental/high-risk AI workload
        for (TopologyNode core : coreWorkloads) {
            Set<String> coreProjects = graph.domainOf(core.id()).projectIds();
            TreeSet<String> offenders = new TreeSet<>();
            for (TopologyNode exp : riskyAiOrExp) {
                if (exp.id().equals(core.id())) {
                    continue;
                }
                if (!BlastGraph.disjoint(coreProjects, graph.domainOf(exp.id()).projectIds())) {
                    offenders.add(exp.id());
                }
            }
            if (!offenders.isEmpty()) {
                rawFindings.add(new Finding(
                        "BRA001", Severity.ERROR, core.id(),
                        "Core workload '" + core.id() + "' shares project with experimental/AI workload(s): " + String.join(", ", offenders),
                        "shared_projects=" + coreProjects + "; coupled_workloads=" + offenders
                ));
            }
        }

        // BRA002: Core workload shares billing_account with experimental/high-risk AI workload
        for (TopologyNode core : coreWorkloads) {
            Set<String> coreBilling = graph.domainOf(core.id()).billingIds();
            TreeSet<String> offenders = new TreeSet<>();
            for (TopologyNode exp : riskyAiOrExp) {
                if (exp.id().equals(core.id())) {
                    continue;
                }
                if (!BlastGraph.disjoint(coreBilling, graph.domainOf(exp.id()).billingIds())) {
                    offenders.add(exp.id());
                }
            }
            if (!offenders.isEmpty()) {
                rawFindings.add(new Finding(
                        "BRA002", Severity.ERROR, core.id(),
                        "Core workload '" + core.id() + "' shares billing account with experimental/AI workload(s): " + String.join(", ", offenders),
                        "shared_billing=" + coreBilling + "; coupled_workloads=" + offenders
                ));
            }
        }

        // BRA003 & BRA004: Credentials
        for (TopologyNode node : nodes) {
            if (!node.isCredential()) {
                continue;
            }
            List<String> broadScopes = new ArrayList<>();
            for (String scope : node.scopes()) {
                String norm = scope.trim().toLowerCase(Locale.ROOT);
                if (OVERBROAD_SCOPES.contains(norm) || norm.endsWith(".*") || norm.endsWith("/*")) {
                    broadScopes.add(scope);
                }
            }
            boolean usedByCore = false;
            boolean usedByExp = false;
            for (TopologyEdge edge : graph.incoming(node.id())) {
                if (edge.kind() == EdgeKind.USES_KEY || edge.kind() == EdgeKind.USES_SA) {
                    TopologyNode user = manifest.node(edge.from());
                    if (user != null) {
                        if (user.isCoreWorkload()) {
                            usedByCore = true;
                        }
                        if (user.tier() == Tier.EXPERIMENTAL) {
                            usedByExp = true;
                        }
                    }
                }
            }
            if (!broadScopes.isEmpty() || (usedByCore && usedByExp)) {
                List<String> reasons = new ArrayList<>();
                if (!broadScopes.isEmpty()) {
                    reasons.add("overbroad_scopes=" + broadScopes);
                }
                if (usedByCore && usedByExp) {
                    reasons.add("reused_across_core_and_experimental");
                }
                rawFindings.add(new Finding(
                        "BRA003", Severity.ERROR, node.id(),
                        "Credential '" + node.id() + "' violates least-privilege or tier isolation",
                        String.join("; ", reasons)
                ));
            }

            List<String> expiryIssues = new ArrayList<>();
            if (node.expiresAt() == null) {
                expiryIssues.add("missing_expires_at");
            }
            if (node.rotationDays() == null) {
                expiryIssues.add("missing_rotation_days");
            } else if (node.rotationDays() > MAX_ROTATION_DAYS) {
                expiryIssues.add("rotation_days=" + node.rotationDays() + ">" + MAX_ROTATION_DAYS);
            }
            if (!expiryIssues.isEmpty()) {
                rawFindings.add(new Finding(
                        "BRA004", Severity.WARN, node.id(),
                        "Credential '" + node.id() + "' is long-lived or non-expiring",
                        String.join("; ", expiryIssues)
                ));
            }
        }

        // BRA005: AI-facing workload missing spend limit, rate limit, or abuse filter
        for (TopologyNode node : nodes) {
            if (node.type() == NodeType.WORKLOAD && node.aiFacing()) {
                List<String> missing = new ArrayList<>();
                if (!node.hasSpendLimit()) {
                    missing.add("spend_limit");
                }
                if (!node.hasRateLimit()) {
                    missing.add("rate_limit");
                }
                if (!node.hasAbuseFilter()) {
                    missing.add("abuse_filter");
                }
                if (!missing.isEmpty()) {
                    rawFindings.add(new Finding(
                            "BRA005", Severity.ERROR, node.id(),
                            "AI-facing workload '" + node.id() + "' lacks required guardrails: " + String.join(", ", missing),
                            "missing=" + missing
                    ));
                }
            }
        }

        // BRA006: Core workload has no fallback_to edge to an independent target
        for (TopologyNode core : coreWorkloads) {
            boolean hasIndependent = false;
            for (String fb : graph.fallbackTargets(core.id())) {
                if (graph.isIndependentFallback(core.id(), fb)) {
                    hasIndependent = true;
                    break;
                }
            }
            if (!hasIndependent) {
                rawFindings.add(new Finding(
                        "BRA006", Severity.WARN, core.id(),
                        "Core workload '" + core.id() + "' lacks an independent fallback_to target",
                        "fallback_targets=" + graph.fallbackTargets(core.id())
                ));
            }
        }

        // BRA007: False redundancy (fallback_to shares failure domain with primary)
        for (TopologyEdge edge : manifest.edges()) {
            if (edge.kind() != EdgeKind.FALLBACK_TO) {
                continue;
            }
            List<String> shared = graph.sharedDomains(edge.from(), edge.to());
            if (!shared.isEmpty()) {
                rawFindings.add(new Finding(
                        "BRA007", Severity.ERROR, edge.from(),
                        "Fallback '" + edge.from() + " -> " + edge.to() + "' shares failure domain(s): " + String.join(", ", shared),
                        "target=" + edge.to() + "; shared=" + shared
                ));
            }
        }

        // BRA008: Tarjan articulation point separating >= 2 core workloads or shared infra hub with fan-in >= 2
        for (String nodeId : graph.sortedNodeIds()) {
            TopologyNode node = manifest.node(nodeId);
            boolean isCut = articulationPoints.contains(nodeId);
            int coreComps = isCut ? graph.coreComponentsSeparatedBy(nodeId) : 0;
            int coreFanIn = graph.coreWorkloadFanIn(nodeId);
            boolean isSharedInfraHub = (node.type() == NodeType.SHARED_RESOURCE
                    || node.type() == NodeType.API_KEY
                    || node.type() == NodeType.SERVICE_ACCOUNT
                    || node.type() == NodeType.PROJECT
                    || node.type() == NodeType.BILLING_ACCOUNT
                    || node.type() == NodeType.ORG) && coreFanIn >= 2;

            if ((isCut && coreComps >= 2) || isSharedInfraHub) {
                List<String> evidence = new ArrayList<>();
                if (isCut && coreComps >= 2) {
                    evidence.add("articulation_point=true; core_components_separated=" + coreComps);
                }
                if (isSharedInfraHub) {
                    evidence.add("core_fan_in=" + coreFanIn);
                }
                rawFindings.add(new Finding(
                        "BRA008", Severity.WARN, nodeId,
                        "Node '" + nodeId + "' is a shared single point of failure coupling multiple core workloads",
                        String.join("; ", evidence)
                ));
            }
        }

        // BRA009: Multi-tenant workload lacks per-tenant quota or project/key bulkhead
        for (TopologyNode node : nodes) {
            if (node.type() == NodeType.WORKLOAD && node.multiTenant()) {
                List<String> issues = new ArrayList<>();
                if (!node.perTenantQuota()) {
                    issues.add("missing_per_tenant_quota");
                }
                Set<String> myProjects = graph.domainOf(node.id()).projectIds();
                TreeSet<String> projectPeers = new TreeSet<>();
                for (TopologyNode other : nodes) {
                    if (other.type() == NodeType.WORKLOAD && !other.id().equals(node.id())) {
                        if (!BlastGraph.disjoint(myProjects, graph.domainOf(other.id()).projectIds())) {
                            projectPeers.add(other.id());
                        }
                    }
                }
                if (!projectPeers.isEmpty()) {
                    issues.add("shared_project_with=" + projectPeers);
                }
                TreeSet<String> sharedKeys = new TreeSet<>();
                for (TopologyEdge edge : graph.outgoing(node.id())) {
                    if (edge.kind() == EdgeKind.USES_KEY) {
                        for (TopologyEdge keyIn : graph.incoming(edge.to())) {
                            if (keyIn.kind() == EdgeKind.USES_KEY && !keyIn.from().equals(node.id())) {
                                sharedKeys.add(edge.to() + "(with:" + keyIn.from() + ")");
                            }
                        }
                    }
                }
                if (!sharedKeys.isEmpty()) {
                    issues.add("shared_api_keys=" + sharedKeys);
                }
                if (!issues.isEmpty()) {
                    rawFindings.add(new Finding(
                            "BRA009", Severity.ERROR, node.id(),
                            "Multi-tenant workload '" + node.id() + "' lacks bulkhead isolation or per-tenant quota",
                            String.join("; ", issues)
                    ));
                }
            }
        }

        // BRA010: Org/project lacks appeal_contact, runbook_url, or independent out-of-org break_glass
        for (TopologyNode node : nodes) {
            if (node.type() == NodeType.ORG || node.type() == NodeType.PROJECT) {
                List<String> missing = new ArrayList<>();
                if (node.appealContact() == null) {
                    missing.add("appeal_contact");
                }
                if (node.runbookUrl() == null) {
                    missing.add("runbook_url");
                }
                boolean hasOutOfOrgBreakGlass = node.breakGlass() || hasOutOfOrgBreakGlassEdge(node, graph, manifest);
                if (!hasOutOfOrgBreakGlass) {
                    missing.add("out_of_org_break_glass");
                }
                if (!missing.isEmpty()) {
                    rawFindings.add(new Finding(
                            "BRA010", Severity.WARN, node.id(),
                            node.type().wireName() + " '" + node.id() + "' lacks suspension readiness: " + String.join(", ", missing),
                            "missing=" + missing
                    ));
                }
            }
        }

        // BRA011: Retry storm / ToS escalation risk on AI-facing or external-API workload
        for (TopologyNode node : nodes) {
            if (node.type() != NodeType.WORKLOAD) {
                continue;
            }
            boolean externalApi = node.aiFacing() || graph.outgoing(node.id()).stream()
                    .anyMatch(e -> e.kind() == EdgeKind.DEPENDS_ON
                            && manifest.node(e.to()).type() == NodeType.PROVIDER);
            if (!externalApi) {
                continue;
            }
            List<String> issues = new ArrayList<>();
            if (node.maxRetries() != null && node.maxRetries() > MAX_SAFE_RETRIES) {
                issues.add("max_retries=" + node.maxRetries() + ">" + MAX_SAFE_RETRIES);
            }
            if (node.backoff() == null || "none".equals(node.backoff())) {
                issues.add("backoff=" + (node.backoff() == null ? "missing" : "none"));
            }
            if (!issues.isEmpty()) {
                rawFindings.add(new Finding(
                        "BRA011", Severity.WARN, node.id(),
                        "Workload '" + node.id() + "' has retry-storm / ToS-escalation risk",
                        String.join("; ", issues)
                ));
            }
        }

        // BRA012: Backup/audit-log/DNS escape hatch coupled to primary project/org or lacks data_escape_hatch=true
        TreeSet<String> coreProjects = new TreeSet<>();
        TreeSet<String> coreOrgs = new TreeSet<>();
        for (TopologyNode core : coreWorkloads) {
            coreProjects.addAll(graph.domainOf(core.id()).projectIds());
            coreOrgs.addAll(graph.domainOf(core.id()).orgIds());
        }
        for (TopologyNode node : nodes) {
            if (node.type() != NodeType.BACKUP) {
                continue;
            }
            List<String> issues = new ArrayList<>();
            if (!node.dataEscapeHatch()) {
                issues.add("data_escape_hatch=false");
            }
            BlastGraph.DomainScope scope = graph.domainOf(node.id());
            if (!BlastGraph.disjoint(scope.projectIds(), coreProjects)) {
                issues.add("shares_primary_project=" + intersect(scope.projectIds(), coreProjects));
            }
            if (!BlastGraph.disjoint(scope.orgIds(), coreOrgs)) {
                issues.add("shares_primary_org=" + intersect(scope.orgIds(), coreOrgs));
            }
            if (!issues.isEmpty()) {
                rawFindings.add(new Finding(
                        "BRA012", Severity.ERROR, node.id(),
                        "Backup/escape-hatch node '" + node.id() + "' is coupled to primary domain or missing escape hatch flag",
                        String.join("; ", issues)
                ));
            }
        }

        Collections.sort(rawFindings);

        List<Suppression> activeSuppressions = new ArrayList<>();
        List<Suppression> expiredSuppressions = new ArrayList<>();
        for (Suppression s : effectivePolicy.suppressions()) {
            if (s.isExpired(asOfDate)) {
                expiredSuppressions.add(s);
            } else {
                activeSuppressions.add(s);
            }
        }

        List<Finding> activeFindings = new ArrayList<>();
        List<Finding> suppressedFindings = new ArrayList<>();
        for (Finding finding : rawFindings) {
            Suppression match = null;
            for (Suppression s : activeSuppressions) {
                if (s.matches(finding.ruleId(), finding.nodeId())) {
                    match = s;
                    break;
                }
            }
            if (match != null) {
                suppressedFindings.add(finding.withSuppression(match));
            } else {
                activeFindings.add(finding);
            }
        }

        return new AuditReport(
                manifestSource,
                manifest.schemaVersion(),
                asOfDate,
                manifest.nodes().size(),
                manifest.edges().size(),
                coreWorkloads.size(),
                activeFindings,
                suppressedFindings,
                expiredSuppressions,
                List.copyOf(articulationPoints),
                sim.maxSingleFaultImpactPct(),
                sim.worstFaultNodes()
        );
    }

    private static boolean hasOutOfOrgBreakGlassEdge(TopologyNode node, BlastGraph graph, TopologyManifest manifest) {
        Set<String> nodeOrgs = graph.domainOf(node.id()).orgIds();
        for (TopologyEdge edge : graph.outgoing(node.id())) {
            TopologyNode target = manifest.node(edge.to());
            if ((target.type() == NodeType.CONTACT || target.type() == NodeType.SERVICE_ACCOUNT)
                    && target.breakGlass()
                    && BlastGraph.disjoint(nodeOrgs, graph.domainOf(target.id()).orgIds())) {
                return true;
            }
        }
        return false;
    }

    private static TreeSet<String> intersect(Set<String> a, Set<String> b) {
        TreeSet<String> out = new TreeSet<>();
        for (String v : a) {
            if (b.contains(v)) {
                out.add(v);
            }
        }
        return out;
    }
}
