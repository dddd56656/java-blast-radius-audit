package io.github.dddd56656.bra.report;

import io.github.dddd56656.bra.graph.BlastGraph;
import io.github.dddd56656.bra.graph.SimulationResult;
import io.github.dddd56656.bra.graph.SimulationSummary;
import io.github.dddd56656.bra.json.JsonWriter;
import io.github.dddd56656.bra.model.EdgeKind;
import io.github.dddd56656.bra.model.Finding;
import io.github.dddd56656.bra.model.RuleDescriptor;
import io.github.dddd56656.bra.model.Suppression;
import io.github.dddd56656.bra.model.TopologyEdge;
import io.github.dddd56656.bra.model.TopologyManifest;
import io.github.dddd56656.bra.model.TopologyNode;
import io.github.dddd56656.bra.rules.AuditReport;
import io.github.dddd56656.bra.rules.RuleCatalog;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Formats audit, simulation, graph, diff, and rule outputs in JSON, SARIF v2.1.0, Markdown, DOT, or text.
 */
public final class ReportFormatter {
    public static final String TOOL_NAME = "java-blast-radius-audit";
    public static final String TOOL_VERSION = "0.1.0";
    public static final String SARIF_SCHEMA =
            "https://json.schemastore.org/sarif-2.1.0.json";

    private ReportFormatter() {
    }

    public static String formatAuditJson(AuditReport report) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("tool", TOOL_NAME);
        root.put("version", TOOL_VERSION);
        root.put("manifest", report.manifestSource());
        root.put("schema_version", report.schemaVersion());
        root.put("as_of", report.asOfDate().toString());

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("nodes", report.totalNodes());
        summary.put("edges", report.totalEdges());
        summary.put("core_workloads", report.totalCoreWorkloads());
        summary.put("active_findings", report.activeFindings().size());
        summary.put("errors", report.errorCount());
        summary.put("warnings", report.warnCount());
        summary.put("suppressed", report.suppressedFindings().size());
        summary.put("expired_suppressions", report.expiredSuppressions().size());
        summary.put("max_single_fault_impact_pct", report.maxSingleFaultImpactPct());
        summary.put("worst_fault_nodes", report.worstFaultNodes());
        summary.put("articulation_points", report.articulationPoints());
        root.put("summary", summary);

        root.put("findings", report.activeFindings().stream().map(ReportFormatter::findingToMap).toList());
        root.put("suppressed_findings", report.suppressedFindings().stream().map(ReportFormatter::findingToMap).toList());
        root.put("expired_suppressions", report.expiredSuppressions().stream().map(ReportFormatter::suppressionToMap).toList());
        return JsonWriter.writePretty(root);
    }

    public static String formatAuditSarif(AuditReport report, Path manifestPath) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("$schema", SARIF_SCHEMA);
        root.put("version", "2.1.0");

        List<Map<String, Object>> rules = new ArrayList<>();
        for (RuleDescriptor r : RuleCatalog.all()) {
            Map<String, Object> ruleObj = new LinkedHashMap<>();
            ruleObj.put("id", r.id());
            ruleObj.put("name", r.title());
            ruleObj.put("shortDescription", Map.of("text", r.title()));
            ruleObj.put("fullDescription", Map.of("text", r.description()));
            ruleObj.put("help", Map.of("text", r.remediation()));
            ruleObj.put("helpUri", r.helpUri());
            ruleObj.put("defaultConfiguration", Map.of("level", r.severity().sarifLevel()));
            rules.add(ruleObj);
        }

        Map<String, Object> driver = new LinkedHashMap<>();
        driver.put("name", TOOL_NAME);
        driver.put("version", TOOL_VERSION);
        driver.put("informationUri", RuleCatalog.REPO_URI);
        driver.put("rules", rules);

        String artifactUri = manifestPath == null
                ? report.manifestSource()
                : manifestPath.getFileName().toString().replace('\\', '/');

        List<Map<String, Object>> results = new ArrayList<>();
        for (Finding f : report.activeFindings()) {
            results.add(toSarifResult(f, artifactUri, false));
        }
        for (Finding f : report.suppressedFindings()) {
            results.add(toSarifResult(f, artifactUri, true));
        }

        Map<String, Object> run = new LinkedHashMap<>();
        run.put("tool", Map.of("driver", driver));
        run.put("results", results);
        root.put("runs", List.of(run));
        return JsonWriter.writePretty(root);
    }

    private static Map<String, Object> toSarifResult(Finding f, String artifactUri, boolean suppressed) {
        Map<String, Object> loc = new LinkedHashMap<>();
        loc.put("physicalLocation", Map.of(
                "artifactLocation", Map.of("uri", artifactUri)
        ));
        loc.put("logicalLocations", List.of(Map.of(
                "fullyQualifiedName", f.nodeId(),
                "kind", "resource"
        )));

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ruleId", f.ruleId());
        result.put("level", f.severity().sarifLevel());
        result.put("message", Map.of("text", f.message() + " (" + f.evidence() + ")"));
        result.put("locations", List.of(loc));
        if (suppressed) {
            Map<String, Object> sup = new LinkedHashMap<>();
            sup.put("kind", "external");
            sup.put("status", "accepted");
            sup.put("justification", f.suppressionReason() + " [owner=" + f.suppressionOwner()
                    + ", expires=" + f.suppressionExpiresOn() + "]");
            result.put("suppressions", List.of(sup));
        }
        return result;
    }

    public static String formatAuditMarkdown(AuditReport report) {
        StringBuilder sb = new StringBuilder();
        sb.append("# Blast-Radius Audit Report\n\n");
        sb.append("- Manifest: `").append(escapeMdCode(report.manifestSource())).append("`\n");
        sb.append("- Nodes / Edges / Core workloads: ")
                .append(report.totalNodes()).append(" / ")
                .append(report.totalEdges()).append(" / ")
                .append(report.totalCoreWorkloads()).append('\n');
        sb.append("- Active findings: ").append(report.activeFindings().size())
                .append(" (ERROR: ").append(report.errorCount())
                .append(", WARN: ").append(report.warnCount()).append(")\n");
        sb.append("- Suppressed (active): ").append(report.suppressedFindings().size())
                .append(" | Expired suppressions: ").append(report.expiredSuppressions().size()).append('\n');
        sb.append("- Max single-fault core impact: ").append(report.maxSingleFaultImpactPct()).append("%");
        if (!report.worstFaultNodes().isEmpty()) {
            sb.append(" (").append(escapeMdCell(String.join(", ", report.worstFaultNodes()))).append(')');
        }
        sb.append("\n\n");

        if (report.activeFindings().isEmpty()) {
            sb.append("No active findings detected.\n");
        } else {
            sb.append("| Rule | Severity | Node | Message | Evidence |\n");
            sb.append("| --- | --- | --- | --- | --- |\n");
            for (Finding f : report.activeFindings()) {
                sb.append("| ").append(escapeMdCell(f.ruleId()))
                        .append(" | ").append(escapeMdCell(f.severity().label()))
                        .append(" | `").append(escapeMdCode(f.nodeId()))
                        .append("` | ").append(escapeMdCell(f.message()))
                        .append(" | ").append(escapeMdCell(f.evidence()))
                        .append(" |\n");
            }
        }
        if (!report.expiredSuppressions().isEmpty()) {
            sb.append("\n## Expired Suppressions (Not Applied)\n\n");
            for (Suppression s : report.expiredSuppressions()) {
                sb.append("- `").append(escapeMdCode(s.ruleId()))
                        .append("` on `").append(escapeMdCode(s.nodeId()))
                        .append("` expired ").append(s.expiresOn())
                        .append(" (owner: ").append(escapeMdCell(s.owner())).append(")\n");
            }
        }
        return sb.toString();
    }

    public static String formatSimulationJson(String manifestSource, SimulationSummary summary) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("manifest", manifestSource);
        root.put("max_single_fault_impact_pct", summary.maxSingleFaultImpactPct());
        root.put("worst_fault_nodes", summary.worstFaultNodes());
        root.put("results", summary.results().stream().map(ReportFormatter::simulationToMap).toList());
        return JsonWriter.writePretty(root);
    }

    public static String formatSimulationText(String manifestSource, SimulationSummary summary) {
        StringBuilder sb = new StringBuilder();
        sb.append("Blast-Radius Simulation: ").append(manifestSource).append('\n');
        sb.append("Max single-fault core impact: ").append(summary.maxSingleFaultImpactPct()).append("%");
        if (!summary.worstFaultNodes().isEmpty()) {
            sb.append(" (worst: ").append(String.join(", ", summary.worstFaultNodes())).append(')');
        }
        sb.append('\n');
        for (SimulationResult r : summary.results()) {
            sb.append(String.format("  fault=%s [%s] impact=%.2f%% (%d/%d core) affected_nodes=%d",
                    r.faultNode(), r.faultKind().wireName(), r.coreImpactPct(),
                    r.affectedCoreWorkloads().size(), r.totalCoreWorkloads(), r.affectedNodes().size()));
            if (!r.usedFallbacks().isEmpty()) {
                sb.append(" used_fallbacks=").append(r.usedFallbacks());
            }
            if (!r.blockedFallbacks().isEmpty()) {
                sb.append(" blocked_fallbacks=").append(r.blockedFallbacks());
            }
            sb.append('\n');
        }
        return sb.toString();
    }

    public static String formatGraphJson(BlastGraph graph) {
        TopologyManifest manifest = graph.manifest();
        Set<String> cuts = graph.findArticulationPoints();
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("schema_version", manifest.schemaVersion());
        root.put("articulation_points", List.copyOf(cuts));
        List<Map<String, Object>> nodes = new ArrayList<>();
        for (TopologyNode n : manifest.nodes()) {
            Map<String, Object> nm = new LinkedHashMap<>();
            nm.put("id", n.id());
            nm.put("type", n.type().wireName());
            nm.put("tier", n.tier() == null ? null : n.tier().wireName());
            nm.put("is_articulation_point", cuts.contains(n.id()));
            BlastGraph.DomainScope scope = graph.domainOf(n.id());
            nm.put("effective_projects", List.copyOf(scope.projectIds()));
            nm.put("effective_billing", List.copyOf(scope.billingIds()));
            nm.put("effective_orgs", List.copyOf(scope.orgIds()));
            nm.put("effective_providers", List.copyOf(scope.providers()));
            nodes.add(nm);
        }
        root.put("nodes", nodes);
        List<Map<String, Object>> edges = new ArrayList<>();
        for (TopologyEdge e : manifest.edges()) {
            Map<String, Object> em = new LinkedHashMap<>();
            em.put("from", e.from());
            em.put("to", e.to());
            em.put("kind", e.kind().wireName());
            edges.add(em);
        }
        root.put("edges", edges);
        return JsonWriter.writePretty(root);
    }

    public static String formatGraphDot(BlastGraph graph) {
        TopologyManifest manifest = graph.manifest();
        Set<String> cuts = graph.findArticulationPoints();
        StringBuilder sb = new StringBuilder();
        sb.append("digraph blast_radius {\n");
        sb.append("  rankdir=LR;\n");
        sb.append("  node [shape=box, style=rounded];\n");
        for (TopologyNode n : manifest.nodes()) {
            String tierText = n.tier() == null ? "" : " (" + n.tier().wireName() + ")";
            String label = n.id() + "\n[" + n.type().wireName() + tierText + "]";
            sb.append("  ").append(quoteDot(n.id()))
                    .append(" [label=").append(quoteDot(label));
            if (cuts.contains(n.id())) {
                sb.append(", color=\"red\", penwidth=2");
            } else if (n.isCoreWorkload()) {
                sb.append(", color=\"blue\"");
            }
            sb.append("];\n");
        }
        for (TopologyEdge e : manifest.edges()) {
            sb.append("  ").append(quoteDot(e.from()))
                    .append(" -> ").append(quoteDot(e.to()))
                    .append(" [label=").append(quoteDot(e.kind().wireName()));
            if (e.kind() == EdgeKind.FALLBACK_TO) {
                boolean indep = graph.isIndependentFallback(e.from(), e.to());
                sb.append(", style=dashed, color=").append(indep ? "\"green\"" : "\"orange\"");
            }
            sb.append("];\n");
        }
        sb.append("}\n");
        return sb.toString();
    }

    public static String formatDiffJson(String basePath, String candPath, ManifestDiff diff) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("base", basePath);
        root.put("candidate", candPath);
        root.put("verdict", diff.verdict());
        root.put("base_findings", diff.baseFindingCount());
        root.put("candidate_findings", diff.candidateFindingCount());
        root.put("delta_findings", diff.deltaFindingCount());
        root.put("base_max_core_impact_pct", diff.baseMaxCoreImpactPct());
        root.put("candidate_max_core_impact_pct", diff.candidateMaxCoreImpactPct());
        root.put("max_core_impact_delta_pct", diff.maxCoreImpactDeltaPct());
        root.put("new", diff.newFindings().stream().map(ReportFormatter::findingToMap).toList());
        root.put("resolved", diff.resolvedFindings().stream().map(ReportFormatter::findingToMap).toList());
        return JsonWriter.writePretty(root);
    }

    public static String formatRulesJson() {
        List<Map<String, Object>> list = new ArrayList<>();
        for (RuleDescriptor r : RuleCatalog.all()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.id());
            m.put("severity", r.severity().label());
            m.put("title", r.title());
            m.put("description", r.description());
            m.put("remediation", r.remediation());
            m.put("help_uri", r.helpUri());
            list.add(m);
        }
        return JsonWriter.writePretty(Map.of("rules", list));
    }

    public static String formatRulesText() {
        StringBuilder sb = new StringBuilder();
        for (RuleDescriptor r : RuleCatalog.all()) {
            sb.append(r.id()).append(" [").append(r.severity().label()).append("] ")
                    .append(r.title()).append(" - ").append(r.description()).append('\n');
        }
        return sb.toString();
    }

    private static Map<String, Object> findingToMap(Finding f) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("rule_id", f.ruleId());
        m.put("severity", f.severity().label());
        m.put("node_id", f.nodeId());
        m.put("message", f.message());
        m.put("evidence", f.evidence());
        if (f.suppressed()) {
            m.put("suppressed", true);
            m.put("suppression_owner", f.suppressionOwner());
            m.put("suppression_reason", f.suppressionReason());
            m.put("suppression_expires_on", f.suppressionExpiresOn().toString());
        }
        return m;
    }

    private static Map<String, Object> suppressionToMap(Suppression s) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("rule_id", s.ruleId());
        m.put("node_id", s.nodeId());
        m.put("owner", s.owner());
        m.put("reason", s.reason());
        m.put("expires_on", s.expiresOn().toString());
        return m;
    }

    private static Map<String, Object> simulationToMap(SimulationResult r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("fault_node", r.faultNode());
        m.put("fault_kind", r.faultKind().wireName());
        m.put("affected_nodes", r.affectedNodes());
        m.put("affected_core_workloads", r.affectedCoreWorkloads());
        m.put("surviving_core_workloads", r.survivingCoreWorkloads());
        m.put("total_core_workloads", r.totalCoreWorkloads());
        m.put("core_impact_pct", r.coreImpactPct());
        m.put("used_fallbacks", r.usedFallbacks());
        m.put("blocked_fallbacks", r.blockedFallbacks());
        return m;
    }

    public static String quoteDot(String raw) {
        StringBuilder sb = new StringBuilder(raw.length() + 4);
        sb.append('"');
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c >= 0x20 && c != 0x7F) {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    public static String escapeMdCell(String raw) {
        return raw.replace("\\", "\\\\")
                .replace("|", "\\|")
                .replace("\r", "")
                .replace("\n", " ");
    }

    public static String escapeMdCode(String raw) {
        return raw.replace("`", "'")
                .replace("\r", "")
                .replace("\n", " ");
    }
}
