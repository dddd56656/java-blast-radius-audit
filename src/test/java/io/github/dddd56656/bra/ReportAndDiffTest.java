package io.github.dddd56656.bra;

import io.github.dddd56656.bra.cli.BraCli;
import io.github.dddd56656.bra.graph.BlastGraph;
import io.github.dddd56656.bra.json.JsonParser;
import io.github.dddd56656.bra.model.ManifestValidator;
import io.github.dddd56656.bra.model.Policy;
import io.github.dddd56656.bra.model.TopologyManifest;
import io.github.dddd56656.bra.report.ManifestDiff;
import io.github.dddd56656.bra.report.ReportFormatter;
import io.github.dddd56656.bra.rules.AuditEngine;
import io.github.dddd56656.bra.rules.AuditReport;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReportAndDiffTest {

    @Test
    @SuppressWarnings("unchecked")
    void sarifOutputContainsRequiredV210Fields() throws Exception {
        TopologyManifest vuln = BraCli.loadManifest(Path.of("examples/vulnerable-monolith.json"));
        Policy policy = BraCli.loadPolicy(Path.of("examples/policy-sample.json"));
        AuditReport report = AuditEngine.audit(
                vuln, "examples/vulnerable-monolith.json", policy, LocalDate.of(2026, 12, 19)
        );
        String sarifText = ReportFormatter.formatAuditSarif(report, Path.of("examples/vulnerable-monolith.json"));
        Map<String, Object> sarif = (Map<String, Object>) JsonParser.parse(sarifText);
        assertEquals(ReportFormatter.SARIF_SCHEMA, sarif.get("$schema"));
        assertEquals("2.1.0", sarif.get("version"));
        List<Object> runs = (List<Object>) sarif.get("runs");
        assertEquals(1, runs.size());
        Map<String, Object> run = (Map<String, Object>) runs.get(0);
        Map<String, Object> driver = (Map<String, Object>) ((Map<String, Object>) run.get("tool")).get("driver");
        assertEquals(ReportFormatter.TOOL_NAME, driver.get("name"));
        assertEquals(ReportFormatter.TOOL_VERSION, driver.get("version"));
        assertEquals(12, ((List<Object>) driver.get("rules")).size());
        List<Object> results = (List<Object>) run.get("results");
        assertFalse(results.isEmpty());
        assertTrue(results.stream().anyMatch(r -> ((Map<String, Object>) r).containsKey("suppressions")));
    }

    @Test
    void escapesMarkdownAndDotProperly() {
        assertEquals("a\\|b c", ReportFormatter.escapeMdCell("a|b\nc"));
        assertEquals("x'y", ReportFormatter.escapeMdCode("x`y"));
        assertEquals("\"node\\\"1\\\\2\\n3\"", ReportFormatter.quoteDot("node\"1\\2\n3"));

        String tricky = """
                {
                  "schema_version": 1,
                  "nodes": [
                    { "id": "svc\\"a\\\\1", "type": "workload", "tier": "core" },
                    { "id": "proj|x", "type": "project" }
                  ],
                  "edges": [
                    { "from": "svc\\"a\\\\1", "to": "proj|x", "kind": "runs_in" }
                  ]
                }
                """;
        TopologyManifest m = ManifestValidator.parseManifest(JsonParser.parse(tricky));
        String dot = ReportFormatter.formatGraphDot(new BlastGraph(m));
        assertTrue(dot.contains("\"svc\\\"a\\\\1\" -> \"proj|x\""));
        assertTrue(dot.startsWith("digraph blast_radius {"));
    }

    @Test
    void diffManifestReportsRegressedImprovedAndUnchanged() throws Exception {
        LocalDate ref = LocalDate.of(2026, 12, 19);
        TopologyManifest clean = BraCli.loadManifest(Path.of("examples/clean-bulkhead.json"));
        TopologyManifest vuln = BraCli.loadManifest(Path.of("examples/vulnerable-monolith.json"));
        AuditReport cleanRep = AuditEngine.audit(clean, "clean.json", Policy.empty(), ref);
        AuditReport vulnRep = AuditEngine.audit(vuln, "vuln.json", Policy.empty(), ref);

        ManifestDiff regressed = ManifestDiff.compare(cleanRep, vulnRep);
        assertEquals("regressed", regressed.verdict());
        assertTrue(regressed.isRegressed());
        assertTrue(regressed.maxCoreImpactDeltaPct() > 0.0);
        assertFalse(regressed.newFindings().isEmpty());

        ManifestDiff improved = ManifestDiff.compare(vulnRep, cleanRep);
        assertEquals("improved", improved.verdict());
        assertFalse(improved.isRegressed());
        assertTrue(improved.maxCoreImpactDeltaPct() < 0.0);
        assertFalse(improved.resolvedFindings().isEmpty());

        ManifestDiff unchanged = ManifestDiff.compare(cleanRep, cleanRep);
        assertEquals("unchanged", unchanged.verdict());
        assertEquals(0, unchanged.deltaFindingCount());
        assertEquals(0.0, unchanged.maxCoreImpactDeltaPct(), 1e-9);
    }
}
