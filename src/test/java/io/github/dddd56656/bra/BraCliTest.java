package io.github.dddd56656.bra;

import io.github.dddd56656.bra.cli.BraCli;
import io.github.dddd56656.bra.json.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BraCliTest {

    private record CliOut(int exitCode, String stdout, String stderr) {
    }

    private static CliOut exec(String... args) {
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        PrintStream out = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
        PrintStream err = new PrintStream(errBuf, true, StandardCharsets.UTF_8);
        int code = BraCli.run(args, out, err);
        return new CliOut(code, outBuf.toString(StandardCharsets.UTF_8), errBuf.toString(StandardCharsets.UTF_8));
    }

    @Test
    @SuppressWarnings("unchecked")
    void versionRulesAndDemoCommandsSucceed() {
        CliOut ver = exec("--version");
        assertEquals(0, ver.exitCode());
        assertEquals("bra 0.1.0", ver.stdout().trim());

        CliOut rulesText = exec("rules");
        assertEquals(0, rulesText.exitCode());
        assertTrue(rulesText.stdout().contains("BRA001"));
        assertTrue(rulesText.stdout().contains("BRA012"));

        CliOut rulesJson = exec("rules", "--format", "json");
        assertEquals(0, rulesJson.exitCode());
        assertTrue(JsonParser.parse(rulesJson.stdout()) instanceof Map<?, ?>);

        CliOut demo = exec("demo");
        assertEquals(0, demo.exitCode());
        Map<String, Object> demoObj = (Map<String, Object>) JsonParser.parse(demo.stdout());
        assertEquals(Boolean.TRUE, demoObj.get("all_passed"));
        assertEquals(Boolean.TRUE, demoObj.get("all_12_rules_hit"));
        assertEquals(Boolean.TRUE, demoObj.get("temp_cleaned"));
    }

    @Test
    void auditSimulateGraphAndDiffExitCodesWork() {
        CliOut clean = exec("audit", "examples/clean-bulkhead.json", "--strict");
        assertEquals(0, clean.exitCode());

        CliOut vulnStrict = exec("audit", "examples/vulnerable-monolith.json", "--format", "json", "--strict");
        assertEquals(2, vulnStrict.exitCode());

        CliOut vulnNonStrict = exec("audit", "examples/vulnerable-monolith.json", "--format", "md");
        assertEquals(0, vulnNonStrict.exitCode());
        assertTrue(vulnNonStrict.stdout().contains("# Blast-Radius Audit Report"));

        CliOut vulnSarif = exec("audit", "examples/vulnerable-monolith.json", "--format", "sarif", "--strict");
        assertEquals(2, vulnSarif.exitCode());
        assertTrue(vulnSarif.stdout().contains("\"version\": \"2.1.0\""));

        CliOut policyRun = exec("audit", "examples/vulnerable-monolith.json",
                "--policy", "examples/policy-sample.json", "--as-of", "2026-12-19", "--strict");
        assertEquals(2, policyRun.exitCode());
        assertTrue(policyRun.stdout().contains("\"suppressed\": 1"));
        assertTrue(policyRun.stdout().contains("\"expired_suppressions\": 1"));

        CliOut sim = exec("simulate", "examples/vulnerable-monolith.json", "--fault", "proj-main", "--format", "text");
        assertEquals(0, sim.exitCode());
        assertTrue(sim.stdout().contains("100.00%"));

        CliOut graphDot = exec("graph", "examples/vulnerable-monolith.json", "--format", "dot");
        assertEquals(0, graphDot.exitCode());
        assertTrue(graphDot.stdout().contains("digraph blast_radius"));

        CliOut diffRegressed = exec("diff-manifest", "examples/clean-bulkhead.json",
                "examples/vulnerable-monolith.json", "--strict");
        assertEquals(2, diffRegressed.exitCode());
        assertTrue(diffRegressed.stdout().contains("\"verdict\": \"regressed\""));
    }

    @Test
    void returnsExitCode1OnMissingMalformedOrUnknown(@TempDir Path tmp) throws Exception {
        assertEquals(1, exec("audit", tmp.resolve("missing.json").toString()).exitCode());

        Path bad = tmp.resolve("bad.json");
        Files.writeString(bad, "{ not json", StandardCharsets.UTF_8);
        assertEquals(1, exec("audit", bad.toString()).exitCode());

        assertEquals(1, exec("unknown-cmd").exitCode());
        assertEquals(1, exec().exitCode());
    }
}
