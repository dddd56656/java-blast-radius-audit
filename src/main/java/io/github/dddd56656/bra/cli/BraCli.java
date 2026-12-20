package io.github.dddd56656.bra.cli;

import io.github.dddd56656.bra.graph.BlastGraph;
import io.github.dddd56656.bra.graph.SimulationResult;
import io.github.dddd56656.bra.graph.SimulationSummary;
import io.github.dddd56656.bra.json.JsonException;
import io.github.dddd56656.bra.json.JsonParser;
import io.github.dddd56656.bra.json.JsonWriter;
import io.github.dddd56656.bra.model.Finding;
import io.github.dddd56656.bra.model.ManifestValidator;
import io.github.dddd56656.bra.model.Policy;
import io.github.dddd56656.bra.model.TopologyManifest;
import io.github.dddd56656.bra.model.ValidationException;
import io.github.dddd56656.bra.report.ManifestDiff;
import io.github.dddd56656.bra.report.ReportFormatter;
import io.github.dddd56656.bra.rules.AuditEngine;
import io.github.dddd56656.bra.rules.AuditReport;
import io.github.dddd56656.bra.rules.RuleCatalog;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;

/**
 * CLI entry point for {@code bra} (java-blast-radius-audit).
 * Exit codes: 0 clean/success, 1 usage/IO/schema/JSON error, 2 findings or regression under --strict.
 */
public final class BraCli {
    public static final int EXIT_OK = 0;
    public static final int EXIT_ERROR = 1;
    public static final int EXIT_FINDINGS = 2;

    private static final DateTimeFormatter STRICT_DATE =
            DateTimeFormatter.ofPattern("uuuu-MM-dd").withResolverStyle(ResolverStyle.STRICT);

    private BraCli() {
    }

    public static void main(String[] args) {
        PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        PrintStream err = new PrintStream(System.err, true, StandardCharsets.UTF_8);
        int code = run(args, out, err);
        System.exit(code);
    }

    public static int run(String[] args, PrintStream out, PrintStream err) {
        if (args == null || args.length == 0) {
            err.println(usage());
            return EXIT_ERROR;
        }
        String cmd = args[0];
        try {
            return switch (cmd) {
                case "--version", "-V" -> {
                    out.println("bra " + ReportFormatter.TOOL_VERSION);
                    yield EXIT_OK;
                }
                case "--help", "-h", "help" -> {
                    out.println(usage());
                    yield EXIT_OK;
                }
                case "rules" -> cmdRules(args, out);
                case "audit" -> cmdAudit(args, out);
                case "simulate" -> cmdSimulate(args, out);
                case "graph" -> cmdGraph(args, out);
                case "diff-manifest" -> cmdDiff(args, out);
                case "demo" -> cmdDemo(args, out);
                default -> throw new IllegalArgumentException("Unknown subcommand: " + cmd);
            };
        } catch (JsonException | ValidationException | IllegalArgumentException | IOException e) {
            err.println("error: " + e.getMessage());
            return EXIT_ERROR;
        }
    }

    private static int cmdRules(String[] args, PrintStream out) {
        String format = "text";
        for (int i = 1; i < args.length; i++) {
            if ("--format".equals(args[i])) {
                format = requireFlagValue(args, ++i, "--format").toLowerCase(Locale.ROOT);
            } else {
                throw new IllegalArgumentException("Unexpected argument for rules: " + args[i]);
            }
        }
        switch (format) {
            case "text" -> out.print(ReportFormatter.formatRulesText());
            case "json" -> out.println(ReportFormatter.formatRulesJson());
            default -> throw new IllegalArgumentException("Unsupported rules format: " + format + " (expected text|json)");
        }
        return EXIT_OK;
    }

    private static int cmdAudit(String[] args, PrintStream out) throws IOException {
        if (args.length < 2) {
            throw new IllegalArgumentException("Usage: bra audit <manifest.json> [--policy <policy.json>] [--format json|sarif|md] [--as-of YYYY-MM-DD] [--strict]");
        }
        Path manifestPath = Path.of(args[1]);
        Path policyPath = null;
        String format = "json";
        boolean strict = false;
        LocalDate asOf = LocalDate.now(ZoneOffset.UTC);

        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--policy" -> policyPath = Path.of(requireFlagValue(args, ++i, "--policy"));
                case "--format" -> format = requireFlagValue(args, ++i, "--format").toLowerCase(Locale.ROOT);
                case "--as-of" -> asOf = parseDate(requireFlagValue(args, ++i, "--as-of"));
                case "--strict" -> strict = true;
                default -> throw new IllegalArgumentException("Unknown option for audit: " + args[i]);
            }
        }

        TopologyManifest manifest = loadManifest(manifestPath);
        Policy policy = policyPath == null ? Policy.empty() : loadPolicy(policyPath);
        AuditReport report = AuditEngine.audit(manifest, manifestPath.toString().replace('\\', '/'), policy, asOf);

        switch (format) {
            case "json" -> out.println(ReportFormatter.formatAuditJson(report));
            case "sarif" -> out.println(ReportFormatter.formatAuditSarif(report, manifestPath));
            case "md" -> out.print(ReportFormatter.formatAuditMarkdown(report));
            default -> throw new IllegalArgumentException("Unsupported audit format: " + format + " (expected json|sarif|md)");
        }
        return (strict && report.hasActiveFindings()) ? EXIT_FINDINGS : EXIT_OK;
    }

    private static int cmdSimulate(String[] args, PrintStream out) throws IOException {
        if (args.length < 2) {
            throw new IllegalArgumentException("Usage: bra simulate <manifest.json> [--fault <node-id|all>] [--format json|text]");
        }
        Path manifestPath = Path.of(args[1]);
        String fault = "all";
        String format = "json";

        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--fault" -> fault = requireFlagValue(args, ++i, "--fault");
                case "--format" -> format = requireFlagValue(args, ++i, "--format").toLowerCase(Locale.ROOT);
                default -> throw new IllegalArgumentException("Unknown option for simulate: " + args[i]);
            }
        }

        TopologyManifest manifest = loadManifest(manifestPath);
        BlastGraph graph = new BlastGraph(manifest);
        SimulationSummary summary;
        if ("all".equals(fault)) {
            summary = graph.simulateAllFaults();
        } else {
            SimulationResult single = graph.simulateFault(fault);
            summary = new SimulationSummary(
                    single.coreImpactPct(),
                    single.coreImpactPct() > 0.0 ? List.of(single.faultNode()) : List.of(),
                    List.of(single)
            );
        }

        String source = manifestPath.toString().replace('\\', '/');
        switch (format) {
            case "json" -> out.println(ReportFormatter.formatSimulationJson(source, summary));
            case "text" -> out.print(ReportFormatter.formatSimulationText(source, summary));
            default -> throw new IllegalArgumentException("Unsupported simulate format: " + format + " (expected json|text)");
        }
        return EXIT_OK;
    }

    private static int cmdGraph(String[] args, PrintStream out) throws IOException {
        if (args.length < 2) {
            throw new IllegalArgumentException("Usage: bra graph <manifest.json> [--format json|dot]");
        }
        Path manifestPath = Path.of(args[1]);
        String format = "json";

        for (int i = 2; i < args.length; i++) {
            if ("--format".equals(args[i])) {
                format = requireFlagValue(args, ++i, "--format").toLowerCase(Locale.ROOT);
            } else {
                throw new IllegalArgumentException("Unknown option for graph: " + args[i]);
            }
        }

        TopologyManifest manifest = loadManifest(manifestPath);
        BlastGraph graph = new BlastGraph(manifest);
        switch (format) {
            case "json" -> out.println(ReportFormatter.formatGraphJson(graph));
            case "dot" -> out.print(ReportFormatter.formatGraphDot(graph));
            default -> throw new IllegalArgumentException("Unsupported graph format: " + format + " (expected json|dot)");
        }
        return EXIT_OK;
    }

    private static int cmdDiff(String[] args, PrintStream out) throws IOException {
        if (args.length < 3) {
            throw new IllegalArgumentException("Usage: bra diff-manifest <base.json> <cand.json> [--policy <policy.json>] [--as-of YYYY-MM-DD] [--strict]");
        }
        Path basePath = Path.of(args[1]);
        Path candPath = Path.of(args[2]);
        Path policyPath = null;
        boolean strict = false;
        LocalDate asOf = LocalDate.now(ZoneOffset.UTC);

        for (int i = 3; i < args.length; i++) {
            switch (args[i]) {
                case "--policy" -> policyPath = Path.of(requireFlagValue(args, ++i, "--policy"));
                case "--as-of" -> asOf = parseDate(requireFlagValue(args, ++i, "--as-of"));
                case "--strict" -> strict = true;
                default -> throw new IllegalArgumentException("Unknown option for diff-manifest: " + args[i]);
            }
        }

        Policy policy = policyPath == null ? Policy.empty() : loadPolicy(policyPath);
        AuditReport baseReport = AuditEngine.audit(loadManifest(basePath), basePath.toString().replace('\\', '/'), policy, asOf);
        AuditReport candReport = AuditEngine.audit(loadManifest(candPath), candPath.toString().replace('\\', '/'), policy, asOf);
        ManifestDiff diff = ManifestDiff.compare(baseReport, candReport);
        out.println(ReportFormatter.formatDiffJson(
                basePath.toString().replace('\\', '/'),
                candPath.toString().replace('\\', '/'),
                diff
        ));
        return (strict && diff.isRegressed()) ? EXIT_FINDINGS : EXIT_OK;
    }

    private static int cmdDemo(String[] args, PrintStream out) throws IOException {
        if (args.length != 1) {
            throw new IllegalArgumentException("Usage: bra demo");
        }
        Path tempDir = Files.createTempDirectory("bra-demo-");
        boolean cleaned = false;
        Map<String, Object> result = new LinkedHashMap<>();
        try {
            Path cleanFile = tempDir.resolve("clean-bulkhead.json");
            Path vulnFile = tempDir.resolve("vulnerable-monolith.json");
            Files.writeString(cleanFile, DEMO_CLEAN_MANIFEST, StandardCharsets.UTF_8);
            Files.writeString(vulnFile, DEMO_VULNERABLE_MANIFEST, StandardCharsets.UTF_8);

            TopologyManifest cleanManifest = loadManifest(cleanFile);
            TopologyManifest vulnManifest = loadManifest(vulnFile);

            AuditReport cleanReport = AuditEngine.audit(cleanManifest, "clean-bulkhead.json", Policy.empty());
            AuditReport vulnReport = AuditEngine.audit(vulnManifest, "vulnerable-monolith.json", Policy.empty());

            BlastGraph cleanGraph = new BlastGraph(cleanManifest);
            BlastGraph vulnGraph = new BlastGraph(vulnManifest);
            SimulationResult cleanExpFault = cleanGraph.simulateFault("proj-ai-exp");
            SimulationResult vulnProjFault = vulnGraph.simulateFault("proj-main");

            ManifestDiff diff = ManifestDiff.compare(vulnReport, cleanReport);

            Set<String> hitRules = new TreeSet<>();
            for (Finding f : vulnReport.activeFindings()) {
                hitRules.add(f.ruleId());
            }
            Set<String> expectedRules = new TreeSet<>();
            RuleCatalog.all().forEach(r -> expectedRules.add(r.id()));

            boolean allPassed = cleanReport.activeFindings().isEmpty()
                    && hitRules.equals(expectedRules)
                    && cleanExpFault.coreImpactPct() == 0.0
                    && vulnProjFault.coreImpactPct() == 100.0
                    && "improved".equals(diff.verdict())
                    && diff.maxCoreImpactDeltaPct() < 0.0;

            result.put("clean_findings", cleanReport.activeFindings().size());
            result.put("vulnerable_findings", vulnReport.activeFindings().size());
            result.put("vulnerable_rules_hit", List.copyOf(hitRules));
            result.put("all_12_rules_hit", hitRules.equals(expectedRules));
            result.put("clean_exp_fault_core_impact_pct", cleanExpFault.coreImpactPct());
            result.put("clean_max_fault_core_impact_pct", cleanReport.maxSingleFaultImpactPct());
            result.put("vulnerable_proj_fault_core_impact_pct", vulnProjFault.coreImpactPct());
            result.put("diff_verdict_vuln_to_clean", diff.verdict());
            result.put("max_core_impact_delta_pct", diff.maxCoreImpactDeltaPct());
            result.put("all_passed", allPassed);
        } finally {
            deleteRecursively(tempDir);
            cleaned = !Files.exists(tempDir);
        }
        result.put("temp_cleaned", cleaned);
        out.println(JsonWriter.writePretty(result));
        return Boolean.TRUE.equals(result.get("all_passed")) && cleaned ? EXIT_OK : EXIT_ERROR;
    }

    public static TopologyManifest loadManifest(Path path) throws IOException {
        byte[] bytes = readBoundedBytes(path);
        Object parsed = JsonParser.parse(bytes);
        return ManifestValidator.parseManifest(parsed);
    }

    public static Policy loadPolicy(Path path) throws IOException {
        byte[] bytes = readBoundedBytes(path);
        Object parsed = JsonParser.parse(bytes);
        return ManifestValidator.parsePolicy(parsed);
    }

    private static byte[] readBoundedBytes(Path path) throws IOException {
        if (!Files.exists(path) || !Files.isRegularFile(path)) {
            throw new IOException("File not found: " + path);
        }
        long size = Files.size(path);
        if (size > JsonParser.MAX_BYTES) {
            throw new JsonException("Input file exceeds max size of " + JsonParser.MAX_BYTES + " bytes: " + path);
        }
        return Files.readAllBytes(path);
    }

    private static void deleteRecursively(Path root) throws IOException {
        if (!Files.exists(root)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(root)) {
            List<Path> paths = walk.sorted(Comparator.reverseOrder()).toList();
            for (Path p : paths) {
                Files.deleteIfExists(p);
            }
        }
    }

    private static String requireFlagValue(String[] args, int idx, String flag) {
        if (idx >= args.length) {
            throw new IllegalArgumentException("Missing value for option " + flag);
        }
        return args[idx];
    }

    private static LocalDate parseDate(String raw) {
        try {
            return LocalDate.parse(raw, STRICT_DATE);
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException("Invalid --as-of date (expected YYYY-MM-DD): " + raw, e);
        }
    }

    private static String usage() {
        return String.join("\n",
                "bra " + ReportFormatter.TOOL_VERSION + " - Java Blast-Radius & Suspension Resilience Auditor",
                "Usage:",
                "  bra --version",
                "  bra rules [--format text|json]",
                "  bra audit <manifest.json> [--policy <policy.json>] [--format json|sarif|md] [--as-of YYYY-MM-DD] [--strict]",
                "  bra simulate <manifest.json> [--fault <node-id|all>] [--format json|text]",
                "  bra graph <manifest.json> [--format json|dot]",
                "  bra diff-manifest <base.json> <cand.json> [--policy <policy.json>] [--as-of YYYY-MM-DD] [--strict]",
                "  bra demo",
                "Exit codes: 0 ok, 1 usage/IO/schema/JSON error, 2 findings or regression under --strict"
        );
    }

    private static final String DEMO_CLEAN_MANIFEST = """
            {
              "schema_version": 1,
              "metadata": { "name": "demo-clean-bulkhead" },
              "nodes": [
                { "id": "org-core", "type": "org", "org_id": "org-core", "provider": "gcp", "appeal_contact": "trust-safety-team", "runbook_url": "https://example.org/runbooks/core-org", "break_glass": true },
                { "id": "bill-core", "type": "billing_account", "billing_id": "bill-core", "org_id": "org-core", "provider": "gcp" },
                { "id": "proj-core", "type": "project", "project_id": "proj-core", "billing_id": "bill-core", "org_id": "org-core", "provider": "gcp", "appeal_contact": "platform-oncall", "runbook_url": "https://example.org/runbooks/core-proj", "break_glass": true },
                { "id": "core-api", "type": "workload", "tier": "core", "multi_tenant": true, "per_tenant_quota": true, "project_id": "proj-core", "billing_id": "bill-core", "org_id": "org-core", "provider": "gcp", "external_backup": true },
                { "id": "key-core", "type": "api_key", "project_id": "proj-core", "org_id": "org-core", "provider": "gcp", "scopes": ["compute.read", "storage.read"], "rotation_days": 30, "expires_at": "2027-06-30" },
                { "id": "org-dr", "type": "org", "org_id": "org-dr", "provider": "aws", "appeal_contact": "dr-oncall", "runbook_url": "https://example.org/runbooks/dr-org", "break_glass": true },
                { "id": "bill-dr", "type": "billing_account", "billing_id": "bill-dr", "org_id": "org-dr", "provider": "aws" },
                { "id": "proj-dr", "type": "project", "project_id": "proj-dr", "billing_id": "bill-dr", "org_id": "org-dr", "provider": "aws", "appeal_contact": "dr-oncall", "runbook_url": "https://example.org/runbooks/dr-proj", "break_glass": true },
                { "id": "core-api-dr", "type": "workload", "tier": "core", "project_id": "proj-dr", "billing_id": "bill-dr", "org_id": "org-dr", "provider": "aws", "external_backup": true },
                { "id": "org-exp", "type": "org", "org_id": "org-exp", "provider": "gcp-sandbox", "appeal_contact": "ai-lab-team", "runbook_url": "https://example.org/runbooks/exp-org", "break_glass": true },
                { "id": "bill-exp", "type": "billing_account", "billing_id": "bill-exp", "org_id": "org-exp", "provider": "gcp-sandbox" },
                { "id": "proj-ai-exp", "type": "project", "project_id": "proj-ai-exp", "billing_id": "bill-exp", "org_id": "org-exp", "provider": "gcp-sandbox", "appeal_contact": "ai-lab-team", "runbook_url": "https://example.org/runbooks/exp-proj", "break_glass": true },
                { "id": "ai-exp-worker", "type": "workload", "tier": "experimental", "ai_facing": true, "project_id": "proj-ai-exp", "billing_id": "bill-exp", "org_id": "org-exp", "provider": "gcp-sandbox", "spend_limit": 500, "rate_limit": 60, "abuse_filter": "strict", "max_retries": 3, "backoff": "exponential_jitter" },
                { "id": "key-exp", "type": "api_key", "project_id": "proj-ai-exp", "org_id": "org-exp", "provider": "gcp-sandbox", "scopes": ["gemini.generate"], "rotation_days": 30, "expires_at": "2027-03-31" },
                { "id": "backup-vault", "type": "backup", "project_id": "proj-vault-backup", "billing_id": "bill-vault", "org_id": "org-vault", "provider": "object-vault", "data_escape_hatch": true, "external_backup": true }
              ],
              "edges": [
                { "from": "proj-core", "to": "org-core", "kind": "runs_in" },
                { "from": "proj-core", "to": "bill-core", "kind": "billed_by" },
                { "from": "core-api", "to": "proj-core", "kind": "runs_in" },
                { "from": "core-api", "to": "bill-core", "kind": "billed_by" },
                { "from": "core-api", "to": "key-core", "kind": "uses_key" },
                { "from": "core-api", "to": "core-api-dr", "kind": "fallback_to" },
                { "from": "proj-dr", "to": "org-dr", "kind": "runs_in" },
                { "from": "proj-dr", "to": "bill-dr", "kind": "billed_by" },
                { "from": "core-api-dr", "to": "proj-dr", "kind": "runs_in" },
                { "from": "core-api-dr", "to": "bill-dr", "kind": "billed_by" },
                { "from": "core-api-dr", "to": "core-api", "kind": "fallback_to" },
                { "from": "proj-ai-exp", "to": "org-exp", "kind": "runs_in" },
                { "from": "proj-ai-exp", "to": "bill-exp", "kind": "billed_by" },
                { "from": "ai-exp-worker", "to": "proj-ai-exp", "kind": "runs_in" },
                { "from": "ai-exp-worker", "to": "bill-exp", "kind": "billed_by" },
                { "from": "ai-exp-worker", "to": "key-exp", "kind": "uses_key" }
              ]
            }
            """;

    private static final String DEMO_VULNERABLE_MANIFEST = """
            {
              "schema_version": 1,
              "metadata": { "name": "demo-vulnerable-monolith" },
              "nodes": [
                { "id": "org-main", "type": "org", "org_id": "org-acme", "provider": "gcp" },
                { "id": "bill-main", "type": "billing_account", "billing_id": "bill-acme", "org_id": "org-acme", "provider": "gcp" },
                { "id": "proj-main", "type": "project", "project_id": "proj-acme", "billing_id": "bill-acme", "org_id": "org-acme", "provider": "gcp" },
                { "id": "proj-fake-dr", "type": "project", "project_id": "proj-acme-dr", "billing_id": "bill-acme", "org_id": "org-acme", "provider": "gcp" },
                { "id": "shared-vpc", "type": "shared_resource", "project_id": "proj-acme", "billing_id": "bill-acme", "org_id": "org-acme", "provider": "gcp" },
                { "id": "prov-gemini", "type": "provider", "provider": "gcp" },
                { "id": "key-master", "type": "api_key", "project_id": "proj-acme", "org_id": "org-acme", "provider": "gcp", "scopes": ["roles/owner", "*"] },
                { "id": "core-api", "type": "workload", "tier": "core", "ai_facing": true, "multi_tenant": true, "per_tenant_quota": false, "project_id": "proj-acme", "billing_id": "bill-acme", "org_id": "org-acme", "provider": "gcp", "max_retries": 12, "backoff": "none" },
                { "id": "core-billing", "type": "workload", "tier": "core", "project_id": "proj-acme", "billing_id": "bill-acme", "org_id": "org-acme", "provider": "gcp" },
                { "id": "ai-scraper-exp", "type": "workload", "tier": "experimental", "ai_facing": true, "project_id": "proj-acme", "billing_id": "bill-acme", "org_id": "org-acme", "provider": "gcp", "max_retries": 20, "backoff": "none" },
                { "id": "core-api-dr-fake", "type": "workload", "tier": "supporting", "project_id": "proj-acme-dr", "billing_id": "bill-acme", "org_id": "org-acme", "provider": "gcp" },
                { "id": "backup-prod", "type": "backup", "project_id": "proj-acme", "billing_id": "bill-acme", "org_id": "org-acme", "provider": "gcp", "data_escape_hatch": false, "external_backup": false }
              ],
              "edges": [
                { "from": "proj-main", "to": "org-main", "kind": "runs_in" },
                { "from": "proj-main", "to": "bill-main", "kind": "billed_by" },
                { "from": "proj-fake-dr", "to": "org-main", "kind": "runs_in" },
                { "from": "proj-fake-dr", "to": "bill-main", "kind": "billed_by" },
                { "from": "core-api", "to": "proj-main", "kind": "runs_in" },
                { "from": "core-api", "to": "bill-main", "kind": "billed_by" },
                { "from": "core-api", "to": "key-master", "kind": "uses_key" },
                { "from": "core-api", "to": "shared-vpc", "kind": "shares_vpc" },
                { "from": "core-api", "to": "prov-gemini", "kind": "depends_on" },
                { "from": "core-api", "to": "core-api-dr-fake", "kind": "fallback_to" },
                { "from": "core-billing", "to": "proj-main", "kind": "runs_in" },
                { "from": "core-billing", "to": "bill-main", "kind": "billed_by" },
                { "from": "core-billing", "to": "key-master", "kind": "uses_key" },
                { "from": "core-billing", "to": "shared-vpc", "kind": "shares_vpc" },
                { "from": "ai-scraper-exp", "to": "proj-main", "kind": "runs_in" },
                { "from": "ai-scraper-exp", "to": "bill-main", "kind": "billed_by" },
                { "from": "ai-scraper-exp", "to": "key-master", "kind": "uses_key" },
                { "from": "ai-scraper-exp", "to": "prov-gemini", "kind": "depends_on" },
                { "from": "core-api-dr-fake", "to": "proj-fake-dr", "kind": "runs_in" },
                { "from": "core-api-dr-fake", "to": "bill-main", "kind": "billed_by" },
                { "from": "backup-prod", "to": "proj-main", "kind": "runs_in" },
                { "from": "backup-prod", "to": "core-api", "kind": "shares_data" }
              ]
            }
            """;
}
