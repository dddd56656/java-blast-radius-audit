package io.github.dddd56656.bra;

import io.github.dddd56656.bra.cli.BraCli;
import io.github.dddd56656.bra.json.JsonParser;
import io.github.dddd56656.bra.model.Finding;
import io.github.dddd56656.bra.model.ManifestValidator;
import io.github.dddd56656.bra.model.Policy;
import io.github.dddd56656.bra.model.TopologyManifest;
import io.github.dddd56656.bra.rules.AuditEngine;
import io.github.dddd56656.bra.rules.AuditReport;
import io.github.dddd56656.bra.rules.RuleCatalog;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.time.LocalDate;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuditRulesTest {
    private static final LocalDate REF_DATE = LocalDate.of(2026, 12, 19);

    private static Set<String> ruleIds(String json) {
        TopologyManifest m = ManifestValidator.parseManifest(JsonParser.parse(json));
        AuditReport report = AuditEngine.audit(m, "inline.json", Policy.empty(), REF_DATE);
        return report.activeFindings().stream().map(Finding::ruleId).collect(Collectors.toSet());
    }

    @Test
    void cleanAndVulnerableFixturesMatchExpectedRuleCoverage() throws Exception {
        TopologyManifest clean = BraCli.loadManifest(Path.of("examples/clean-bulkhead.json"));
        AuditReport cleanReport = AuditEngine.audit(clean, "examples/clean-bulkhead.json", Policy.empty(), REF_DATE);
        assertEquals(0, cleanReport.activeFindings().size(), () -> "Unexpected findings: " + cleanReport.activeFindings());

        TopologyManifest vuln = BraCli.loadManifest(Path.of("examples/vulnerable-monolith.json"));
        AuditReport vulnReport = AuditEngine.audit(vuln, "examples/vulnerable-monolith.json", Policy.empty(), REF_DATE);
        Set<String> hit = vulnReport.activeFindings().stream().map(Finding::ruleId).collect(Collectors.toSet());
        Set<String> all = RuleCatalog.all().stream().map(r -> r.id()).collect(Collectors.toSet());
        assertEquals(all, hit);
    }

    @Test
    void policySuppressesActiveAndIgnoresExpired() throws Exception {
        TopologyManifest vuln = BraCli.loadManifest(Path.of("examples/vulnerable-monolith.json"));
        Policy policy = BraCli.loadPolicy(Path.of("examples/policy-sample.json"));
        AuditReport report = AuditEngine.audit(vuln, "examples/vulnerable-monolith.json", policy, REF_DATE);

        assertTrue(report.suppressedFindings().stream()
                .anyMatch(f -> f.ruleId().equals("BRA010") && f.nodeId().equals("proj-fake-dr")));
        assertFalse(report.activeFindings().stream()
                .anyMatch(f -> f.ruleId().equals("BRA010") && f.nodeId().equals("proj-fake-dr")));

        assertTrue(report.activeFindings().stream()
                .anyMatch(f -> f.ruleId().equals("BRA004") && f.nodeId().equals("key-master")));
        assertEquals(1, report.expiredSuppressions().size());
        assertEquals("BRA004", report.expiredSuppressions().get(0).ruleId());
    }

    @Test
    void verifiesBra001AndBra002PositiveAndNegative() {
        String shared = """
                {
                  "schema_version": 1,
                  "nodes": [
                    { "id": "core", "type": "workload", "tier": "core", "project_id": "p1", "billing_id": "b1", "org_id": "o1", "provider": "gcp" },
                    { "id": "exp", "type": "workload", "tier": "experimental", "ai_facing": true, "project_id": "p1", "billing_id": "b1", "org_id": "o1", "provider": "gcp", "spend_limit": 100, "rate_limit": 10, "abuse_filter": true, "max_retries": 2, "backoff": "exponential" }
                  ],
                  "edges": []
                }
                """;
        Set<String> hit = ruleIds(shared);
        assertTrue(hit.contains("BRA001"));
        assertTrue(hit.contains("BRA002"));

        String split = """
                {
                  "schema_version": 1,
                  "nodes": [
                    { "id": "core", "type": "workload", "tier": "core", "project_id": "p1", "billing_id": "b1", "org_id": "o1", "provider": "gcp" },
                    { "id": "exp", "type": "workload", "tier": "experimental", "ai_facing": true, "project_id": "p2", "billing_id": "b2", "org_id": "o2", "provider": "aws", "spend_limit": 100, "rate_limit": 10, "abuse_filter": true, "max_retries": 2, "backoff": "exponential" }
                  ],
                  "edges": []
                }
                """;
        Set<String> splitHit = ruleIds(split);
        assertFalse(splitHit.contains("BRA001"));
        assertFalse(splitHit.contains("BRA002"));
    }

    @Test
    void verifiesBra003AndBra004PositiveAndNegative() {
        String badKey = """
                {
                  "schema_version": 1,
                  "nodes": [
                    { "id": "k1", "type": "api_key", "scopes": ["roles/editor"], "rotation_days": 120 }
                  ],
                  "edges": []
                }
                """;
        Set<String> badHit = ruleIds(badKey);
        assertTrue(badHit.contains("BRA003"));
        assertTrue(badHit.contains("BRA004"));

        String goodKey = """
                {
                  "schema_version": 1,
                  "nodes": [
                    { "id": "k1", "type": "api_key", "scopes": ["storage.read"], "rotation_days": 30, "expires_at": "2027-06-01" }
                  ],
                  "edges": []
                }
                """;
        Set<String> goodHit = ruleIds(goodKey);
        assertFalse(goodHit.contains("BRA003"));
        assertFalse(goodHit.contains("BRA004"));
    }

    @Test
    void verifiesBra005AndBra011PositiveAndNegative() {
        String badAi = """
                {
                  "schema_version": 1,
                  "nodes": [
                    { "id": "ai", "type": "workload", "tier": "supporting", "ai_facing": true, "max_retries": 8, "backoff": "none" }
                  ],
                  "edges": []
                }
                """;
        Set<String> badHit = ruleIds(badAi);
        assertTrue(badHit.contains("BRA005"));
        assertTrue(badHit.contains("BRA011"));

        String goodAi = """
                {
                  "schema_version": 1,
                  "nodes": [
                    { "id": "ai", "type": "workload", "tier": "supporting", "ai_facing": true, "spend_limit": true, "rate_limit": 30, "abuse_filter": "strict", "max_retries": 3, "backoff": "exponential_jitter" }
                  ],
                  "edges": []
                }
                """;
        Set<String> goodHit = ruleIds(goodAi);
        assertFalse(goodHit.contains("BRA005"));
        assertFalse(goodHit.contains("BRA011"));
    }

    @Test
    void verifiesBra006AndBra007PositiveAndNegative() {
        String fakeFb = """
                {
                  "schema_version": 1,
                  "nodes": [
                    { "id": "c1", "type": "workload", "tier": "core", "project_id": "p1", "billing_id": "b1", "org_id": "o1", "provider": "gcp" },
                    { "id": "fb", "type": "workload", "tier": "supporting", "project_id": "p2", "billing_id": "b1", "org_id": "o2", "provider": "aws" }
                  ],
                  "edges": [
                    { "from": "c1", "to": "fb", "kind": "fallback_to" }
                  ]
                }
                """;
        Set<String> fakeHit = ruleIds(fakeFb);
        assertTrue(fakeHit.contains("BRA006"));
        assertTrue(fakeHit.contains("BRA007"));

        String realFb = """
                {
                  "schema_version": 1,
                  "nodes": [
                    { "id": "c1", "type": "workload", "tier": "core", "project_id": "p1", "billing_id": "b1", "org_id": "o1", "provider": "gcp" },
                    { "id": "fb", "type": "workload", "tier": "supporting", "project_id": "p2", "billing_id": "b2", "org_id": "o2", "provider": "aws" }
                  ],
                  "edges": [
                    { "from": "c1", "to": "fb", "kind": "fallback_to" }
                  ]
                }
                """;
        Set<String> realHit = ruleIds(realFb);
        assertFalse(realHit.contains("BRA006"));
        assertFalse(realHit.contains("BRA007"));
    }

    @Test
    void verifiesBra008AndBra009PositiveAndNegative() {
        String coupled = """
                {
                  "schema_version": 1,
                  "nodes": [
                    { "id": "vpc", "type": "shared_resource" },
                    { "id": "c1", "type": "workload", "tier": "core", "multi_tenant": true, "per_tenant_quota": false, "project_id": "p1" },
                    { "id": "c2", "type": "workload", "tier": "core", "project_id": "p1" }
                  ],
                  "edges": [
                    { "from": "c1", "to": "vpc", "kind": "shares_vpc" },
                    { "from": "c2", "to": "vpc", "kind": "shares_vpc" }
                  ]
                }
                """;
        Set<String> badHit = ruleIds(coupled);
        assertTrue(badHit.contains("BRA008"));
        assertTrue(badHit.contains("BRA009"));

        String isolated = """
                {
                  "schema_version": 1,
                  "nodes": [
                    { "id": "c1", "type": "workload", "tier": "core", "multi_tenant": true, "per_tenant_quota": true, "project_id": "p1" },
                    { "id": "c2", "type": "workload", "tier": "core", "project_id": "p2" }
                  ],
                  "edges": []
                }
                """;
        Set<String> goodHit = ruleIds(isolated);
        assertFalse(goodHit.contains("BRA008"));
        assertFalse(goodHit.contains("BRA009"));
    }

    @Test
    void verifiesBra010AndBra012PositiveAndNegative() {
        String badOps = """
                {
                  "schema_version": 1,
                  "nodes": [
                    { "id": "org1", "type": "org", "org_id": "o1" },
                    { "id": "c1", "type": "workload", "tier": "core", "org_id": "o1", "project_id": "p1" },
                    { "id": "bak", "type": "backup", "org_id": "o1", "project_id": "p1", "data_escape_hatch": false }
                  ],
                  "edges": []
                }
                """;
        Set<String> badHit = ruleIds(badOps);
        assertTrue(badHit.contains("BRA010"));
        assertTrue(badHit.contains("BRA012"));

        String goodOps = """
                {
                  "schema_version": 1,
                  "nodes": [
                    { "id": "org1", "type": "org", "org_id": "o1", "appeal_contact": "sec-team", "runbook_url": "https://example.org/rb" },
                    { "id": "bg", "type": "contact", "org_id": "o-ext", "break_glass": true },
                    { "id": "c1", "type": "workload", "tier": "core", "org_id": "o1", "project_id": "p1" },
                    { "id": "bak", "type": "backup", "org_id": "o-vault", "project_id": "p-vault", "data_escape_hatch": true }
                  ],
                  "edges": [
                    { "from": "org1", "to": "bg", "kind": "depends_on" }
                  ]
                }
                """;
        Set<String> goodHit = ruleIds(goodOps);
        assertFalse(goodHit.contains("BRA010"));
        assertFalse(goodHit.contains("BRA012"));
    }
}
