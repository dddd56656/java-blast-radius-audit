package io.github.dddd56656.bra;

import io.github.dddd56656.bra.json.JsonParser;
import io.github.dddd56656.bra.model.ManifestValidator;
import io.github.dddd56656.bra.model.Policy;
import io.github.dddd56656.bra.model.TopologyManifest;
import io.github.dddd56656.bra.model.ValidationException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ManifestValidationTest {

    @Test
    void acceptsValidMinimalManifestAndPolicy() {
        String manifestJson = """
                {
                  "schema_version": 1,
                  "nodes": [
                    { "id": "p1", "type": "project" },
                    { "id": "w1", "type": "workload", "tier": "core" }
                  ],
                  "edges": [
                    { "from": "w1", "to": "p1", "kind": "runs_in" }
                  ]
                }
                """;
        TopologyManifest manifest = ManifestValidator.parseManifest(JsonParser.parse(manifestJson));
        assertEquals(1, manifest.schemaVersion());
        assertEquals(2, manifest.nodes().size());
        assertEquals(1, manifest.edges().size());

        String policyJson = """
                {
                  "schema_version": 1,
                  "suppressions": [
                    {
                      "rule_id": "BRA010",
                      "node_id": "p1",
                      "reason": "Migration in progress",
                      "expires_on": "2027-01-15",
                      "owner": "platform"
                    }
                  ]
                }
                """;
        Policy policy = ManifestValidator.parsePolicy(JsonParser.parse(policyJson));
        assertEquals(1, policy.suppressions().size());
    }

    @Test
    void rejectsWrongSchemaVersion() {
        String json = "{\"schema_version\":2,\"nodes\":[{\"id\":\"p1\",\"type\":\"project\"}],\"edges\":[]}";
        assertThrows(ValidationException.class, () -> ManifestValidator.parseManifest(JsonParser.parse(json)));
    }

    @Test
    void rejectsUnknownKeysInNodeAndManifest() {
        String badRoot = "{\"schema_version\":1,\"extra\":true,\"nodes\":[{\"id\":\"p1\",\"type\":\"project\"}],\"edges\":[]}";
        assertThrows(ValidationException.class, () -> ManifestValidator.parseManifest(JsonParser.parse(badRoot)));

        String badNode = "{\"schema_version\":1,\"nodes\":[{\"id\":\"w1\",\"type\":\"workload\",\"spned_limit\":10}],\"edges\":[]}";
        assertThrows(ValidationException.class, () -> ManifestValidator.parseManifest(JsonParser.parse(badNode)));
    }

    @Test
    void rejectsDuplicateNodeIdsDanglingEdgesAndSelfLoops() {
        String dup = "{\"schema_version\":1,\"nodes\":[{\"id\":\"n1\",\"type\":\"project\"},{\"id\":\"n1\",\"type\":\"project\"}],\"edges\":[]}";
        assertThrows(ValidationException.class, () -> ManifestValidator.parseManifest(JsonParser.parse(dup)));

        String dangling = "{\"schema_version\":1,\"nodes\":[{\"id\":\"n1\",\"type\":\"project\"}],\"edges\":[{\"from\":\"n1\",\"to\":\"missing\",\"kind\":\"depends_on\"}]}";
        assertThrows(ValidationException.class, () -> ManifestValidator.parseManifest(JsonParser.parse(dangling)));

        String selfLoop = "{\"schema_version\":1,\"nodes\":[{\"id\":\"n1\",\"type\":\"project\"}],\"edges\":[{\"from\":\"n1\",\"to\":\"n1\",\"kind\":\"depends_on\"}]}";
        assertThrows(ValidationException.class, () -> ManifestValidator.parseManifest(JsonParser.parse(selfLoop)));
    }

    @Test
    void rejectsInvalidEnumsDatesUrlsAndNegativeLimits() {
        String badType = "{\"schema_version\":1,\"nodes\":[{\"id\":\"n1\",\"type\":\"vm\"}],\"edges\":[]}";
        assertThrows(ValidationException.class, () -> ManifestValidator.parseManifest(JsonParser.parse(badType)));

        String badDate = "{\"schema_version\":1,\"nodes\":[{\"id\":\"k1\",\"type\":\"api_key\",\"expires_at\":\"2026-02-30\"}],\"edges\":[]}";
        assertThrows(ValidationException.class, () -> ManifestValidator.parseManifest(JsonParser.parse(badDate)));

        String badUrl = "{\"schema_version\":1,\"nodes\":[{\"id\":\"p1\",\"type\":\"project\",\"runbook_url\":\"ftp://bad\"}],\"edges\":[]}";
        assertThrows(ValidationException.class, () -> ManifestValidator.parseManifest(JsonParser.parse(badUrl)));

        String badLimit = "{\"schema_version\":1,\"nodes\":[{\"id\":\"w1\",\"type\":\"workload\",\"spend_limit\":-5}],\"edges\":[]}";
        assertThrows(ValidationException.class, () -> ManifestValidator.parseManifest(JsonParser.parse(badLimit)));

        String badPolicyRule = """
                {
                  "schema_version": 1,
                  "suppressions": [
                    { "rule_id": "BRA999", "node_id": "n1", "reason": "r", "expires_on": "2027-01-01", "owner": "o" }
                  ]
                }
                """;
        assertThrows(ValidationException.class, () -> ManifestValidator.parsePolicy(JsonParser.parse(badPolicyRule)));

        String badPolicyDate = """
                {
                  "schema_version": 1,
                  "suppressions": [
                    { "rule_id": "BRA001", "node_id": "n1", "reason": "r", "expires_on": "2026-02-30", "owner": "o" }
                  ]
                }
                """;
        assertThrows(ValidationException.class, () -> ManifestValidator.parsePolicy(JsonParser.parse(badPolicyDate)));
    }
}
