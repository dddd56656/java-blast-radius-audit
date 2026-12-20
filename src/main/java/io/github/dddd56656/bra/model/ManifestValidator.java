package io.github.dddd56656.bra.model;

import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Fail-closed validator converting parsed JSON values into TopologyManifest or Policy objects.
 */
public final class ManifestValidator {
    private static final DateTimeFormatter STRICT_ISO_DATE =
            DateTimeFormatter.ofPattern("uuuu-MM-dd").withResolverStyle(ResolverStyle.STRICT);
    private static final Pattern RULE_ID_PATTERN = Pattern.compile("^BRA(00[1-9]|01[0-2])$");

    private static final Set<String> MANIFEST_KEYS = Set.of(
            "schema_version", "metadata", "nodes", "edges"
    );
    private static final Set<String> NODE_KEYS = Set.of(
            "id", "type", "tier", "ai_facing", "multi_tenant", "provider", "org_id", "billing_id",
            "project_id", "scopes", "rotation_days", "expires_at", "spend_limit", "rate_limit",
            "abuse_filter", "max_retries", "backoff", "appeal_contact", "runbook_url",
            "break_glass", "data_escape_hatch", "external_backup", "per_tenant_quota"
    );
    private static final Set<String> EDGE_KEYS = Set.of("from", "to", "kind");
    private static final Set<String> POLICY_KEYS = Set.of("schema_version", "suppressions");
    private static final Set<String> SUPPRESSION_KEYS = Set.of(
            "rule_id", "node_id", "reason", "expires_on", "owner"
    );
    private static final Set<String> BACKOFF_VALUES = Set.of(
            "none", "fixed", "exponential", "exponential_jitter", "jittered"
    );

    private ManifestValidator() {
    }

    public static TopologyManifest parseManifest(Object root) {
        Map<String, Object> obj = requireObject(root, "manifest root");
        rejectUnknownKeys(obj, MANIFEST_KEYS, "manifest");
        int schemaVersion = requireSchemaVersion(obj, TopologyManifest.SUPPORTED_SCHEMA_VERSION, "manifest");

        Map<String, Object> metadata = new LinkedHashMap<>();
        if (obj.containsKey("metadata") && obj.get("metadata") != null) {
            metadata.putAll(requireObject(obj.get("metadata"), "metadata"));
        }

        List<Object> rawNodes = requireArray(obj, "nodes", "manifest");
        if (rawNodes.isEmpty()) {
            throw new ValidationException("manifest.nodes must contain at least one node");
        }
        List<TopologyNode> nodes = new ArrayList<>(rawNodes.size());
        Set<String> seenIds = new LinkedHashSet<>();
        for (int i = 0; i < rawNodes.size(); i++) {
            String ctx = "nodes[" + i + "]";
            TopologyNode node = parseNode(requireObject(rawNodes.get(i), ctx), ctx);
            if (!seenIds.add(node.id())) {
                throw new ValidationException("Duplicate node id: " + node.id());
            }
            nodes.add(node);
        }

        List<Object> rawEdges = requireArray(obj, "edges", "manifest");
        List<TopologyEdge> edges = new ArrayList<>(rawEdges.size());
        for (int i = 0; i < rawEdges.size(); i++) {
            String ctx = "edges[" + i + "]";
            TopologyEdge edge = parseEdge(requireObject(rawEdges.get(i), ctx), seenIds, ctx);
            edges.add(edge);
        }

        return new TopologyManifest(schemaVersion, metadata, nodes, edges);
    }

    public static Policy parsePolicy(Object root) {
        Map<String, Object> obj = requireObject(root, "policy root");
        rejectUnknownKeys(obj, POLICY_KEYS, "policy");
        int schemaVersion = requireSchemaVersion(obj, Policy.SUPPORTED_SCHEMA_VERSION, "policy");

        List<Object> rawSuppressions = requireArray(obj, "suppressions", "policy");
        List<Suppression> suppressions = new ArrayList<>(rawSuppressions.size());
        for (int i = 0; i < rawSuppressions.size(); i++) {
            String ctx = "suppressions[" + i + "]";
            Map<String, Object> entry = requireObject(rawSuppressions.get(i), ctx);
            rejectUnknownKeys(entry, SUPPRESSION_KEYS, ctx);
            String ruleId = requireNonBlankString(entry, "rule_id", ctx).toUpperCase(Locale.ROOT);
            if (!RULE_ID_PATTERN.matcher(ruleId).matches()) {
                throw new ValidationException(ctx + ".rule_id must match BRA001..BRA012, got: " + ruleId);
            }
            String nodeId = requireNonBlankString(entry, "node_id", ctx);
            String reason = requireNonBlankString(entry, "reason", ctx);
            String owner = requireNonBlankString(entry, "owner", ctx);
            LocalDate expiresOn = parseStrictDate(requireNonBlankString(entry, "expires_on", ctx), ctx + ".expires_on");
            suppressions.add(new Suppression(ruleId, nodeId, reason, expiresOn, owner));
        }
        return new Policy(schemaVersion, suppressions);
    }

    private static TopologyNode parseNode(Map<String, Object> obj, String ctx) {
        rejectUnknownKeys(obj, NODE_KEYS, ctx);
        String id = requireNonBlankString(obj, "id", ctx);
        ensureNoControlChars(id, ctx + ".id");
        NodeType type = NodeType.fromWire(requireNonBlankString(obj, "type", ctx));
        String tierRaw = optionalNonBlankString(obj, "tier", ctx);
        Tier tier;
        if (tierRaw != null) {
            tier = Tier.fromWire(tierRaw);
        } else {
            tier = (type == NodeType.WORKLOAD) ? Tier.SUPPORTING : null;
        }

        boolean aiFacing = optionalBoolean(obj, "ai_facing", false, ctx);
        boolean multiTenant = optionalBoolean(obj, "multi_tenant", false, ctx);
        String provider = optionalNonBlankString(obj, "provider", ctx);
        String orgId = optionalNonBlankString(obj, "org_id", ctx);
        String billingId = optionalNonBlankString(obj, "billing_id", ctx);
        String projectId = optionalNonBlankString(obj, "project_id", ctx);
        List<String> scopes = optionalStringList(obj, "scopes", ctx);
        Integer rotationDays = optionalNonNegativeInt(obj, "rotation_days", ctx);
        String expiresAtRaw = optionalDateOrTimestampString(obj, "expires_at", ctx);
        LocalDate expiresAt = expiresAtRaw == null ? null : parseStrictDate(expiresAtRaw, ctx + ".expires_at");

        boolean hasSpendLimit = optionalLimitConfigured(obj, "spend_limit", ctx);
        boolean hasRateLimit = optionalLimitConfigured(obj, "rate_limit", ctx);
        boolean hasAbuseFilter = optionalFlagOrLabel(obj, "abuse_filter", ctx);
        Integer maxRetries = optionalNonNegativeInt(obj, "max_retries", ctx);
        String backoff = optionalNonBlankString(obj, "backoff", ctx);
        if (backoff != null) {
            backoff = backoff.toLowerCase(Locale.ROOT);
            if (!BACKOFF_VALUES.contains(backoff)) {
                throw new ValidationException(ctx + ".backoff must be one of " + BACKOFF_VALUES + ", got: " + backoff);
            }
        }
        String appealContact = optionalNonBlankString(obj, "appeal_contact", ctx);
        String runbookUrl = optionalNonBlankString(obj, "runbook_url", ctx);
        if (runbookUrl != null && !runbookUrl.startsWith("https://") && !runbookUrl.startsWith("http://")) {
            throw new ValidationException(ctx + ".runbook_url must start with http:// or https://");
        }
        boolean breakGlass = optionalBoolean(obj, "break_glass", false, ctx);
        boolean dataEscapeHatch = optionalBoolean(obj, "data_escape_hatch", false, ctx);
        boolean externalBackup = optionalBoolean(obj, "external_backup", false, ctx);
        boolean perTenantQuota = optionalBoolean(obj, "per_tenant_quota", false, ctx);

        return new TopologyNode(
                id, type, tier, aiFacing, multiTenant, provider, orgId, billingId, projectId,
                scopes, rotationDays, expiresAt, hasSpendLimit, hasRateLimit, hasAbuseFilter,
                maxRetries, backoff, appealContact, runbookUrl, breakGlass,
                dataEscapeHatch, externalBackup, perTenantQuota
        );
    }

    private static TopologyEdge parseEdge(Map<String, Object> obj, Set<String> nodeIds, String ctx) {
        rejectUnknownKeys(obj, EDGE_KEYS, ctx);
        String from = requireNonBlankString(obj, "from", ctx);
        String to = requireNonBlankString(obj, "to", ctx);
        EdgeKind kind = EdgeKind.fromWire(requireNonBlankString(obj, "kind", ctx));
        if (!nodeIds.contains(from)) {
            throw new ValidationException(ctx + ".from references unknown node: " + from);
        }
        if (!nodeIds.contains(to)) {
            throw new ValidationException(ctx + ".to references unknown node: " + to);
        }
        if (from.equals(to)) {
            throw new ValidationException(ctx + " must not be a self-loop on node: " + from);
        }
        return new TopologyEdge(from, to, kind);
    }

    private static int requireSchemaVersion(Map<String, Object> obj, int expected, String ctx) {
        if (!obj.containsKey("schema_version") || obj.get("schema_version") == null) {
            throw new ValidationException(ctx + ".schema_version is required");
        }
        Object raw = obj.get("schema_version");
        if (!(raw instanceof Long l)) {
            throw new ValidationException(ctx + ".schema_version must be integer " + expected);
        }
        if (l != expected) {
            throw new ValidationException("Unsupported " + ctx + ".schema_version: " + l + " (expected " + expected + ")");
        }
        return expected;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> requireObject(Object raw, String ctx) {
        if (!(raw instanceof Map<?, ?> map)) {
            throw new ValidationException(ctx + " must be a JSON object");
        }
        return (Map<String, Object>) map;
    }

    private static List<Object> requireArray(Map<String, Object> obj, String key, String ctx) {
        if (!obj.containsKey(key) || !(obj.get(key) instanceof List<?> list)) {
            throw new ValidationException(ctx + "." + key + " must be a JSON array");
        }
        return new ArrayList<>(list);
    }

    private static void rejectUnknownKeys(Map<String, Object> obj, Set<String> allowed, String ctx) {
        for (String key : obj.keySet()) {
            if (!allowed.contains(key)) {
                throw new ValidationException("Unknown field " + ctx + "." + key);
            }
        }
    }

    private static String requireNonBlankString(Map<String, Object> obj, String key, String ctx) {
        if (!obj.containsKey(key) || obj.get(key) == null) {
            throw new ValidationException(ctx + "." + key + " is required");
        }
        Object raw = obj.get(key);
        if (!(raw instanceof String s)) {
            throw new ValidationException(ctx + "." + key + " must be a string");
        }
        String trimmed = s.trim();
        if (trimmed.isEmpty()) {
            throw new ValidationException(ctx + "." + key + " must not be blank");
        }
        return trimmed;
    }

    private static String optionalNonBlankString(Map<String, Object> obj, String key, String ctx) {
        if (!obj.containsKey(key) || obj.get(key) == null) {
            return null;
        }
        Object raw = obj.get(key);
        if (!(raw instanceof String s)) {
            throw new ValidationException(ctx + "." + key + " must be a string");
        }
        String trimmed = s.trim();
        if (trimmed.isEmpty()) {
            throw new ValidationException(ctx + "." + key + " must not be blank when provided");
        }
        return trimmed;
    }

    private static String optionalDateOrTimestampString(Map<String, Object> obj, String key, String ctx) {
        String raw = optionalNonBlankString(obj, key, ctx);
        if (raw == null) {
            return null;
        }
        if (raw.length() >= 10 && (raw.length() == 10 || raw.charAt(10) == 'T')) {
            return raw.substring(0, 10);
        }
        throw new ValidationException(ctx + "." + key + " must be an ISO-8601 date (YYYY-MM-DD), got: " + raw);
    }

    private static LocalDate parseStrictDate(String raw, String ctx) {
        try {
            return LocalDate.parse(raw, STRICT_ISO_DATE);
        } catch (DateTimeParseException e) {
            throw new ValidationException(ctx + " is not a valid calendar date (YYYY-MM-DD): " + raw, e);
        }
    }

    private static boolean optionalBoolean(Map<String, Object> obj, String key, boolean fallback, String ctx) {
        if (!obj.containsKey(key) || obj.get(key) == null) {
            return fallback;
        }
        Object raw = obj.get(key);
        if (!(raw instanceof Boolean b)) {
            throw new ValidationException(ctx + "." + key + " must be a boolean");
        }
        return b;
    }

    private static boolean optionalLimitConfigured(Map<String, Object> obj, String key, String ctx) {
        if (!obj.containsKey(key) || obj.get(key) == null) {
            return false;
        }
        Object raw = obj.get(key);
        if (raw instanceof Boolean b) {
            return b;
        }
        if (raw instanceof Long l) {
            if (l < 0) {
                throw new ValidationException(ctx + "." + key + " must not be negative");
            }
            return l > 0;
        }
        if (raw instanceof Double d) {
            if (!Double.isFinite(d) || d < 0.0) {
                throw new ValidationException(ctx + "." + key + " must be a non-negative finite number");
            }
            return d > 0.0;
        }
        throw new ValidationException(ctx + "." + key + " must be a boolean or non-negative number");
    }

    private static boolean optionalFlagOrLabel(Map<String, Object> obj, String key, String ctx) {
        if (!obj.containsKey(key) || obj.get(key) == null) {
            return false;
        }
        Object raw = obj.get(key);
        if (raw instanceof Boolean b) {
            return b;
        }
        if (raw instanceof String s) {
            String norm = s.trim().toLowerCase(Locale.ROOT);
            if (norm.isEmpty() || norm.equals("none") || norm.equals("disabled") || norm.equals("off")) {
                return false;
            }
            return true;
        }
        throw new ValidationException(ctx + "." + key + " must be a boolean or string");
    }

    private static Integer optionalNonNegativeInt(Map<String, Object> obj, String key, String ctx) {
        if (!obj.containsKey(key) || obj.get(key) == null) {
            return null;
        }
        Object raw = obj.get(key);
        if (!(raw instanceof Long l) || l < 0 || l > Integer.MAX_VALUE) {
            throw new ValidationException(ctx + "." + key + " must be a non-negative integer");
        }
        return l.intValue();
    }

    private static List<String> optionalStringList(Map<String, Object> obj, String key, String ctx) {
        if (!obj.containsKey(key) || obj.get(key) == null) {
            return List.of();
        }
        Object raw = obj.get(key);
        if (!(raw instanceof List<?> list)) {
            throw new ValidationException(ctx + "." + key + " must be an array of strings");
        }
        List<String> result = new ArrayList<>(list.size());
        for (int i = 0; i < list.size(); i++) {
            Object item = list.get(i);
            if (!(item instanceof String s) || s.trim().isEmpty()) {
                throw new ValidationException(ctx + "." + key + "[" + i + "] must be a non-blank string");
            }
            result.add(s.trim());
        }
        return result;
    }

    private static void ensureNoControlChars(String value, String ctx) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                throw new ValidationException(ctx + " must not contain control characters");
            }
        }
    }
}
