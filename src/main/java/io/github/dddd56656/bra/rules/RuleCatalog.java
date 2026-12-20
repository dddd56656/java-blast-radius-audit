package io.github.dddd56656.bra.rules;

import io.github.dddd56656.bra.model.RuleDescriptor;
import io.github.dddd56656.bra.model.Severity;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Canonical catalog of all 12 deterministic blast-radius audit rules (BRA001..BRA012).
 */
public final class RuleCatalog {
    public static final String REPO_URI = "https://github.com/dddd56656/java-blast-radius-audit";

    private static final List<RuleDescriptor> RULES = List.of(
            new RuleDescriptor(
                    "BRA001", Severity.ERROR,
                    "Core/experimental shared project",
                    "Core production workload shares a cloud project with an experimental or non-core AI workload.",
                    "Isolate experimental and high-risk AI workloads into dedicated cloud projects.",
                    REPO_URI + "#bra001"
            ),
            new RuleDescriptor(
                    "BRA002", Severity.ERROR,
                    "Core/experimental shared billing account",
                    "Core production workload shares a billing account with an experimental or non-core AI workload.",
                    "Bind experimental AI workloads to a separate billing account with capped budget.",
                    REPO_URI + "#bra002"
            ),
            new RuleDescriptor(
                    "BRA003", Severity.ERROR,
                    "Over-broad or cross-tier credential",
                    "API key or service account holds wildcard/admin scopes or is reused across core and experimental tiers.",
                    "Apply least-privilege scopes and issue separate credentials per criticality tier.",
                    REPO_URI + "#bra003"
            ),
            new RuleDescriptor(
                    "BRA004", Severity.WARN,
                    "Long-lived or non-expiring credential",
                    "API key or service account lacks expires_at or rotation_days, or exceeds 90-day rotation.",
                    "Set explicit expiration dates and enforce rotation_days <= 90.",
                    REPO_URI + "#bra004"
            ),
            new RuleDescriptor(
                    "BRA005", Severity.ERROR,
                    "AI workload missing abuse or spend guardrails",
                    "AI-facing workload lacks spend_limit, rate_limit, or abuse_filter guardrails.",
                    "Enable spend limits, per-client rate limits, and content/abuse moderation filters.",
                    REPO_URI + "#bra005"
            ),
            new RuleDescriptor(
                    "BRA006", Severity.WARN,
                    "Core workload missing independent fallback",
                    "Core production workload has no fallback_to edge reaching an independent failure domain.",
                    "Add a fallback_to target in a distinct provider, org, billing account, and project.",
                    REPO_URI + "#bra006"
            ),
            new RuleDescriptor(
                    "BRA007", Severity.ERROR,
                    "False redundancy fallback",
                    "A fallback_to edge targets a node sharing project_id, billing_id, org_id, or provider with the primary.",
                    "Move failover targets outside the primary node's shared-fate domains.",
                    REPO_URI + "#bra007"
            ),
            new RuleDescriptor(
                    "BRA008", Severity.WARN,
                    "Articulation-point SPOF",
                    "Node is a Tarjan articulation point separating >= 2 core workloads or a shared infra fan-in hub.",
                    "Eliminate shared VPC, IAM, data, or key hubs coupling multiple core workloads.",
                    REPO_URI + "#bra008"
            ),
            new RuleDescriptor(
                    "BRA009", Severity.ERROR,
                    "Multi-tenant workload lacks bulkhead or quota",
                    "Multi-tenant workload lacks per_tenant_quota or shares a project or API key with another workload.",
                    "Enable per-tenant quotas and isolate tenants across separate projects and keys.",
                    REPO_URI + "#bra009"
            ),
            new RuleDescriptor(
                    "BRA010", Severity.WARN,
                    "Missing suspension response readiness",
                    "Org or project lacks appeal_contact, runbook_url, or independent out-of-org break_glass access.",
                    "Record an appeal contact, tested runbook URL, and out-of-org break-glass identity.",
                    REPO_URI + "#bra010"
            ),
            new RuleDescriptor(
                    "BRA011", Severity.WARN,
                    "Retry storm or ToS escalation risk",
                    "AI-facing or external-API workload has max_retries > 5 or missing/none backoff strategy.",
                    "Cap retries at <= 5 and configure exponential backoff with jitter.",
                    REPO_URI + "#bra011"
            ),
            new RuleDescriptor(
                    "BRA012", Severity.ERROR,
                    "Coupled backup or missing escape hatch",
                    "Backup/audit/DNS escape hatch shares primary project/org or lacks data_escape_hatch=true.",
                    "Store immutable backups and DNS/audit escape hatches in an independent vault org/project.",
                    REPO_URI + "#bra012"
            )
    );

    private static final Map<String, RuleDescriptor> BY_ID;

    static {
        Map<String, RuleDescriptor> map = new LinkedHashMap<>();
        for (RuleDescriptor r : RULES) {
            map.put(r.id(), r);
        }
        BY_ID = Collections.unmodifiableMap(map);
    }

    private RuleCatalog() {
    }

    public static List<RuleDescriptor> all() {
        return RULES;
    }

    public static RuleDescriptor byId(String id) {
        return BY_ID.get(id);
    }
}
