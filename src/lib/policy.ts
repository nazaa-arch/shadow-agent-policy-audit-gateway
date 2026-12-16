import type { AgentRecord, DryRunEvaluation, PolicyConfig } from "./types";

/**
 * Convert glob patterns (e.g. `github.*`) into case-sensitive RegExp checks,
 * mirroring Python's `fnmatch.fnmatchcase`.
 */
export function matchesGlob(value: string, pattern: string): boolean {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`).test(value);
}

export function findMatchingRule(toolName: string, patterns: string[]): string | null {
  for (const pattern of patterns) {
    if (matchesGlob(toolName, pattern)) {
      return pattern;
    }
  }
  return null;
}

/**
 * Client-side policy evaluator mirroring `shadow_gateway.policy.PolicyEngine`
 * for instant dry-run simulation in the Next.js audit UI.
 */
export function evaluateDryRunPolicy(
  agentId: string,
  toolName: string,
  agents: AgentRecord[],
  policy: PolicyConfig
): DryRunEvaluation {
  const trimmedAgent = agentId.trim();
  const agent = agents.find((item) => item.agent_id === trimmedAgent);

  const blockOrMonitor = (
    reason_code: string,
    reason: string,
    is_shadow: boolean
  ): DryRunEvaluation => {
    if (policy.mode === "audit_only") {
      return {
        allowed: true,
        decision: "WOULD_BLOCK",
        reason_code,
        reason: `[AUDIT_ONLY] ${reason}`,
        is_shadow,
      };
    }
    return {
      allowed: false,
      decision: "DENY",
      reason_code,
      reason,
      is_shadow,
    };
  };

  if (!agent) {
    if (policy.block_unregistered_agents) {
      const label = trimmedAgent || "unknown-shadow-agent";
      return blockOrMonitor(
        "SHADOW_AGENT_BLOCKED",
        `Unregistered shadow agent '${label}' attempted to invoke '${toolName}'.`,
        true
      );
    }
    return {
      allowed: true,
      decision: "ALLOW",
      reason_code: "SHADOW_AGENT_PERMITTED",
      reason: "Unregistered agent permitted by policy configuration.",
      is_shadow: true,
    };
  }

  if (agent.status !== "active") {
    return blockOrMonitor(
      `AGENT_${agent.status.toUpperCase()}`,
      `Agent '${agent.agent_id}' is ${agent.status} and cannot invoke tools.`,
      false
    );
  }

  const globalDenied = findMatchingRule(toolName, policy.global_denied_tools);
  if (globalDenied) {
    return blockOrMonitor(
      "GLOBAL_TOOL_DENIED",
      `Tool '${toolName}' is blocked by global denylist '${globalDenied}'.`,
      false
    );
  }

  const agentDenied = findMatchingRule(toolName, agent.denied_tools);
  if (agentDenied) {
    return blockOrMonitor(
      "AGENT_TOOL_DENIED",
      `Tool '${toolName}' is denied for agent '${agent.agent_id}' (${agentDenied}).`,
      false
    );
  }

  const allowedMatch = findMatchingRule(toolName, agent.allowed_tools);
  if (!allowedMatch) {
    return blockOrMonitor(
      "TOOL_NOT_IN_ALLOWLIST",
      `Tool '${toolName}' is not in allowlist for agent '${agent.agent_id}'.`,
      false
    );
  }

  return {
    allowed: true,
    decision: "ALLOW",
    reason_code: "POLICY_ALLOWED",
    reason: `Authorized agent '${agent.agent_id}' permitted to call '${toolName}'.`,
    is_shadow: false,
  };
}
