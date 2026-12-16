import type { AgentRecord, AuditEvent, GatewayMetrics, PolicyConfig } from "./types";

export const DEMO_POLICY: PolicyConfig = {
  mode: "enforce",
  block_unregistered_agents: true,
  require_token_when_configured: true,
  global_denied_tools: ["shell.exec", "system.shutdown", "fs.rm_rf"],
  blocked_argument_patterns: ["\\.\\./", "(?i)(rm\\s+-rf|mkfs\\.)", "(?i)(DROP\\s+TABLE|TRUNCATE\\s+TABLE)"],
  sensitive_keys: ["password", "secret", "token", "api_key", "authorization"],
  default_rate_limit_per_minute: 60,
};

export const DEMO_AGENTS: AgentRecord[] = [
  {
    agent_id: "cursor-ide-agent",
    name: "Cursor IDE Assistant",
    owner: "platform-eng",
    allowed_tools: ["github.*", "jira.read_*", "postgres.query_readonly"],
    denied_tools: ["github.delete_repo", "shell.exec"],
    max_calls_per_minute: 60,
    status: "active",
    environment: "workstation",
    created_at: "2026-12-16T09:00:00.000Z",
    notes: "Approved developer IDE coding assistant",
    has_token: true,
  },
  {
    agent_id: "ci-triage-bot",
    name: "CI Triage Bot",
    owner: "devops",
    allowed_tools: ["github.get_*", "github.list_*", "slack.post_message"],
    denied_tools: ["postgres.*", "fs.*"],
    max_calls_per_minute: 30,
    status: "active",
    environment: "ci",
    created_at: "2026-12-16T09:15:00.000Z",
    notes: "Read-only GitHub + Slack notifier",
    has_token: true,
  },
  {
    agent_id: "legacy-eval-runner",
    name: "Legacy Eval Runner",
    owner: "ml-ops",
    allowed_tools: ["s3.get_object"],
    denied_tools: [],
    max_calls_per_minute: 20,
    status: "suspended",
    environment: "staging",
    created_at: "2026-12-15T14:20:00.000Z",
    notes: "Suspended pending token rotation",
    has_token: true,
  },
];

export const DEMO_EVENTS: AuditEvent[] = [
  {
    event_id: "evt-1006",
    timestamp: "2026-12-16T18:52:14.120Z",
    agent_id: "Rogue-AutoGPT/0.9",
    agent_name: "Rogue-AutoGPT/0.9",
    is_shadow: true,
    server_name: "filesystem",
    rpc_method: "tools/call",
    tool_name: "fs.read_file",
    decision: "DENY",
    reason_code: "SHADOW_AGENT_BLOCKED",
    reason: "Unregistered shadow agent 'Rogue-AutoGPT/0.9' attempted to invoke 'fs.read_file'.",
    arguments_json: '{"path":"/etc/passwd"}',
    status_code: 403,
    duration_ms: 0.94,
    source_ip: "127.0.0.1",
    gateway_mode: "enforce",
  },
  {
    event_id: "evt-1005",
    timestamp: "2026-12-16T18:51:40.402Z",
    agent_id: "cursor-ide-agent",
    agent_name: "Cursor IDE Assistant",
    is_shadow: false,
    server_name: "postgres",
    rpc_method: "tools/call",
    tool_name: "postgres.query_readonly",
    decision: "ALLOW",
    reason_code: "POLICY_ALLOWED",
    reason: "Authorized agent 'cursor-ide-agent' permitted to call 'postgres.query_readonly'.",
    arguments_json: '{"sql":"SELECT id FROM users LIMIT 5","api_key":"[REDACTED]"}',
    status_code: 200,
    duration_ms: 6.31,
    source_ip: "127.0.0.1",
    gateway_mode: "enforce",
  },
  {
    event_id: "evt-1004",
    timestamp: "2026-12-16T18:50:12.088Z",
    agent_id: "unregistered-langchain-bot",
    agent_name: "unregistered-langchain-bot",
    is_shadow: true,
    server_name: "postgres",
    rpc_method: "tools/call",
    tool_name: "postgres.drop_table",
    decision: "DENY",
    reason_code: "SHADOW_AGENT_BLOCKED",
    reason: "Unregistered shadow agent 'unregistered-langchain-bot' attempted to invoke 'postgres.drop_table'.",
    arguments_json: '{"table":"orders"}',
    status_code: 403,
    duration_ms: 0.72,
    source_ip: "127.0.0.1",
    gateway_mode: "enforce",
  },
  {
    event_id: "evt-1003",
    timestamp: "2026-12-16T18:49:02.510Z",
    agent_id: "cursor-ide-agent",
    agent_name: "Cursor IDE Assistant",
    is_shadow: false,
    server_name: "workspace",
    rpc_method: "tools/call",
    tool_name: "shell.exec",
    decision: "DENY",
    reason_code: "GLOBAL_TOOL_DENIED",
    reason: "Tool 'shell.exec' is blocked by global denylist 'shell.exec'.",
    arguments_json: '{"cmd":"ls -la"}',
    status_code: 403,
    duration_ms: 1.05,
    source_ip: "127.0.0.1",
    gateway_mode: "enforce",
  },
  {
    event_id: "evt-1002",
    timestamp: "2026-12-16T18:48:18.901Z",
    agent_id: "ci-triage-bot",
    agent_name: "CI Triage Bot",
    is_shadow: false,
    server_name: "github",
    rpc_method: "tools/call",
    tool_name: "github.list_pull_requests",
    decision: "ALLOW",
    reason_code: "POLICY_ALLOWED",
    reason: "Authorized agent 'ci-triage-bot' permitted to call 'github.list_pull_requests'.",
    arguments_json: '{"repo":"acme/gateway","state":"open"}',
    status_code: 200,
    duration_ms: 4.85,
    source_ip: "127.0.0.1",
    gateway_mode: "enforce",
  },
];

export function computeMetricsFromEvents(events: AuditEvent[]): GatewayMetrics {
  const allowed = events.filter((e) => e.decision === "ALLOW").length;
  const blocked = events.filter((e) => e.decision === "DENY").length;
  const wouldBlock = events.filter((e) => e.decision === "WOULD_BLOCK").length;
  const shadow = events.filter((e) => e.is_shadow);
  const shadowMap = new Map<string, { attempts: number; last_seen: string }>();

  for (const evt of shadow) {
    const prev = shadowMap.get(evt.agent_id);
    if (!prev) {
      shadowMap.set(evt.agent_id, { attempts: 1, last_seen: evt.timestamp });
    } else {
      prev.attempts += 1;
      if (evt.timestamp > prev.last_seen) prev.last_seen = evt.timestamp;
    }
  }

  const avgLatency =
    events.length > 0
      ? Number((events.reduce((acc, item) => acc + item.duration_ms, 0) / events.length).toFixed(2))
      : 0;

  return {
    total_calls: events.length,
    allowed_calls: allowed,
    blocked_calls: blocked,
    would_block_calls: wouldBlock,
    shadow_calls: shadow.length,
    unique_shadow_agents: shadowMap.size,
    avg_latency_ms: avgLatency,
    top_tools: [],
    top_block_reasons: [],
    shadow_agents: Array.from(shadowMap.entries()).map(([agent_id, info]) => ({
      agent_id,
      attempts: info.attempts,
      last_seen: info.last_seen,
    })),
  };
}
