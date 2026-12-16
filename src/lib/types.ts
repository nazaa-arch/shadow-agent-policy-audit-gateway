export type GatewayMode = "enforce" | "audit_only";
export type AgentStatus = "active" | "suspended" | "revoked";
export type DecisionType = "ALLOW" | "DENY" | "WOULD_BLOCK" | "UPSTREAM_ERROR";

export interface AgentRecord {
  agent_id: string;
  name: string;
  owner: string;
  allowed_tools: string[];
  denied_tools: string[];
  max_calls_per_minute: number;
  status: AgentStatus;
  environment: string;
  created_at: string;
  notes: string;
  has_token?: boolean;
}

export interface PolicyConfig {
  mode: GatewayMode;
  block_unregistered_agents: boolean;
  require_token_when_configured: boolean;
  global_denied_tools: string[];
  blocked_argument_patterns: string[];
  sensitive_keys: string[];
  default_rate_limit_per_minute: number;
}

export interface AuditEvent {
  event_id: string;
  timestamp: string;
  agent_id: string;
  agent_name: string;
  is_shadow: boolean;
  server_name: string;
  rpc_method: string;
  tool_name: string;
  decision: DecisionType;
  reason_code: string;
  reason: string;
  arguments_json: string;
  status_code: number;
  duration_ms: number;
  source_ip: string;
  gateway_mode: GatewayMode;
}

export interface GatewayMetrics {
  total_calls: number;
  allowed_calls: number;
  blocked_calls: number;
  would_block_calls: number;
  shadow_calls: number;
  unique_shadow_agents: number;
  avg_latency_ms: number;
  top_tools: Array<{ tool_name: string; count: number }>;
  top_block_reasons: Array<{ reason_code: string; count: number }>;
  shadow_agents: Array<{ agent_id: string; attempts: number; last_seen: string }>;
}

export interface DryRunEvaluation {
  allowed: boolean;
  decision: DecisionType;
  reason_code: string;
  reason: string;
  is_shadow: boolean;
}
