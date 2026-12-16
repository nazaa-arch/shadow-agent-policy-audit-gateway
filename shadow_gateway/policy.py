"""Policy evaluation engine, argument redaction/guardrails, and rate limiting."""

from __future__ import annotations

import fnmatch
import json
import re
import threading
import time
from collections import defaultdict, deque
from typing import Any, Callable

from .models import (
    AgentRecord,
    AgentStatus,
    DecisionType,
    GatewayMode,
    PolicyConfig,
    PolicyDecision,
    ToolCallRequest,
)
from .registry import AgentRegistry, verify_token


class SlidingWindowLimiter:
    """Thread-safe sliding 60-second window rate limiter per agent."""

    def __init__(self, clock: Callable[[], float] | None = None) -> None:
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._windows: dict[str, deque[float]] = defaultdict(deque)

    def check_and_record(self, key: str, limit_per_minute: int) -> tuple[bool, int]:
        """Return (allowed, current_count) within the last 60 seconds."""
        if limit_per_minute <= 0:
            return True, 0
        now = self._clock()
        cutoff = now - 60.0
        with self._lock:
            bucket = self._windows[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit_per_minute:
                return False, len(bucket)
            bucket.append(now)
            return True, len(bucket)


def redact_arguments(value: Any, sensitive_keys: list[str]) -> Any:
    """Recursively mask sensitive keys and bearer-like tokens before audit logging."""
    lowered = {k.lower() for k in sensitive_keys}
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if any(sens in key_str.lower() for sens in lowered):
                sanitized[key_str] = "[REDACTED]"
            else:
                sanitized[key_str] = redact_arguments(v, sensitive_keys)
        return sanitized
    if isinstance(value, list):
        return [redact_arguments(item, sensitive_keys) for item in value]
    if isinstance(value, str):
        if value.startswith("Bearer ") or value.startswith("sk-") or value.startswith("ghp_"):
            return "[REDACTED_SECRET]"
        return value[:500]
    return value


def _matches_any(tool_name: str, patterns: list[str]) -> str | None:
    for pattern in patterns:
        if fnmatch.fnmatchcase(tool_name, pattern):
            return pattern
    return None


class PolicyEngine:
    """Evaluates MCP/tool calls against registered agents, tool rules, DLP, and rate limits."""

    def __init__(
        self,
        registry: AgentRegistry,
        rate_limiter: SlidingWindowLimiter | None = None,
    ) -> None:
        self._registry = registry
        self._limiter = rate_limiter or SlidingWindowLimiter()

    @property
    def registry(self) -> AgentRegistry:
        return self._registry

    def evaluate(self, request: ToolCallRequest) -> PolicyDecision:
        """Evaluate a tool call request and produce an enforcement/audit decision."""
        cfg = self._registry.policy_config
        redacted = redact_arguments(request.arguments, cfg.sensitive_keys)
        if not isinstance(redacted, dict):
            redacted = {"value": redacted}

        agent_id = (request.agent_id or "").strip()
        agent = self._registry.get(agent_id) if agent_id else None

        # 1. Shadow-agent check (unregistered or missing identity)
        if agent is None:
            shadow_name = agent_id or (request.user_agent or "unknown-shadow-agent")
            if cfg.block_unregistered_agents:
                return self._block_or_monitor(
                    cfg=cfg,
                    reason_code="SHADOW_AGENT_BLOCKED",
                    reason=(
                        f"Unregistered shadow agent '{shadow_name}' attempted to invoke "
                        f"'{request.tool_name}'."
                    ),
                    is_shadow=True,
                    agent_name=shadow_name,
                    matched_rule="policy.block_unregistered_agents",
                    http_status=403,
                    redacted_arguments=redacted,
                )
            return PolicyDecision(
                allowed=True,
                decision=DecisionType.ALLOW.value,
                reason_code="SHADOW_AGENT_PERMITTED",
                reason="Unregistered agent permitted by policy configuration.",
                is_shadow=True,
                agent_name=shadow_name,
                matched_rule="policy.allow_unregistered",
                http_status=200,
                redacted_arguments=redacted,
            )

        # 2. Agent lifecycle status check
        if agent.status != AgentStatus.ACTIVE.value:
            return self._block_or_monitor(
                cfg=cfg,
                reason_code=f"AGENT_{agent.status.upper()}",
                reason=f"Agent '{agent.agent_id}' is {agent.status} and cannot invoke tools.",
                is_shadow=False,
                agent_name=agent.name,
                matched_rule=f"agent.status={agent.status}",
                http_status=403,
                redacted_arguments=redacted,
            )

        # 3. Credential verification when token hash is configured
        if cfg.require_token_when_configured and agent.token_sha256:
            if not verify_token(request.token, agent.token_sha256):
                return self._block_or_monitor(
                    cfg=cfg,
                    reason_code="INVALID_AGENT_TOKEN",
                    reason=f"Credential verification failed for agent '{agent.agent_id}'.",
                    is_shadow=True,
                    agent_name=agent.name,
                    matched_rule="agent.token_sha256",
                    http_status=401,
                    redacted_arguments=redacted,
                )

        # 4. Global tool denylist
        global_denied = _matches_any(request.tool_name, cfg.global_denied_tools)
        if global_denied is not None:
            return self._block_or_monitor(
                cfg=cfg,
                reason_code="GLOBAL_TOOL_DENIED",
                reason=f"Tool '{request.tool_name}' is blocked by global denylist '{global_denied}'.",
                is_shadow=False,
                agent_name=agent.name,
                matched_rule=f"global_denied_tools:{global_denied}",
                http_status=403,
                redacted_arguments=redacted,
            )

        # 5. Agent-level denylist & allowlist
        agent_denied = _matches_any(request.tool_name, agent.denied_tools)
        if agent_denied is not None:
            return self._block_or_monitor(
                cfg=cfg,
                reason_code="AGENT_TOOL_DENIED",
                reason=f"Tool '{request.tool_name}' is denied for agent '{agent.agent_id}' ({agent_denied}).",
                is_shadow=False,
                agent_name=agent.name,
                matched_rule=f"agent.denied_tools:{agent_denied}",
                http_status=403,
                redacted_arguments=redacted,
            )

        # Discovery methods like tools/list are allowed for active verified agents
        is_discovery = request.rpc_method in {"tools/list", "resources/list", "prompts/list", "initialize"}
        if not is_discovery:
            allowed_match = _matches_any(request.tool_name, agent.allowed_tools)
            if allowed_match is None:
                return self._block_or_monitor(
                    cfg=cfg,
                    reason_code="TOOL_NOT_IN_ALLOWLIST",
                    reason=f"Tool '{request.tool_name}' is not in allowlist for agent '{agent.agent_id}'.",
                    is_shadow=False,
                    agent_name=agent.name,
                    matched_rule="agent.allowed_tools",
                    http_status=403,
                    redacted_arguments=redacted,
                )
        else:
            allowed_match = request.rpc_method

        # 6. Argument guardrail scan
        matched_pattern = self._scan_arguments(request.arguments, cfg.blocked_argument_patterns)
        if matched_pattern is not None:
            return self._block_or_monitor(
                cfg=cfg,
                reason_code="ARGUMENT_GUARDRAIL_TRIGGERED",
                reason=f"Tool arguments matched blocked guardrail pattern '{matched_pattern}'.",
                is_shadow=False,
                agent_name=agent.name,
                matched_rule=f"blocked_argument_patterns:{matched_pattern}",
                http_status=403,
                redacted_arguments=redacted,
            )

        # 7. Per-agent sliding-window rate limit
        rate_ok, current_count = self._limiter.check_and_record(
            agent.agent_id, agent.max_calls_per_minute
        )
        if not rate_ok:
            return self._block_or_monitor(
                cfg=cfg,
                reason_code="RATE_LIMIT_EXCEEDED",
                reason=(
                    f"Agent '{agent.agent_id}' exceeded rate limit "
                    f"({current_count}/{agent.max_calls_per_minute} calls/min)."
                ),
                is_shadow=False,
                agent_name=agent.name,
                matched_rule="agent.max_calls_per_minute",
                http_status=429,
                redacted_arguments=redacted,
            )

        return PolicyDecision(
            allowed=True,
            decision=DecisionType.ALLOW.value,
            reason_code="POLICY_ALLOWED",
            reason=f"Authorized agent '{agent.agent_id}' permitted to call '{request.tool_name}'.",
            is_shadow=False,
            agent_name=agent.name,
            matched_rule=f"allowed:{allowed_match}",
            http_status=200,
            redacted_arguments=redacted,
        )

    @staticmethod
    def _scan_arguments(arguments: dict[str, Any], patterns: list[str]) -> str | None:
        if not patterns or not arguments:
            return None
        serialized = json.dumps(arguments, ensure_ascii=False, sort_keys=True)
        for pattern in patterns:
            if re.search(pattern, serialized):
                return pattern
        return None

    @staticmethod
    def _block_or_monitor(
        cfg: PolicyConfig,
        reason_code: str,
        reason: str,
        is_shadow: bool,
        agent_name: str,
        matched_rule: str,
        http_status: int,
        redacted_arguments: dict[str, Any],
    ) -> PolicyDecision:
        if cfg.mode == GatewayMode.AUDIT_ONLY.value:
            return PolicyDecision(
                allowed=True,
                decision=DecisionType.WOULD_BLOCK.value,
                reason_code=reason_code,
                reason=f"[AUDIT_ONLY] {reason}",
                is_shadow=is_shadow,
                agent_name=agent_name,
                matched_rule=matched_rule,
                http_status=200,
                redacted_arguments=redacted_arguments,
            )
        return PolicyDecision(
            allowed=False,
            decision=DecisionType.DENY.value,
            reason_code=reason_code,
            reason=reason,
            is_shadow=is_shadow,
            agent_name=agent_name,
            matched_rule=matched_rule,
            http_status=http_status,
            redacted_arguments=redacted_arguments,
        )
