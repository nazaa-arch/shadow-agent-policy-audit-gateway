"""Core data models for Shadow-Agent Policy & Audit Gateway."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp with millisecond precision."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class GatewayMode(str, Enum):
    """Enforcement mode for the policy gateway."""

    ENFORCE = "enforce"
    AUDIT_ONLY = "audit_only"


class AgentStatus(str, Enum):
    """Lifecycle status of a registered agent."""

    ACTIVE = "active"
    SUSPENDED = "suspended"
    REVOKED = "revoked"


class DecisionType(str, Enum):
    """Outcome of evaluating an incoming MCP/tool request."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    WOULD_BLOCK = "WOULD_BLOCK"
    UPSTREAM_ERROR = "UPSTREAM_ERROR"


@dataclass(slots=True)
class AgentRecord:
    """Registered AI agent identity and tool permissions."""

    agent_id: str
    name: str
    owner: str = "local"
    token_sha256: str = ""
    allowed_tools: list[str] = field(default_factory=lambda: ["*"])
    denied_tools: list[str] = field(default_factory=list)
    max_calls_per_minute: int = 60
    status: str = AgentStatus.ACTIVE.value
    environment: str = "local"
    created_at: str = field(default_factory=utc_now_iso)
    notes: str = ""

    def to_dict(self, include_secret_hash: bool = False) -> dict[str, Any]:
        """Serialize agent record for JSON APIs or policy files."""
        data = asdict(self)
        if not include_secret_hash:
            data["has_token"] = bool(self.token_sha256)
            data.pop("token_sha256", None)
        return data

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "AgentRecord":
        """Construct an AgentRecord from a parsed JSON dictionary."""
        return cls(
            agent_id=str(raw["agent_id"]).strip(),
            name=str(raw.get("name") or raw["agent_id"]).strip(),
            owner=str(raw.get("owner", "local")),
            token_sha256=str(raw.get("token_sha256", "")),
            allowed_tools=[str(item) for item in raw.get("allowed_tools", ["*"])],
            denied_tools=[str(item) for item in raw.get("denied_tools", [])],
            max_calls_per_minute=int(raw.get("max_calls_per_minute", 60)),
            status=str(raw.get("status", AgentStatus.ACTIVE.value)),
            environment=str(raw.get("environment", "local")),
            created_at=str(raw.get("created_at") or utc_now_iso()),
            notes=str(raw.get("notes", "")),
        )


@dataclass(slots=True)
class PolicyConfig:
    """Gateway-wide policy and guardrail configuration."""

    mode: str = GatewayMode.ENFORCE.value
    block_unregistered_agents: bool = True
    require_token_when_configured: bool = True
    global_denied_tools: list[str] = field(
        default_factory=lambda: ["shell.exec", "system.shutdown", "fs.rm_rf"]
    )
    blocked_argument_patterns: list[str] = field(
        default_factory=lambda: [
            r"\.\./",
            r"(?i)(rm\s+-rf|mkfs\.|:\(\)\{)",
            r"(?i)(DROP\s+TABLE|TRUNCATE\s+TABLE)",
        ]
    )
    sensitive_keys: list[str] = field(
        default_factory=lambda: ["password", "secret", "token", "api_key", "authorization", "private_key"]
    )
    default_rate_limit_per_minute: int = 60

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "PolicyConfig":
        defaults = cls()
        return cls(
            mode=str(raw.get("mode", defaults.mode)),
            block_unregistered_agents=bool(
                raw.get("block_unregistered_agents", defaults.block_unregistered_agents)
            ),
            require_token_when_configured=bool(
                raw.get("require_token_when_configured", defaults.require_token_when_configured)
            ),
            global_denied_tools=[
                str(x) for x in raw.get("global_denied_tools", defaults.global_denied_tools)
            ],
            blocked_argument_patterns=[
                str(x) for x in raw.get("blocked_argument_patterns", defaults.blocked_argument_patterns)
            ],
            sensitive_keys=[str(x) for x in raw.get("sensitive_keys", defaults.sensitive_keys)],
            default_rate_limit_per_minute=int(
                raw.get("default_rate_limit_per_minute", defaults.default_rate_limit_per_minute)
            ),
        )


@dataclass(slots=True)
class ToolCallRequest:
    """Normalized representation of an intercepted MCP or tool HTTP request."""

    agent_id: str | None
    token: str | None
    rpc_method: str
    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    server_name: str = "default"
    source_ip: str = "127.0.0.1"
    user_agent: str = ""
    request_id: str | int | None = None


@dataclass(slots=True)
class PolicyDecision:
    """Result of policy evaluation for a single tool call."""

    allowed: bool
    decision: str
    reason_code: str
    reason: str
    is_shadow: bool
    agent_name: str
    matched_rule: str = ""
    http_status: int = 200
    redacted_arguments: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AuditEvent:
    """Persisted audit trail entry for an intercepted tool or MCP call."""

    event_id: str
    timestamp: str
    agent_id: str
    agent_name: str
    is_shadow: bool
    server_name: str
    rpc_method: str
    tool_name: str
    decision: str
    reason_code: str
    reason: str
    arguments_json: str
    status_code: int
    duration_ms: float
    source_ip: str
    gateway_mode: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
