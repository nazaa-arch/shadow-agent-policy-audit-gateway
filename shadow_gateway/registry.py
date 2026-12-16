"""Thread-safe Agent Registry with SHA-256 token verification and JSON persistence."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
from pathlib import Path
from typing import Any

from .models import AgentRecord, AgentStatus, PolicyConfig


def hash_token(token: str) -> str:
    """Compute a lowercase SHA-256 hex digest for an agent bearer token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_token(token: str | None, expected_sha256: str) -> bool:
    """Verify a raw token against a stored SHA-256 hex digest in constant time."""
    if not expected_sha256:
        return True
    if not token:
        return False
    candidate = hash_token(token)
    return hmac.compare_digest(candidate, expected_sha256.lower())


class AgentRegistry:
    """Manages authorized agents and gateway policy config."""

    def __init__(
        self,
        agents: list[AgentRecord] | None = None,
        policy_config: PolicyConfig | None = None,
        policy_path: str | Path | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._agents: dict[str, AgentRecord] = {}
        self._policy_config = policy_config or PolicyConfig()
        self._policy_path = Path(policy_path) if policy_path else None

        if agents:
            for agent in agents:
                self._agents[agent.agent_id] = agent

    @property
    def policy_config(self) -> PolicyConfig:
        with self._lock:
            return self._policy_config

    def update_policy_config(self, updates: dict[str, Any]) -> PolicyConfig:
        """Update gateway policy settings and persist if a policy path is configured."""
        with self._lock:
            current = self._policy_config.to_dict()
            current.update(updates)
            self._policy_config = PolicyConfig.from_dict(current)
            self._save_locked()
            return self._policy_config

    def list_agents(self) -> list[AgentRecord]:
        """Return a snapshot list of all registered agents sorted by agent_id."""
        with self._lock:
            return [self._agents[key] for key in sorted(self._agents)]

    def get(self, agent_id: str | None) -> AgentRecord | None:
        """Look up a registered agent by its identifier."""
        if not agent_id:
            return None
        with self._lock:
            return self._agents.get(agent_id.strip())

    def register(
        self,
        agent_id: str,
        name: str | None = None,
        owner: str = "local",
        token: str | None = None,
        generate_token: bool = False,
        allowed_tools: list[str] | None = None,
        denied_tools: list[str] | None = None,
        max_calls_per_minute: int | None = None,
        environment: str = "local",
        notes: str = "",
    ) -> tuple[AgentRecord, str | None]:
        """Register or replace an agent. Returns (record, plaintext_token_if_generated)."""
        clean_id = agent_id.strip()
        if not clean_id:
            raise ValueError("agent_id must not be empty")

        issued_token: str | None = None
        token_digest = ""
        if token:
            token_digest = hash_token(token)
        elif generate_token:
            issued_token = f"rl_{secrets.token_urlsafe(24)}"
            token_digest = hash_token(issued_token)

        with self._lock:
            record = AgentRecord(
                agent_id=clean_id,
                name=(name or clean_id).strip(),
                owner=owner,
                token_sha256=token_digest,
                allowed_tools=list(allowed_tools) if allowed_tools is not None else ["*"],
                denied_tools=list(denied_tools) if denied_tools is not None else [],
                max_calls_per_minute=(
                    max_calls_per_minute
                    if max_calls_per_minute is not None
                    else self._policy_config.default_rate_limit_per_minute
                ),
                status=AgentStatus.ACTIVE.value,
                environment=environment,
                notes=notes,
            )
            self._agents[clean_id] = record
            self._save_locked()
            return record, issued_token

    def update_agent(self, agent_id: str, updates: dict[str, Any]) -> AgentRecord | None:
        """Update mutable fields of a registered agent."""
        with self._lock:
            record = self._agents.get(agent_id)
            if record is None:
                return None
            if "name" in updates and updates["name"]:
                record.name = str(updates["name"]).strip()
            if "owner" in updates and updates["owner"] is not None:
                record.owner = str(updates["owner"])
            if "status" in updates and updates["status"]:
                status_val = str(updates["status"])
                if status_val not in {s.value for s in AgentStatus}:
                    raise ValueError(f"Invalid status: {status_val}")
                record.status = status_val
            if "allowed_tools" in updates and updates["allowed_tools"] is not None:
                record.allowed_tools = [str(item) for item in updates["allowed_tools"]]
            if "denied_tools" in updates and updates["denied_tools"] is not None:
                record.denied_tools = [str(item) for item in updates["denied_tools"]]
            if "max_calls_per_minute" in updates and updates["max_calls_per_minute"] is not None:
                record.max_calls_per_minute = int(updates["max_calls_per_minute"])
            if "notes" in updates and updates["notes"] is not None:
                record.notes = str(updates["notes"])
            if "token" in updates and updates["token"]:
                record.token_sha256 = hash_token(str(updates["token"]))
            self._save_locked()
            return record

    def set_status(self, agent_id: str, status: AgentStatus | str) -> AgentRecord | None:
        """Set agent lifecycle status (active, suspended, revoked)."""
        status_val = status.value if isinstance(status, AgentStatus) else str(status)
        return self.update_agent(agent_id, {"status": status_val})

    def remove(self, agent_id: str) -> bool:
        """Remove an agent from the registry."""
        with self._lock:
            removed = self._agents.pop(agent_id, None) is not None
            if removed:
                self._save_locked()
            return removed

    def to_dict(self) -> dict[str, Any]:
        """Serialize full registry and policy configuration."""
        with self._lock:
            return {
                "policy": self._policy_config.to_dict(),
                "agents": [
                    self._agents[key].to_dict(include_secret_hash=True)
                    for key in sorted(self._agents)
                ],
            }

    @classmethod
    def from_file(cls, path: str | Path) -> "AgentRegistry":
        """Load registry and policy config from a JSON file (creating default if missing)."""
        file_path = Path(path)
        if not file_path.exists():
            return cls(policy_path=file_path)
        raw = json.loads(file_path.read_text(encoding="utf-8"))
        policy_cfg = PolicyConfig.from_dict(raw.get("policy", {}))
        agents = [AgentRecord.from_dict(item) for item in raw.get("agents", [])]
        return cls(agents=agents, policy_config=policy_cfg, policy_path=file_path)

    def save(self, path: str | Path | None = None) -> None:
        """Persist registry and policy configuration to disk."""
        with self._lock:
            if path is not None:
                self._policy_path = Path(path)
            self._save_locked()

    def _save_locked(self) -> None:
        if self._policy_path is None:
            return
        self._policy_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.to_dict(), indent=2)
        self._policy_path.write_text(payload + "\n", encoding="utf-8")
