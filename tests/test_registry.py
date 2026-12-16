"""Tests for AgentRegistry persistence, token hashing, and lifecycle mutations."""

import tempfile
import unittest
from pathlib import Path

from shadow_gateway.models import AgentStatus
from shadow_gateway.registry import AgentRegistry, hash_token, verify_token


class TestAgentRegistry(unittest.TestCase):
    def test_register_and_verify_token(self) -> None:
        registry = AgentRegistry()
        record, issued = registry.register(
            agent_id="cursor-agent",
            name="Cursor Agent",
            owner="platform",
            generate_token=True,
            allowed_tools=["github.*"],
            denied_tools=["github.delete_repo"],
        )
        self.assertIsNotNone(issued)
        self.assertTrue(issued.startswith("rl_"))
        self.assertEqual(record.token_sha256, hash_token(issued))
        self.assertTrue(verify_token(issued, record.token_sha256))
        self.assertFalse(verify_token("wrong-token", record.token_sha256))
        self.assertFalse(verify_token(None, record.token_sha256))

    def test_register_empty_agent_id_raises(self) -> None:
        registry = AgentRegistry()
        with self.assertRaises(ValueError):
            registry.register(agent_id="   ")

    def test_persistence_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_path = Path(tmpdir) / "policy.json"
            reg1 = AgentRegistry.from_file(policy_path)
            reg1.register(
                agent_id="ci-bot",
                owner="devops",
                token="secret-ci-token",
                allowed_tools=["github.get_*"],
            )
            reg1.update_policy_config({"mode": "audit_only"})

            reg2 = AgentRegistry.from_file(policy_path)
            loaded = reg2.get("ci-bot")
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded.owner, "devops")
            self.assertEqual(loaded.allowed_tools, ["github.get_*"])
            self.assertEqual(reg2.policy_config.mode, "audit_only")
            self.assertTrue(verify_token("secret-ci-token", loaded.token_sha256))

    def test_status_update_and_remove(self) -> None:
        registry = AgentRegistry()
        registry.register(agent_id="bot-1")
        updated = registry.set_status("bot-1", AgentStatus.SUSPENDED)
        self.assertIsNotNone(updated)
        self.assertEqual(updated.status, "suspended")

        with self.assertRaises(ValueError):
            registry.set_status("bot-1", "invalid-status")

        self.assertTrue(registry.remove("bot-1"))
        self.assertIsNone(registry.get("bot-1"))
        self.assertFalse(registry.remove("bot-1"))


if __name__ == "__main__":
    unittest.main()
