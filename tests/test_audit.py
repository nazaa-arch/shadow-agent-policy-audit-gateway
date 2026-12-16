"""Tests for SQLite AuditStore persistence, filtering, metrics, and JSONL export."""

import json
import tempfile
import unittest
from pathlib import Path

from shadow_gateway.audit import AuditStore
from shadow_gateway.models import DecisionType, PolicyDecision, ToolCallRequest


class TestAuditStore(unittest.TestCase):
    def setUp(self) -> None:
        self.store = AuditStore(":memory:")

    def tearDown(self) -> None:
        self.store.close()

    def _add_sample(
        self,
        agent_id: str,
        tool_name: str,
        decision: str,
        reason_code: str,
        is_shadow: bool,
    ) -> None:
        req = ToolCallRequest(
            agent_id=agent_id,
            token=None,
            rpc_method="tools/call",
            tool_name=tool_name,
            arguments={"repo": "demo"},
        )
        pol = PolicyDecision(
            allowed=(decision == DecisionType.ALLOW.value),
            decision=decision,
            reason_code=reason_code,
            reason=f"{decision}: {reason_code}",
            is_shadow=is_shadow,
            agent_name=agent_id,
            redacted_arguments={"repo": "demo"},
        )
        self.store.record(req, pol, status_code=200 if pol.allowed else 403, duration_ms=3.5, gateway_mode="enforce")

    def test_record_query_and_filters(self) -> None:
        self._add_sample("cursor-agent", "github.list_prs", "ALLOW", "POLICY_ALLOWED", False)
        self._add_sample("shadow-bot-1", "shell.exec", "DENY", "SHADOW_AGENT_BLOCKED", True)
        self._add_sample("shadow-bot-2", "fs.read", "DENY", "SHADOW_AGENT_BLOCKED", True)

        all_events = self.store.query_events(limit=10)
        self.assertEqual(len(all_events), 3)

        shadow_events = self.store.query_events(shadow_only=True)
        self.assertEqual(len(shadow_events), 2)
        self.assertTrue(all(e.is_shadow for e in shadow_events))

        search_events = self.store.query_events(search="github.list_prs")
        self.assertEqual(len(search_events), 1)
        self.assertEqual(search_events[0].agent_id, "cursor-agent")

    def test_metrics_aggregation(self) -> None:
        self._add_sample("cursor-agent", "github.list_prs", "ALLOW", "POLICY_ALLOWED", False)
        self._add_sample("shadow-bot-1", "shell.exec", "DENY", "SHADOW_AGENT_BLOCKED", True)
        self._add_sample("shadow-bot-1", "fs.read", "DENY", "SHADOW_AGENT_BLOCKED", True)

        metrics = self.store.get_metrics()
        self.assertEqual(metrics["total_calls"], 3)
        self.assertEqual(metrics["allowed_calls"], 1)
        self.assertEqual(metrics["blocked_calls"], 2)
        self.assertEqual(metrics["shadow_calls"], 2)
        self.assertEqual(metrics["unique_shadow_agents"], 1)
        self.assertEqual(metrics["shadow_agents"][0]["agent_id"], "shadow-bot-1")
        self.assertEqual(metrics["shadow_agents"][0]["attempts"], 2)

    def test_export_jsonl(self) -> None:
        self._add_sample("cursor-agent", "github.list_prs", "ALLOW", "POLICY_ALLOWED", False)
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "events.jsonl"
            exported = self.store.export_jsonl(out_file)
            self.assertEqual(exported, 1)
            lines = out_file.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 1)
            parsed = json.loads(lines[0])
            self.assertEqual(parsed["tool_name"], "github.list_prs")


if __name__ == "__main__":
    unittest.main()
