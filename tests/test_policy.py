"""Tests for PolicyEngine shadow-agent blocking, tool allow/deny, DLP, and rate limiting."""

import unittest

from shadow_gateway.models import DecisionType, GatewayMode, ToolCallRequest
from shadow_gateway.policy import PolicyEngine, SlidingWindowLimiter, redact_arguments
from shadow_gateway.registry import AgentRegistry


class FakeClock:
    def __init__(self, initial: float = 1000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TestPolicyEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.registry = AgentRegistry()
        self.registry.register(
            agent_id="cursor-agent",
            name="Cursor IDE",
            token="cursor-secret",
            allowed_tools=["github.*", "postgres.query_readonly"],
            denied_tools=["github.delete_repo"],
            max_calls_per_minute=3,
        )
        self.engine = PolicyEngine(
            self.registry,
            rate_limiter=SlidingWindowLimiter(clock=self.clock),
        )

    def test_blocks_unregistered_shadow_agent(self) -> None:
        decision = self.engine.evaluate(
            ToolCallRequest(
                agent_id="rogue-autogpt",
                token=None,
                rpc_method="tools/call",
                tool_name="fs.read_file",
                arguments={"path": "/etc/passwd"},
            )
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.decision, DecisionType.DENY.value)
        self.assertEqual(decision.reason_code, "SHADOW_AGENT_BLOCKED")
        self.assertTrue(decision.is_shadow)
        self.assertEqual(decision.http_status, 403)

    def test_blocks_missing_agent_id_using_user_agent(self) -> None:
        decision = self.engine.evaluate(
            ToolCallRequest(
                agent_id=None,
                token=None,
                rpc_method="tools/call",
                tool_name="github.list_repos",
                user_agent="UnknownBot/2.1",
            )
        )
        self.assertFalse(decision.allowed)
        self.assertTrue(decision.is_shadow)
        self.assertEqual(decision.agent_name, "UnknownBot/2.1")

    def test_allows_authorized_agent_and_redacts_secrets(self) -> None:
        decision = self.engine.evaluate(
            ToolCallRequest(
                agent_id="cursor-agent",
                token="cursor-secret",
                rpc_method="tools/call",
                tool_name="github.list_prs",
                arguments={"repo": "org/app", "api_key": "super-secret", "nested": {"token": "abc"}},
            )
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.decision, DecisionType.ALLOW.value)
        self.assertEqual(decision.redacted_arguments["api_key"], "[REDACTED]")
        self.assertEqual(decision.redacted_arguments["nested"]["token"], "[REDACTED]")
        self.assertEqual(decision.redacted_arguments["repo"], "org/app")

    def test_blocks_invalid_token(self) -> None:
        decision = self.engine.evaluate(
            ToolCallRequest(
                agent_id="cursor-agent",
                token="wrong-secret",
                rpc_method="tools/call",
                tool_name="github.list_prs",
            )
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "INVALID_AGENT_TOKEN")
        self.assertEqual(decision.http_status, 401)
        self.assertTrue(decision.is_shadow)

    def test_denylist_overrides_allowlist_and_global_deny(self) -> None:
        d1 = self.engine.evaluate(
            ToolCallRequest(
                agent_id="cursor-agent",
                token="cursor-secret",
                rpc_method="tools/call",
                tool_name="github.delete_repo",
            )
        )
        self.assertFalse(d1.allowed)
        self.assertEqual(d1.reason_code, "AGENT_TOOL_DENIED")

        d2 = self.engine.evaluate(
            ToolCallRequest(
                agent_id="cursor-agent",
                token="cursor-secret",
                rpc_method="tools/call",
                tool_name="shell.exec",
            )
        )
        self.assertFalse(d2.allowed)
        self.assertEqual(d2.reason_code, "GLOBAL_TOOL_DENIED")

    def test_blocks_tool_outside_allowlist(self) -> None:
        decision = self.engine.evaluate(
            ToolCallRequest(
                agent_id="cursor-agent",
                token="cursor-secret",
                rpc_method="tools/call",
                tool_name="slack.post_message",
            )
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "TOOL_NOT_IN_ALLOWLIST")

    def test_argument_guardrail_blocks_path_traversal_and_drop_table(self) -> None:
        d1 = self.engine.evaluate(
            ToolCallRequest(
                agent_id="cursor-agent",
                token="cursor-secret",
                rpc_method="tools/call",
                tool_name="github.get_file",
                arguments={"path": "../../etc/shadow"},
            )
        )
        self.assertFalse(d1.allowed)
        self.assertEqual(d1.reason_code, "ARGUMENT_GUARDRAIL_TRIGGERED")

        d2 = self.engine.evaluate(
            ToolCallRequest(
                agent_id="cursor-agent",
                token="cursor-secret",
                rpc_method="tools/call",
                tool_name="postgres.query_readonly",
                arguments={"sql": "DROP TABLE audit_events;"},
            )
        )
        self.assertFalse(d2.allowed)
        self.assertEqual(d2.reason_code, "ARGUMENT_GUARDRAIL_TRIGGERED")

    def test_rate_limiter_sliding_window(self) -> None:
        req = ToolCallRequest(
            agent_id="cursor-agent",
            token="cursor-secret",
            rpc_method="tools/call",
            tool_name="github.get_issue",
        )
        for _ in range(3):
            self.assertTrue(self.engine.evaluate(req).allowed)

        blocked = self.engine.evaluate(req)
        self.assertFalse(blocked.allowed)
        self.assertEqual(blocked.reason_code, "RATE_LIMIT_EXCEEDED")
        self.assertEqual(blocked.http_status, 429)

        self.clock.advance(61.0)
        self.assertTrue(self.engine.evaluate(req).allowed)

    def test_audit_only_mode_marks_would_block_and_allows(self) -> None:
        self.registry.update_policy_config({"mode": GatewayMode.AUDIT_ONLY.value})
        decision = self.engine.evaluate(
            ToolCallRequest(
                agent_id="unregistered-agent",
                token=None,
                rpc_method="tools/call",
                tool_name="fs.read",
            )
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.decision, DecisionType.WOULD_BLOCK.value)
        self.assertEqual(decision.reason_code, "SHADOW_AGENT_BLOCKED")
        self.assertTrue(decision.is_shadow)

    def test_redact_arguments_masks_bearer_strings(self) -> None:
        redacted = redact_arguments(
            {"headers": ["Bearer eyJ123", "ok"], "key": "sk-123456"},
            ["password"],
        )
        self.assertEqual(redacted["headers"][0], "[REDACTED_SECRET]")
        self.assertEqual(redacted["headers"][1], "ok")
        self.assertEqual(redacted["key"], "[REDACTED_SECRET]")


if __name__ == "__main__":
    unittest.main()
