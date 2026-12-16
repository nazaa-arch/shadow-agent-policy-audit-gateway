"""Tests for the shadow_gateway CLI entrypoint."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from shadow_gateway.cli import run_cli


class TestCLI(unittest.TestCase):
    def test_simulate_command(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = run_cli(["simulate"])
        self.assertEqual(code, 0)
        output = json.loads(buf.getvalue())
        self.assertEqual(output["metrics"]["total_calls"], 6)
        self.assertEqual(output["metrics"]["allowed_calls"], 2)
        self.assertEqual(output["metrics"]["blocked_calls"], 4)
        self.assertGreaterEqual(output["metrics"]["shadow_calls"], 2)

    def test_agents_and_check_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_path = str(Path(tmpdir) / "policy.json")

            reg_buf = io.StringIO()
            with contextlib.redirect_stdout(reg_buf):
                rc = run_cli(
                    [
                        "agents",
                        "register",
                        "--policy",
                        policy_path,
                        "--id",
                        "cli-agent",
                        "--allow",
                        "github.*",
                        "--deny",
                        "github.delete_*",
                    ]
                )
            self.assertEqual(rc, 0)

            chk_ok = io.StringIO()
            with contextlib.redirect_stdout(chk_ok):
                rc_ok = run_cli(
                    ["check", "--policy", policy_path, "--agent", "cli-agent", "--tool", "github.list_issues"]
                )
            self.assertEqual(rc_ok, 0)
            self.assertTrue(json.loads(chk_ok.getvalue())["allowed"])

            chk_deny = io.StringIO()
            with contextlib.redirect_stdout(chk_deny):
                rc_deny = run_cli(
                    ["check", "--policy", policy_path, "--agent", "shadow-x", "--tool", "github.list_issues"]
                )
            self.assertEqual(rc_deny, 3)
            self.assertEqual(json.loads(chk_deny.getvalue())["reason_code"], "SHADOW_AGENT_BLOCKED")


if __name__ == "__main__":
    unittest.main()
