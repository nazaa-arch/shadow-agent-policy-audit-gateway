"""End-to-end HTTP integration tests for GatewayServer and MockUpstreamServer."""

import json
import threading
import unittest
import urllib.error
import urllib.request

from shadow_gateway.audit import AuditStore
from shadow_gateway.proxy import MockUpstreamServer, create_gateway_server
from shadow_gateway.registry import AgentRegistry


class TestGatewayProxy(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = AgentRegistry()
        self.registry.register(
            agent_id="cursor-agent",
            name="Cursor IDE",
            token="cursor-token",
            allowed_tools=["github.*"],
            denied_tools=["github.delete_repo"],
        )
        self.store = AuditStore(":memory:")
        self.upstream = MockUpstreamServer(("127.0.0.1", 0))
        self.up_thread = threading.Thread(target=self.upstream.serve_forever, daemon=True)
        self.up_thread.start()

        self.gateway = create_gateway_server(
            host="127.0.0.1",
            port=0,
            registry=self.registry,
            audit_store=self.store,
            upstream_url=f"http://127.0.0.1:{self.upstream.server_address[1]}",
        )
        self.gw_thread = threading.Thread(target=self.gateway.serve_forever, daemon=True)
        self.gw_thread.start()
        self.base_url = f"http://127.0.0.1:{self.gateway.server_address[1]}"

    def tearDown(self) -> None:
        self.gateway.shutdown()
        self.gateway.server_close()
        self.upstream.shutdown()
        self.upstream.server_close()
        self.store.close()

    def _request(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict, dict[str, str]]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req_headers = {"Content-Type": "application/json"}
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            method=method,
            headers=req_headers,
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8")), dict(resp.headers)
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8")), dict(err.headers)

    def test_authorized_mcp_call_forwarded_to_upstream(self) -> None:
        status, body, headers = self._request(
            "POST",
            "/mcp/github",
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "github.list_prs", "arguments": {"repo": "core"}},
            },
            headers={"X-Agent-Id": "cursor-agent", "Authorization": "Bearer cursor-token"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["result"]["upstream"], "mock-mcp-server")
        self.assertEqual(body["result"]["tool"], "github.list_prs")
        self.assertEqual(headers.get("X-Runlayer-Decision"), "ALLOW")

    def test_shadow_agent_blocked_with_403_and_logged(self) -> None:
        status, body, headers = self._request(
            "POST",
            "/mcp/filesystem",
            body={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "fs.read", "arguments": {"path": "/etc/passwd"}},
            },
            headers={"User-Agent": "ShadowBot/0.1"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"]["code"], -32003)
        self.assertTrue(body["error"]["data"]["is_shadow"])
        self.assertEqual(headers.get("X-Runlayer-Decision"), "DENY")

        _, audit_body, _ = self._request("GET", "/api/audit?shadow_only=true")
        self.assertEqual(audit_body["count"], 1)
        self.assertEqual(audit_body["events"][0]["agent_id"], "ShadowBot/0.1")

    def test_control_plane_register_patch_and_policy_mode(self) -> None:
        status, created, _ = self._request(
            "POST",
            "/api/agents",
            body={
                "agent_id": "new-agent",
                "name": "New Agent",
                "allowed_tools": ["slack.*"],
                "generate_token": True,
            },
        )
        self.assertEqual(status, 201)
        issued_token = created["issued_token"]
        self.assertTrue(issued_token.startswith("rl_"))

        # Allowed call using newly issued token
        mcp_status, _, _ = self._request(
            "POST",
            "/mcp/slack",
            body={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "slack.post_message", "arguments": {"channel": "#ops"}},
            },
            headers={"X-Agent-Id": "new-agent", "X-Agent-Token": issued_token},
        )
        self.assertEqual(mcp_status, 200)

        # Revoke agent via PATCH
        patch_status, patched, _ = self._request(
            "PATCH",
            "/api/agents/new-agent",
            body={"status": "revoked"},
        )
        self.assertEqual(patch_status, 200)
        self.assertEqual(patched["agent"]["status"], "revoked")

        # Subsequent call is blocked
        blocked_status, _, _ = self._request(
            "POST",
            "/mcp/slack",
            body={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "slack.post_message", "arguments": {}},
            },
            headers={"X-Agent-Id": "new-agent", "X-Agent-Token": issued_token},
        )
        self.assertEqual(blocked_status, 403)

        # Toggle policy mode via PUT
        put_status, pol, _ = self._request("PUT", "/api/policy", body={"mode": "audit_only"})
        self.assertEqual(put_status, 200)
        self.assertEqual(pol["mode"], "audit_only")

        health_status, health, _ = self._request("GET", "/api/health")
        self.assertEqual(health_status, 200)
        self.assertEqual(health["mode"], "audit_only")


if __name__ == "__main__":
    unittest.main()
