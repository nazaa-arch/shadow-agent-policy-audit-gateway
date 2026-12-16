"""Command-line interface for Shadow-Agent Policy & Audit Gateway."""

from __future__ import annotations

import argparse
import json
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .audit import AuditStore
from .models import ToolCallRequest
from .policy import PolicyEngine
from .proxy import MockUpstreamServer, create_gateway_server
from .registry import AgentRegistry


def _seed_demo_agents(registry: AgentRegistry) -> dict[str, str]:
    """Populate realistic starter agents if registry is empty."""
    tokens: dict[str, str] = {}
    if registry.get("cursor-ide-agent") is None:
        _, tok = registry.register(
            agent_id="cursor-ide-agent",
            name="Cursor IDE Assistant",
            owner="platform-eng",
            token="demo-cursor-token",
            allowed_tools=["github.*", "jira.read_*", "postgres.query_readonly", "tools/list"],
            denied_tools=["github.delete_repo", "shell.exec"],
            max_calls_per_minute=60,
            environment="workstation",
            notes="Approved developer IDE coding assistant",
        )
        tokens["cursor-ide-agent"] = tok or "demo-cursor-token"

    if registry.get("ci-triage-bot") is None:
        registry.register(
            agent_id="ci-triage-bot",
            name="CI Triage Bot",
            owner="devops",
            token="demo-ci-token",
            allowed_tools=["github.get_*", "github.list_*", "slack.post_message"],
            denied_tools=["postgres.*", "fs.*"],
            max_calls_per_minute=30,
            environment="ci",
            notes="Read-only GitHub + Slack notifier",
        )
        tokens["ci-triage-bot"] = "demo-ci-token"
    return tokens


def _send_mcp_call(
    gateway_url: str,
    tool_name: str,
    arguments: dict[str, Any],
    agent_id: str | None = None,
    token: str | None = None,
    user_agent: str = "mcp-client/1.0",
) -> tuple[int, dict[str, Any]]:
    payload = {
        "jsonrpc": "2.0",
        "id": f"sim-{tool_name}",
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments},
    }
    headers = {
        "Content-Type": "application/json",
        "User-Agent": user_agent,
    }
    if agent_id:
        headers["X-Agent-Id"] = agent_id
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(
        f"{gateway_url}/mcp/workspace",
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers=headers,
    )
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shadow_gateway",
        description="Runlayer-Lite Shadow-Agent Policy & Audit Gateway CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # serve
    serve_p = sub.add_parser("serve", help="Start the local MCP reverse proxy and audit API")
    serve_p.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    serve_p.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080)")
    serve_p.add_argument("--upstream", default=None, help="Upstream MCP HTTP URL")
    serve_p.add_argument("--policy", default="policy.json", help="Path to policy/registry JSON")
    serve_p.add_argument("--db", default="audit_logs.db", help="Path to SQLite audit DB")
    serve_p.add_argument(
        "--mode",
        choices=["enforce", "audit_only"],
        default=None,
        help="Override gateway mode",
    )
    serve_p.add_argument(
        "--seed-demo",
        action="store_true",
        help="Seed sample authorized agents if registry is empty",
    )

    # simulate
    sim_p = sub.add_parser(
        "simulate",
        help="Run an in-process simulation with authorized + shadow-agent MCP traffic",
    )
    sim_p.add_argument("--db", default=":memory:", help="SQLite audit DB path (default: :memory:)")
    sim_p.add_argument("--policy", default=None, help="Optional policy JSON path")

    # check
    chk_p = sub.add_parser("check", help="Dry-run policy evaluation for an agent and tool")
    chk_p.add_argument("--policy", default="policy.json", help="Path to policy/registry JSON")
    chk_p.add_argument("--agent", default="", help="Agent ID (omit to simulate shadow agent)")
    chk_p.add_argument("--token", default=None, help="Bearer token")
    chk_p.add_argument("--tool", required=True, help="Tool name (e.g. github.list_prs)")
    chk_p.add_argument("--args", default="{}", help="JSON arguments string")

    # agents
    ag_p = sub.add_parser("agents", help="Manage registered agents")
    ag_sub = ag_p.add_subparsers(dest="agents_cmd", required=True)

    ag_list = ag_sub.add_parser("list", help="List registered agents")
    ag_list.add_argument("--policy", default="policy.json", help="Path to policy JSON")

    ag_reg = ag_sub.add_parser("register", help="Register a new authorized agent")
    ag_reg.add_argument("--policy", default="policy.json", help="Path to policy JSON")
    ag_reg.add_argument("--id", required=True, help="Unique agent ID")
    ag_reg.add_argument("--name", default=None, help="Display name")
    ag_reg.add_argument("--owner", default="local", help="Owning team or user")
    ag_reg.add_argument(
        "--allow",
        nargs="+",
        default=["*"],
        help="Allowed tool patterns (e.g. github.* slack.post_*)",
    )
    ag_reg.add_argument("--deny", nargs="*", default=[], help="Denied tool patterns")
    ag_reg.add_argument("--rate-limit", type=int, default=60, help="Max calls per minute")
    ag_reg.add_argument(
        "--generate-token",
        action="store_true",
        help="Generate and print a bearer token for this agent",
    )

    ag_rev = ag_sub.add_parser("revoke", help="Revoke an agent's access")
    ag_rev.add_argument("--policy", default="policy.json", help="Path to policy JSON")
    ag_rev.add_argument("--id", required=True, help="Agent ID to revoke")

    # audit
    au_p = sub.add_parser("audit", help="Inspect or export audit logs")
    au_sub = au_p.add_subparsers(dest="audit_cmd", required=True)

    au_list = au_sub.add_parser("list", help="List recent audit events")
    au_list.add_argument("--db", default="audit_logs.db", help="Path to SQLite audit DB")
    au_list.add_argument("--limit", type=int, default=20, help="Max events to display")
    au_list.add_argument("--shadow-only", action="store_true", help="Filter shadow agent events")

    au_met = au_sub.add_parser("metrics", help="Print aggregated audit metrics")
    au_met.add_argument("--db", default="audit_logs.db", help="Path to SQLite audit DB")

    au_exp = au_sub.add_parser("export", help="Export audit events to JSONL")
    au_exp.add_argument("--db", default="audit_logs.db", help="Path to SQLite audit DB")
    au_exp.add_argument("--out", required=True, help="Output JSONL file path")
    au_exp.add_argument("--limit", type=int, default=500, help="Max events to export")

    return parser


def run_cli(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "serve":
        registry = AgentRegistry.from_file(args.policy)
        if args.mode:
            registry.update_policy_config({"mode": args.mode})
        if args.seed_demo:
            _seed_demo_agents(registry)
        store = AuditStore(args.db)
        server = create_gateway_server(
            host=args.host,
            port=args.port,
            registry=registry,
            audit_store=store,
            upstream_url=args.upstream,
        )
        print(
            f"[runlayer-lite] Gateway listening on http://{args.host}:{server.server_address[1]} "
            f"(mode={registry.policy_config.mode}, upstream={args.upstream or 'loopback'})"
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\n[runlayer-lite] Shutting down...")
        finally:
            server.server_close()
            store.close()
        return 0

    if args.command == "simulate":
        registry = AgentRegistry.from_file(args.policy) if args.policy else AgentRegistry()
        _seed_demo_agents(registry)
        store = AuditStore(args.db)
        upstream = MockUpstreamServer(("127.0.0.1", 0))
        up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        up_thread.start()
        up_port = upstream.server_address[1]

        gateway = create_gateway_server(
            host="127.0.0.1",
            port=0,
            registry=registry,
            audit_store=store,
            upstream_url=f"http://127.0.0.1:{up_port}",
        )
        gw_thread = threading.Thread(target=gateway.serve_forever, daemon=True)
        gw_thread.start()
        gw_url = f"http://127.0.0.1:{gateway.server_address[1]}"

        try:
            scenarios = [
                ("cursor-ide-agent", "demo-cursor-token", "github.list_pull_requests", {"repo": "core/api"}, "Cursor/1.0"),
                ("cursor-ide-agent", "demo-cursor-token", "postgres.query_readonly", {"sql": "SELECT id FROM users LIMIT 5", "api_key": "sk-secret123"}, "Cursor/1.0"),
                ("cursor-ide-agent", "demo-cursor-token", "shell.exec", {"cmd": "ls -la"}, "Cursor/1.0"),
                (None, None, "fs.read_file", {"path": "/etc/passwd"}, "Rogue-AutoGPT/0.9"),
                ("unregistered-langchain-bot", None, "postgres.drop_table", {"table": "orders"}, "LangChain-Tool/0.3"),
                ("ci-triage-bot", "wrong-token", "github.get_issue", {"id": 42}, "CI-Bot/1.0"),
            ]
            results = []
            for agent_id, tok, tool, call_args, ua in scenarios:
                status, body = _send_mcp_call(gw_url, tool, call_args, agent_id=agent_id, token=tok, user_agent=ua)
                results.append({"agent": agent_id or ua, "tool": tool, "http_status": status, "ok": "result" in body})

            metrics = store.get_metrics()
            print(json.dumps({"scenarios": results, "metrics": metrics}, indent=2))
        finally:
            gateway.shutdown()
            gateway.server_close()
            upstream.shutdown()
            upstream.server_close()
            store.close()
        return 0

    if args.command == "check":
        registry = AgentRegistry.from_file(args.policy)
        engine = PolicyEngine(registry)
        try:
            parsed_args = json.loads(args.args)
        except json.JSONDecodeError as exc:
            print(f"Invalid --args JSON: {exc}", file=sys.stderr)
            return 2
        decision = engine.evaluate(
            ToolCallRequest(
                agent_id=args.agent or None,
                token=args.token,
                rpc_method="tools/call",
                tool_name=args.tool,
                arguments=parsed_args,
            )
        )
        print(json.dumps(decision.to_dict(), indent=2))
        return 0 if decision.allowed else 3

    if args.command == "agents":
        registry = AgentRegistry.from_file(args.policy)
        if args.agents_cmd == "list":
            print(json.dumps([a.to_dict() for a in registry.list_agents()], indent=2))
            return 0
        if args.agents_cmd == "register":
            record, token = registry.register(
                agent_id=args.id,
                name=args.name,
                owner=args.owner,
                allowed_tools=args.allow,
                denied_tools=args.deny,
                max_calls_per_minute=args.rate_limit,
                generate_token=args.generate_token,
            )
            out: dict[str, Any] = {"agent": record.to_dict()}
            if token:
                out["issued_token"] = token
            print(json.dumps(out, indent=2))
            return 0
        if args.agents_cmd == "revoke":
            updated = registry.set_status(args.id, "revoked")
            if updated is None:
                print(f"Agent '{args.id}' not found", file=sys.stderr)
                return 1
            print(json.dumps({"revoked": True, "agent": updated.to_dict()}, indent=2))
            return 0

    if args.command == "audit":
        store = AuditStore(args.db)
        try:
            if args.audit_cmd == "list":
                events = store.query_events(shadow_only=args.shadow_only, limit=args.limit)
                print(json.dumps([e.to_dict() for e in events], indent=2))
                return 0
            if args.audit_cmd == "metrics":
                print(json.dumps(store.get_metrics(), indent=2))
                return 0
            if args.audit_cmd == "export":
                count = store.export_jsonl(args.out, limit=args.limit)
                print(json.dumps({"exported": count, "path": str(Path(args.out))}))
                return 0
        finally:
            store.close()

    return 1
