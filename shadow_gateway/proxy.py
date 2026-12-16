"""Local HTTP/MCP reverse proxy and control-plane API server (pure Python stdlib)."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .audit import AuditStore
from .models import DecisionType, PolicyDecision, ToolCallRequest
from .policy import PolicyEngine
from .registry import AgentRegistry


def parse_mcp_payload(
    raw_body: bytes,
    headers: dict[str, str],
    path: str,
    client_ip: str,
) -> ToolCallRequest:
    """Normalize an incoming MCP JSON-RPC 2.0 or generic tool HTTP call."""
    lower_headers = {k.lower(): v for k, v in headers.items()}

    # Agent identity extraction
    agent_id = lower_headers.get("x-agent-id", "").strip() or None
    token = lower_headers.get("x-agent-token", "").strip() or None
    auth_header = lower_headers.get("authorization", "").strip()
    if not token and auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()

    user_agent = lower_headers.get("user-agent", "").strip()

    # Determine MCP server name from /mcp/<server_name> if present
    parsed = urllib.parse.urlparse(path)
    segments = [seg for seg in parsed.path.split("/") if seg]
    server_name = "default"
    if len(segments) >= 2 and segments[0] == "mcp":
        server_name = segments[1]

    payload: dict[str, Any] = {}
    if raw_body:
        decoded = json.loads(raw_body.decode("utf-8"))
        if isinstance(decoded, dict):
            payload = decoded

    rpc_method = str(payload.get("method") or "tools/call")
    params = payload.get("params") if isinstance(payload.get("params"), dict) else {}

    # Support both MCP JSON-RPC (`params.name` + `params.arguments`) and simple REST (`tool` + `arguments`)
    if rpc_method == "tools/call" or "name" in params:
        tool_name = str(params.get("name") or payload.get("tool") or rpc_method)
        arguments = params.get("arguments")
        if not isinstance(arguments, dict):
            arguments = payload.get("arguments") if isinstance(payload.get("arguments"), dict) else {}
    else:
        tool_name = str(payload.get("tool") or rpc_method)
        arguments = payload.get("arguments") if isinstance(payload.get("arguments"), dict) else params

    # Optional fallback from JSON body metadata
    if not agent_id and isinstance(payload.get("agent_id"), str):
        agent_id = payload["agent_id"].strip() or None

    return ToolCallRequest(
        agent_id=agent_id,
        token=token,
        rpc_method=rpc_method,
        tool_name=tool_name,
        arguments=arguments,
        server_name=server_name,
        source_ip=client_ip,
        user_agent=user_agent,
        request_id=payload.get("id"),
    )


class GatewayRuntime:
    """Shared state container passed to HTTP request handlers."""

    def __init__(
        self,
        registry: AgentRegistry,
        policy_engine: PolicyEngine,
        audit_store: AuditStore,
        upstream_url: str | None = None,
        upstream_timeout: float = 10.0,
    ) -> None:
        self.registry = registry
        self.policy_engine = policy_engine
        self.audit_store = audit_store
        self.upstream_url = upstream_url.rstrip("/") if upstream_url else None
        self.upstream_timeout = upstream_timeout
        self.started_at = time.monotonic()


class GatewayRequestHandler(BaseHTTPRequestHandler):
    """Handles MCP proxy calls (/mcp*) and control-plane API endpoints (/api/*)."""

    protocol_version = "HTTP/1.1"
    server_version = "RunlayerLiteGateway/0.1"

    @property
    def runtime(self) -> GatewayRuntime:
        return self.server.runtime  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy BaseHTTPRequestHandler stderr logging during tests/CLI runs
        return

    def _send_cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PATCH, PUT, DELETE, OPTIONS")
        self.send_header(
            "Access-Control-Allow-Headers",
            "Content-Type, Authorization, X-Agent-Id, X-Agent-Token",
        )

    def _send_json(
        self,
        status: int,
        payload: Any,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_cors_headers()
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def _read_json_body(self) -> dict[str, Any]:
        raw = self._read_body()
        if not raw:
            return {}
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("JSON body must be an object")
        return parsed

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self._send_cors_headers()
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == "/api/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "gateway": "runlayer-lite",
                    "mode": self.runtime.registry.policy_config.mode,
                    "upstream_url": self.runtime.upstream_url,
                    "registered_agents": len(self.runtime.registry.list_agents()),
                    "uptime_seconds": round(time.monotonic() - self.runtime.started_at, 2),
                },
            )
            return

        if path == "/api/metrics":
            self._send_json(200, self.runtime.audit_store.get_metrics())
            return

        if path == "/api/audit":
            decision = query.get("decision", [None])[0] or None
            agent_id = query.get("agent_id", [None])[0] or None
            tool_name = query.get("tool_name", [None])[0] or None
            shadow_only = query.get("shadow_only", ["false"])[0].lower() in {"1", "true", "yes"}
            search = query.get("q", [None])[0] or None
            limit = int(query.get("limit", ["50"])[0])
            offset = int(query.get("offset", ["0"])[0])
            events = self.runtime.audit_store.query_events(
                decision=decision,
                agent_id=agent_id,
                tool_name=tool_name,
                shadow_only=shadow_only,
                search=search,
                limit=limit,
                offset=offset,
            )
            self._send_json(200, {"events": [e.to_dict() for e in events], "count": len(events)})
            return

        if path == "/api/agents":
            agents = [a.to_dict(include_secret_hash=False) for a in self.runtime.registry.list_agents()]
            self._send_json(200, {"agents": agents, "count": len(agents)})
            return

        if path == "/api/policy":
            self._send_json(200, self.runtime.registry.policy_config.to_dict())
            return

        self._send_json(404, {"error": "Not found", "path": path})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/agents":
            try:
                body = self._read_json_body()
                record, issued_token = self.runtime.registry.register(
                    agent_id=str(body["agent_id"]),
                    name=body.get("name"),
                    owner=str(body.get("owner", "local")),
                    token=body.get("token"),
                    generate_token=bool(body.get("generate_token", False)),
                    allowed_tools=body.get("allowed_tools"),
                    denied_tools=body.get("denied_tools"),
                    max_calls_per_minute=body.get("max_calls_per_minute"),
                    environment=str(body.get("environment", "local")),
                    notes=str(body.get("notes", "")),
                )
            except (KeyError, ValueError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": str(exc)})
                return
            payload: dict[str, Any] = {"agent": record.to_dict(include_secret_hash=False)}
            if issued_token:
                payload["issued_token"] = issued_token
            self._send_json(201, payload)
            return

        if path == "/mcp" or path.startswith("/mcp/"):
            self._handle_mcp_proxy(path)
            return

        self._send_json(404, {"error": "Not found", "path": path})

    def do_PATCH(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path.startswith("/api/agents/"):
            agent_id = urllib.parse.unquote(path[len("/api/agents/") :]).strip("/")
            try:
                body = self._read_json_body()
                updated = self.runtime.registry.update_agent(agent_id, body)
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": str(exc)})
                return
            if updated is None:
                self._send_json(404, {"error": f"Agent '{agent_id}' not found"})
                return
            self._send_json(200, {"agent": updated.to_dict(include_secret_hash=False)})
            return
        self._send_json(404, {"error": "Not found", "path": path})

    def do_PUT(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/policy":
            try:
                body = self._read_json_body()
                updated = self.runtime.registry.update_policy_config(body)
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(200, updated.to_dict())
            return
        self._send_json(404, {"error": "Not found", "path": parsed.path})

    def do_DELETE(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path.startswith("/api/agents/"):
            agent_id = urllib.parse.unquote(path[len("/api/agents/") :]).strip("/")
            removed = self.runtime.registry.remove(agent_id)
            if not removed:
                self._send_json(404, {"error": f"Agent '{agent_id}' not found"})
                return
            self._send_json(200, {"deleted": True, "agent_id": agent_id})
            return
        self._send_json(404, {"error": "Not found", "path": path})

    def _handle_mcp_proxy(self, path: str) -> None:
        started = time.perf_counter()
        raw_body = self._read_body()
        headers = {k: v for k, v in self.headers.items()}
        client_ip = self.client_address[0] if self.client_address else "127.0.0.1"
        mode = self.runtime.registry.policy_config.mode

        try:
            tool_req = parse_mcp_payload(raw_body, headers, path, client_ip)
        except json.JSONDecodeError as exc:
            self._send_json(
                400,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Invalid JSON payload: {exc}"},
                },
            )
            return

        decision: PolicyDecision = self.runtime.policy_engine.evaluate(tool_req)

        if not decision.allowed:
            duration_ms = (time.perf_counter() - started) * 1000.0
            event = self.runtime.audit_store.record(
                request=tool_req,
                decision=decision,
                status_code=decision.http_status,
                duration_ms=duration_ms,
                gateway_mode=mode,
            )
            self._send_json(
                decision.http_status,
                {
                    "jsonrpc": "2.0",
                    "id": tool_req.request_id,
                    "error": {
                        "code": -32003,
                        "message": decision.reason,
                        "data": {
                            "reason_code": decision.reason_code,
                            "is_shadow": decision.is_shadow,
                            "matched_rule": decision.matched_rule,
                            "event_id": event.event_id,
                        },
                    },
                },
                extra_headers={
                    "X-Runlayer-Decision": decision.decision,
                    "X-Runlayer-Reason": decision.reason_code,
                    "X-Runlayer-Event-Id": event.event_id,
                },
            )
            return

        # Forward allowed request to upstream (or return built-in simulated MCP ack if no upstream)
        status_code, upstream_payload = self._forward_to_upstream(path, raw_body, tool_req)
        duration_ms = (time.perf_counter() - started) * 1000.0
        override = DecisionType.UPSTREAM_ERROR.value if status_code >= 500 else None
        event = self.runtime.audit_store.record(
            request=tool_req,
            decision=decision,
            status_code=status_code,
            duration_ms=duration_ms,
            gateway_mode=mode,
            override_decision=override,
        )
        self._send_json(
            status_code,
            upstream_payload,
            extra_headers={
                "X-Runlayer-Decision": decision.decision,
                "X-Runlayer-Reason": decision.reason_code,
                "X-Runlayer-Event-Id": event.event_id,
            },
        )

    def _forward_to_upstream(
        self,
        path: str,
        raw_body: bytes,
        tool_req: ToolCallRequest,
    ) -> tuple[int, dict[str, Any]]:
        if not self.runtime.upstream_url:
            return 200, {
                "jsonrpc": "2.0",
                "id": tool_req.request_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": (
                                f"[gateway-loopback] Tool '{tool_req.tool_name}' "
                                f"accepted for agent '{tool_req.agent_id}'."
                            ),
                        }
                    ],
                    "isError": False,
                },
            }

        target = f"{self.runtime.upstream_url}{path}"
        req = urllib.request.Request(
            target,
            data=raw_body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Forwarded-Agent-Id": tool_req.agent_id or "",
                "X-Runlayer-Server": tool_req.server_name,
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.runtime.upstream_timeout) as resp:
                resp_bytes = resp.read()
                parsed = json.loads(resp_bytes.decode("utf-8")) if resp_bytes else {}
                return resp.status, parsed
        except urllib.error.HTTPError as err:
            err_bytes = err.read()
            try:
                parsed = json.loads(err_bytes.decode("utf-8"))
            except json.JSONDecodeError:
                parsed = {"error": err.reason}
            return err.code, parsed
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            return 502, {
                "jsonrpc": "2.0",
                "id": tool_req.request_id,
                "error": {"code": -32000, "message": f"Upstream gateway error: {exc}"},
            }


class GatewayServer(ThreadingHTTPServer):
    """Threaded HTTP server holding a GatewayRuntime instance."""

    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], runtime: GatewayRuntime) -> None:
        self.runtime = runtime
        super().__init__(server_address, GatewayRequestHandler)


class _MockUpstreamHandler(BaseHTTPRequestHandler):
    """Minimal MCP-compatible upstream server for demos and integration tests."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length > 0 else b"{}"
        payload = json.loads(raw.decode("utf-8"))
        method = payload.get("method", "tools/call")
        params = payload.get("params") or {}
        tool_name = params.get("name") or payload.get("tool") or method
        response = {
            "jsonrpc": "2.0",
            "id": payload.get("id"),
            "result": {
                "upstream": "mock-mcp-server",
                "method": method,
                "tool": tool_name,
                "arguments": params.get("arguments", {}),
                "content": [
                    {
                        "type": "text",
                        "text": f"Executed {tool_name} successfully on mock upstream.",
                    }
                ],
                "isError": False,
            },
        }
        body = json.dumps(response).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class MockUpstreamServer(ThreadingHTTPServer):
    """Embedded mock MCP upstream server."""

    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int] = ("127.0.0.1", 0)) -> None:
        super().__init__(server_address, _MockUpstreamHandler)


def create_gateway_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    registry: AgentRegistry | None = None,
    audit_store: AuditStore | None = None,
    upstream_url: str | None = None,
) -> GatewayServer:
    """Factory to build a ready-to-serve GatewayServer."""
    reg = registry or AgentRegistry()
    store = audit_store or AuditStore(":memory:")
    engine = PolicyEngine(reg)
    runtime = GatewayRuntime(
        registry=reg,
        policy_engine=engine,
        audit_store=store,
        upstream_url=upstream_url,
    )
    return GatewayServer((host, port), runtime)
