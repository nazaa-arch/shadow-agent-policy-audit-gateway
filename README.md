# Shadow-Agent Policy & Audit Gateway (Runlayer-Lite)

[![CI](https://github.com/nazaa-arch/shadow-agent-policy-audit-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/shadow-agent-policy-audit-gateway/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

A lightweight, local **Model Context Protocol (MCP) & tool-call reverse proxy** inspired by the Runlayer control-plane model. It sits in front of local or remote MCP tool servers to **log every tool invocation**, **detect and block unregistered shadow agents**, enforce **allow/deny tool policies + argument guardrails + rate limits**, and stream telemetry to a **Next.js audit dashboard**.

> The core Python gateway and test suite use **zero external dependencies** (pure Python 3.11+ standard library) so you can run the proxy, CLI, and automated tests immediately with zero `pip install` steps.

---

## Why This Exists

Teams adopting coding assistants, autonomous scripts, and desktop AI tools quickly accumulate **"shadow agents"**—untracked scripts, IDE plugins, or third-party bots calling local MCP servers (`filesystem`, `postgres`, `github`, `shell`) without central visibility or policy enforcement.

**Runlayer-Lite** introduces a single local choke point:
- **No blind tool calls**: Every MCP JSON-RPC (`tools/call`, `tools/list`, etc.) or REST tool request passes through `POST /mcp/<server>`.
- **Shadow-agent detection & blocking**: Requests with missing, unknown, revoked, or unauthenticated agent identities are flagged (`is_shadow: true`) and blocked (`403` / JSON-RPC `-32003`) in `enforce` mode—or logged as `WOULD_BLOCK` in `audit_only` discovery mode.
- **Defense in depth**: Per-agent glob allowlists/denylists, global dangerous-tool blocks (`shell.exec`, `fs.rm_rf`), regex argument guardrails (`../`, `DROP TABLE`, `rm -rf`), automatic secret redaction (`api_key`, `token`, `Bearer ...`) before persistence, and sliding-window rate limits.

---

## Architecture

```text
  [Authorized Agent: Cursor / CI Bot] ──┐
                                        ├──▶  [Runlayer-Lite Proxy (:8080)]  ──▶ [Upstream MCP Server]
  [Unregistered Shadow Agent / Script] ─┘       │   1. Identity & SHA-256 Token Check
                                                │   2. Tool Allowlist / Denylist + Guardrails
                                                │   3. Sliding-Window Rate Limiter
                                                │   4. SQLite Audit Trail (Redacted Args)
                                                ▼
                                        [Next.js Audit Dashboard (:3000)]
                                          └─ Reads /api/health, /api/metrics, /api/audit, /api/agents, /api/policy
```

### Repository Layout

| Path | Purpose |
| --- | --- |
| `shadow_gateway/models.py` | Core dataclasses (`AgentRecord`, `PolicyConfig`, `ToolCallRequest`, `PolicyDecision`, `AuditEvent`) |
| `shadow_gateway/registry.py` | Thread-safe `AgentRegistry` with SHA-256 constant-time token verification & JSON persistence |
| `shadow_gateway/policy.py` | `PolicyEngine`, argument DLP redactor, regex guardrails, and `SlidingWindowLimiter` |
| `shadow_gateway/audit.py` | Thread-safe SQLite `AuditStore` with filtering, security metrics, and JSONL export |
| `shadow_gateway/proxy.py` | `ThreadingHTTPServer` MCP reverse proxy (`/mcp*`) + control-plane REST API (`/api/*`) + `MockUpstreamServer` |
| `shadow_gateway/cli.py` | CLI entrypoint (`serve`, `simulate`, `check`, `agents`, `audit`) |
| `src/lib/types.ts` & `src/lib/policy.ts` | TypeScript domain models and client-side dry-run policy evaluator |
| `src/app/page.tsx` | Next.js App Router audit dashboard (live polling + offline demo snapshot fallback) |
| `tests/` | Python `unittest` suite covering registry, policy, audit store, HTTP proxy, and CLI |

---

## Quick Start

### 1. Run the Python Test Suite (Zero Dependencies)

```bash
python -m unittest discover -s tests -v
```

### 2. Run an Instant In-Process Simulation

Spins up an embedded mock MCP upstream + gateway, seeds demo agents, sends authorized and shadow-agent calls, and prints the resulting metrics:

```bash
python -m shadow_gateway simulate
```

### 3. Start the Local Reverse Proxy & Control-Plane API

```bash
python -m shadow_gateway serve --port 8080 --policy policy.example.json --seed-demo
```

Send an **authorized** MCP tool call:

```bash
curl -X POST http://127.0.0.1:8080/mcp/github \
  -H "Content-Type: application/json" \
  -H "X-Agent-Id: cursor-ide-agent" \
  -H "Authorization: Bearer demo-cursor-token" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"github.list_pull_requests","arguments":{"repo":"acme/api"}}}'
```

Send an **unregistered shadow-agent** call (blocked with `403` and logged to SQLite):

```bash
curl -X POST http://127.0.0.1:8080/mcp/filesystem \
  -H "Content-Type: application/json" \
  -H "User-Agent: Rogue-AutoGPT/0.9" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fs.read_file","arguments":{"path":"/etc/passwd"}}}'
```

### 4. CLI Management Examples

```bash
# Register a new agent and issue a bearer token
python -m shadow_gateway agents register \
  --policy policy.json \
  --id windsurf-local \
  --allow "github.*" "postgres.query_readonly" \
  --deny "github.delete_repo" \
  --generate-token

# Dry-run a policy check
python -m shadow_gateway check --policy policy.json --agent windsurf-local --tool github.get_issue

# Inspect shadow-agent audit logs or export JSONL
python -m shadow_gateway audit list --db audit_logs.db --shadow-only
python -m shadow_gateway audit metrics --db audit_logs.db
python -m shadow_gateway audit export --db audit_logs.db --out audit_export.jsonl
```

### 5. Launch the Next.js Audit Dashboard (Optional UI)

```bash
npm install
npm run dev
```

Open `http://localhost:3000`. By default the UI polls the local gateway at `http://127.0.0.1:8080` (configurable via `NEXT_PUBLIC_GATEWAY_URL`) and automatically falls back to a built-in demo snapshot if the gateway is offline.

---

## License

MIT License — see [LICENSE](LICENSE).
