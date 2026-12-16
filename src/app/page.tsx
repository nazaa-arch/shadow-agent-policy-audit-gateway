"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { computeMetricsFromEvents, DEMO_AGENTS, DEMO_EVENTS, DEMO_POLICY } from "@/lib/mock-data";
import { evaluateDryRunPolicy } from "@/lib/policy";
import type {
  AgentRecord,
  AuditEvent,
  DecisionType,
  GatewayMetrics,
  GatewayMode,
  PolicyConfig,
} from "@/lib/types";

const GATEWAY_URL = process.env.NEXT_PUBLIC_GATEWAY_URL ?? "http://127.0.0.1:8080";

export default function AuditDashboardPage() {
  const [liveConnected, setLiveConnected] = useState(false);
  const [events, setEvents] = useState<AuditEvent[]>(DEMO_EVENTS);
  const [agents, setAgents] = useState<AgentRecord[]>(DEMO_AGENTS);
  const [policy, setPolicy] = useState<PolicyConfig>(DEMO_POLICY);
  const [metrics, setMetrics] = useState<GatewayMetrics>(() => computeMetricsFromEvents(DEMO_EVENTS));

  const [decisionFilter, setDecisionFilter] = useState<string>("ALL");
  const [shadowOnly, setShadowOnly] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");

  // Quick agent registration form state
  const [newAgentId, setNewAgentId] = useState("");
  const [newAgentTools, setNewAgentTools] = useState("github.*, slack.post_message");
  const [issuedTokenNotice, setIssuedTokenNotice] = useState<string | null>(null);

  // Policy dry-run evaluator state
  const [dryAgent, setDryAgent] = useState("cursor-ide-agent");
  const [dryTool, setDryTool] = useState("github.list_pull_requests");

  const refreshFromGateway = useCallback(async () => {
    try {
      const [healthRes, metricsRes, auditRes, agentsRes, policyRes] = await Promise.all([
        fetch(`${GATEWAY_URL}/api/health`),
        fetch(`${GATEWAY_URL}/api/metrics`),
        fetch(`${GATEWAY_URL}/api/audit?limit=100`),
        fetch(`${GATEWAY_URL}/api/agents`),
        fetch(`${GATEWAY_URL}/api/policy`),
      ]);
      if (!healthRes.ok || !metricsRes.ok || !auditRes.ok || !agentsRes.ok || !policyRes.ok) {
        throw new Error("Gateway returned non-200 status");
      }
      const [metricsJson, auditJson, agentsJson, policyJson] = await Promise.all([
        metricsRes.json(),
        auditRes.json(),
        agentsRes.json(),
        policyRes.json(),
      ]);
      setMetrics(metricsJson);
      setEvents(auditJson.events ?? []);
      setAgents(agentsJson.agents ?? []);
      setPolicy(policyJson);
      setLiveConnected(true);
    } catch {
      setLiveConnected(false);
    }
  }, []);

  useEffect(() => {
    refreshFromGateway();
    const timer = setInterval(refreshFromGateway, 5000);
    return () => clearInterval(timer);
  }, [refreshFromGateway]);

  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return events.filter((evt) => {
      if (decisionFilter !== "ALL" && evt.decision !== decisionFilter) return false;
      if (shadowOnly && !evt.is_shadow) return false;
      if (!q) return true;
      return (
        evt.agent_id.toLowerCase().includes(q) ||
        evt.tool_name.toLowerCase().includes(q) ||
        evt.reason_code.toLowerCase().includes(q) ||
        evt.reason.toLowerCase().includes(q)
      );
    });
  }, [events, decisionFilter, shadowOnly, searchQuery]);

  const dryRunResult = useMemo(
    () => evaluateDryRunPolicy(dryAgent, dryTool, agents, policy),
    [dryAgent, dryTool, agents, policy]
  );

  async function toggleGatewayMode() {
    const nextMode: GatewayMode = policy.mode === "enforce" ? "audit_only" : "enforce";
    if (liveConnected) {
      const res = await fetch(`${GATEWAY_URL}/api/policy`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: nextMode }),
      });
      if (res.ok) {
        const updated = await res.json();
        setPolicy(updated);
        return;
      }
    }
    setPolicy((prev) => ({ ...prev, mode: nextMode }));
  }

  async function handleRegisterAgent(event: React.FormEvent) {
    event.preventDefault();
    const cleanId = newAgentId.trim();
    if (!cleanId) return;
    const allowedTools = newAgentTools
      .split(",")
      .map((item) => item.trim())
      .filter(Boolean);

    if (liveConnected) {
      const res = await fetch(`${GATEWAY_URL}/api/agents`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          agent_id: cleanId,
          name: cleanId,
          allowed_tools: allowedTools.length > 0 ? allowedTools : ["*"],
          generate_token: true,
        }),
      });
      if (res.ok) {
        const created = await res.json();
        setIssuedTokenNotice(
          created.issued_token
            ? `Token for ${cleanId}: ${created.issued_token}`
            : `Registered ${cleanId}`
        );
        setNewAgentId("");
        await refreshFromGateway();
        return;
      }
    }

    const fallbackRecord: AgentRecord = {
      agent_id: cleanId,
      name: cleanId,
      owner: "local",
      allowed_tools: allowedTools.length > 0 ? allowedTools : ["*"],
      denied_tools: [],
      max_calls_per_minute: 60,
      status: "active",
      environment: "local",
      created_at: new Date().toISOString(),
      notes: "Added in UI preview",
    };
    setAgents((prev) => [...prev.filter((a) => a.agent_id !== cleanId), fallbackRecord]);
    setIssuedTokenNotice(`Registered ${cleanId} (preview mode)`);
    setNewAgentId("");
  }

  async function handleToggleAgentStatus(agent: AgentRecord) {
    const nextStatus = agent.status === "active" ? "revoked" : "active";
    if (liveConnected) {
      const res = await fetch(`${GATEWAY_URL}/api/agents/${encodeURIComponent(agent.agent_id)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: nextStatus }),
      });
      if (res.ok) {
        await refreshFromGateway();
        return;
      }
    }
    setAgents((prev) =>
      prev.map((item) => (item.agent_id === agent.agent_id ? { ...item, status: nextStatus } : item))
    );
  }

  return (
    <main className="shell">
      <header className="topbar">
        <div>
          <h1 className="brand-title">Runlayer-Lite · Shadow-Agent Policy &amp; Audit Gateway</h1>
          <p className="brand-sub">
            Local MCP reverse proxy intercepting tool calls, blocking unregistered shadow agents, and logging audit trails.
          </p>
        </div>
        <div className="controls-row">
          <span className={`pill ${liveConnected ? "live" : "demo"}`}>
            {liveConnected ? `Live Gateway (${GATEWAY_URL})` : "Demo Snapshot (Gateway Offline)"}
          </span>
          <button type="button" className="btn" onClick={refreshFromGateway}>
            Refresh
          </button>
          <button type="button" className="btn primary" onClick={toggleGatewayMode}>
            Mode: {policy.mode === "enforce" ? "Enforce" : "Audit-Only"}
          </button>
        </div>
      </header>

      <section className="kpi-grid" aria-label="Gateway summary metrics">
        <article className="card">
          <div className="kpi-label">Total Tool Calls</div>
          <div className="kpi-value">{metrics.total_calls}</div>
        </article>
        <article className="card">
          <div className="kpi-label">Authorized Calls</div>
          <div className="kpi-value allow">{metrics.allowed_calls}</div>
        </article>
        <article className="card">
          <div className="kpi-label">Blocked Calls</div>
          <div className="kpi-value deny">{metrics.blocked_calls}</div>
        </article>
        <article className="card">
          <div className="kpi-label">Shadow-Agent Attempts</div>
          <div className="kpi-value warn">
            {metrics.shadow_calls} ({metrics.unique_shadow_agents} unique)
          </div>
        </article>
      </section>

      <div className="split-grid">
        <section className="card">
          <div className="section-header">
            <h2 id="audit-table-title" className="section-title">
              MCP / Tool Call Audit Stream ({filteredEvents.length})
            </h2>
            <div className="filter-bar">
              <input
                className="input"
                type="search"
                aria-label="Search audit events"
                placeholder="Search agent, tool, reason..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
              <select
                className="select"
                aria-label="Filter by decision"
                value={decisionFilter}
                onChange={(e) => setDecisionFilter(e.target.value)}
              >
                <option value="ALL">All Decisions</option>
                <option value="ALLOW">ALLOW</option>
                <option value="DENY">DENY</option>
                <option value="WOULD_BLOCK">WOULD_BLOCK</option>
              </select>
              <label className="muted" style={{ display: "inline-flex", alignItems: "center", gap: "0.35rem" }}>
                <input
                  type="checkbox"
                  checked={shadowOnly}
                  onChange={(e) => setShadowOnly(e.target.checked)}
                />
                Shadow only
              </label>
            </div>
          </div>

          <div
            tabIndex={0}
            role="region"
            aria-labelledby="audit-table-title"
            className="table-wrapper"
          >
            <table className="audit-table">
              <caption id="audit-table-caption">
                Intercepted MCP tool calls and shadow-agent enforcement events
              </caption>
              <thead>
                <tr>
                  <th>Agent</th>
                  <th>Tool</th>
                  <th>Decision</th>
                  <th>Reason</th>
                  <th>Latency</th>
                  <th>Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {filteredEvents.map((evt) => (
                  <tr key={evt.event_id}>
                    <th>
                      <div className="mono">{evt.agent_id}</div>
                      {evt.is_shadow ? <span className="badge shadow">SHADOW</span> : null}
                    </th>
                    <td className="mono">
                      <div>{evt.tool_name}</div>
                      <div className="muted">{evt.server_name}</div>
                    </td>
                    <td>
                      <DecisionBadge decision={evt.decision} />
                    </td>
                    <td>
                      <div className="mono" style={{ fontSize: "0.78rem" }}>
                        {evt.reason_code}
                      </div>
                      <div className="muted">{evt.reason}</div>
                    </td>
                    <td className="mono">{evt.duration_ms.toFixed(2)} ms</td>
                    <td className="mono" style={{ fontSize: "0.76rem" }}>
                      {evt.timestamp.replace("T", " ").replace("Z", "")}
                    </td>
                  </tr>
                ))}
                {filteredEvents.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="muted">
                      No audit events match the active filters.
                    </td>
                  </tr>
                ) : null}
              </tbody>
            </table>
          </div>
        </section>

        <aside className="stack">
          <section className="card stack">
            <h2 className="section-title">Policy Dry-Run Simulator</h2>
            <div className="form-grid">
              <label className="muted">
                Agent ID (leave blank or unknown for shadow test)
                <input
                  className="input"
                  style={{ width: "100%", marginTop: "0.25rem" }}
                  value={dryAgent}
                  onChange={(e) => setDryAgent(e.target.value)}
                />
              </label>
              <label className="muted">
                Tool Name
                <input
                  className="input"
                  style={{ width: "100%", marginTop: "0.25rem" }}
                  value={dryTool}
                  onChange={(e) => setDryTool(e.target.value)}
                />
              </label>
            </div>
            <div className="agent-item">
              <div className="agent-row">
                <DecisionBadge decision={dryRunResult.decision} />
                <span className="mono" style={{ fontSize: "0.78rem" }}>
                  {dryRunResult.reason_code}
                </span>
              </div>
              <div className="muted">{dryRunResult.reason}</div>
            </div>
          </section>

          <section className="card stack">
            <h2 className="section-title">Registered Agents ({agents.length})</h2>
            <form onSubmit={handleRegisterAgent} className="form-grid">
              <input
                className="input"
                placeholder="New agent ID (e.g. windsurf-agent)"
                value={newAgentId}
                onChange={(e) => setNewAgentId(e.target.value)}
              />
              <input
                className="input"
                placeholder="Allowed tools (comma-separated globs)"
                value={newAgentTools}
                onChange={(e) => setNewAgentTools(e.target.value)}
              />
              <button type="submit" className="btn primary">
                Register Agent
              </button>
              {issuedTokenNotice ? <div className="mono muted">{issuedTokenNotice}</div> : null}
            </form>

            {agents.map((agent) => (
              <div key={agent.agent_id} className="agent-item">
                <div className="agent-row">
                  <strong className="mono">{agent.agent_id}</strong>
                  <button
                    type="button"
                    className={`btn ${agent.status === "active" ? "danger" : ""}`}
                    onClick={() => handleToggleAgentStatus(agent)}
                  >
                    {agent.status === "active" ? "Revoke" : "Activate"}
                  </button>
                </div>
                <div className="muted">
                  Status: <strong>{agent.status}</strong> · Limit: {agent.max_calls_per_minute}/min
                </div>
                <div className="mono muted" style={{ fontSize: "0.75rem" }}>
                  Allow: {agent.allowed_tools.join(", ")}
                </div>
              </div>
            ))}
          </section>
        </aside>
      </div>
    </main>
  );
}

function DecisionBadge({ decision }: { decision: DecisionType }) {
  const cls =
    decision === "ALLOW"
      ? "allow"
      : decision === "WOULD_BLOCK"
      ? "would_block"
      : "deny";
  return <span className={`badge ${cls}`}>{decision}</span>;
}
