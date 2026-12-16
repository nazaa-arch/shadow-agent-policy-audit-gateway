"""SQLite-backed audit log store for MCP/tool calls and security metrics."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any

from .models import AuditEvent, DecisionType, PolicyDecision, ToolCallRequest, utc_now_iso


class AuditStore:
    """Thread-safe SQLite audit store supporting file-backed and :memory: databases."""

    def __init__(self, db_path: str | Path = "audit_logs.db") -> None:
        self._db_path = str(db_path)
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    agent_name TEXT NOT NULL,
                    is_shadow INTEGER NOT NULL,
                    server_name TEXT NOT NULL,
                    rpc_method TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason_code TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    arguments_json TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    duration_ms REAL NOT NULL,
                    source_ip TEXT NOT NULL,
                    gateway_mode TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp DESC)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_decision ON audit_events(decision)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_agent ON audit_events(agent_id)"
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def record(
        self,
        request: ToolCallRequest,
        decision: PolicyDecision,
        status_code: int,
        duration_ms: float,
        gateway_mode: str,
        override_decision: str | None = None,
    ) -> AuditEvent:
        """Persist a single audit event and return the created AuditEvent."""
        event = AuditEvent(
            event_id=str(uuid.uuid4()),
            timestamp=utc_now_iso(),
            agent_id=(request.agent_id or request.user_agent or "unknown-shadow").strip(),
            agent_name=decision.agent_name,
            is_shadow=decision.is_shadow,
            server_name=request.server_name,
            rpc_method=request.rpc_method,
            tool_name=request.tool_name,
            decision=override_decision or decision.decision,
            reason_code=decision.reason_code,
            reason=decision.reason,
            arguments_json=json.dumps(decision.redacted_arguments, ensure_ascii=False),
            status_code=status_code,
            duration_ms=round(duration_ms, 2),
            source_ip=request.source_ip,
            gateway_mode=gateway_mode,
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audit_events (
                    event_id, timestamp, agent_id, agent_name, is_shadow,
                    server_name, rpc_method, tool_name, decision, reason_code,
                    reason, arguments_json, status_code, duration_ms, source_ip, gateway_mode
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.timestamp,
                    event.agent_id,
                    event.agent_name,
                    1 if event.is_shadow else 0,
                    event.server_name,
                    event.rpc_method,
                    event.tool_name,
                    event.decision,
                    event.reason_code,
                    event.reason,
                    event.arguments_json,
                    event.status_code,
                    event.duration_ms,
                    event.source_ip,
                    event.gateway_mode,
                ),
            )
            self._conn.commit()
        return event

    def query_events(
        self,
        decision: str | None = None,
        agent_id: str | None = None,
        tool_name: str | None = None,
        shadow_only: bool = False,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AuditEvent]:
        """Query audit events ordered newest-first with optional filters."""
        clauses: list[str] = []
        params: list[Any] = []

        if decision:
            clauses.append("decision = ?")
            params.append(decision)
        if agent_id:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if tool_name:
            clauses.append("tool_name = ?")
            params.append(tool_name)
        if shadow_only:
            clauses.append("is_shadow = 1")
        if search:
            like = f"%{search}%"
            clauses.append(
                "(agent_id LIKE ? OR agent_name LIKE ? OR tool_name LIKE ? OR reason LIKE ?)"
            )
            params.extend([like, like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT * FROM audit_events
            {where_sql}
            ORDER BY timestamp DESC, rowid DESC
            LIMIT ? OFFSET ?
        """
        params.extend([max(1, min(limit, 500)), max(0, offset)])

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_event(row) for row in rows]

    def get_metrics(self) -> dict[str, Any]:
        """Compute summary metrics for dashboards and CLI reporting."""
        with self._lock:
            counts_row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total_calls,
                    SUM(CASE WHEN decision = ? THEN 1 ELSE 0 END) AS allowed_calls,
                    SUM(CASE WHEN decision = ? THEN 1 ELSE 0 END) AS blocked_calls,
                    SUM(CASE WHEN decision = ? THEN 1 ELSE 0 END) AS would_block_calls,
                    SUM(CASE WHEN is_shadow = 1 THEN 1 ELSE 0 END) AS shadow_calls,
                    COUNT(DISTINCT CASE WHEN is_shadow = 1 THEN agent_id END) AS unique_shadow_agents,
                    AVG(duration_ms) AS avg_latency_ms
                FROM audit_events
                """,
                (
                    DecisionType.ALLOW.value,
                    DecisionType.DENY.value,
                    DecisionType.WOULD_BLOCK.value,
                ),
            ).fetchone()

            top_tools = [
                {"tool_name": row["tool_name"], "count": row["cnt"]}
                for row in self._conn.execute(
                    """
                    SELECT tool_name, COUNT(*) AS cnt
                    FROM audit_events
                    GROUP BY tool_name
                    ORDER BY cnt DESC
                    LIMIT 6
                    """
                ).fetchall()
            ]

            top_reasons = [
                {"reason_code": row["reason_code"], "count": row["cnt"]}
                for row in self._conn.execute(
                    """
                    SELECT reason_code, COUNT(*) AS cnt
                    FROM audit_events
                    WHERE decision IN (?, ?)
                    GROUP BY reason_code
                    ORDER BY cnt DESC
                    LIMIT 6
                    """,
                    (DecisionType.DENY.value, DecisionType.WOULD_BLOCK.value),
                ).fetchall()
            ]

            shadow_agents = [
                {"agent_id": row["agent_id"], "attempts": row["cnt"], "last_seen": row["last_seen"]}
                for row in self._conn.execute(
                    """
                    SELECT agent_id, COUNT(*) AS cnt, MAX(timestamp) AS last_seen
                    FROM audit_events
                    WHERE is_shadow = 1
                    GROUP BY agent_id
                    ORDER BY cnt DESC
                    LIMIT 10
                    """
                ).fetchall()
            ]

        total = int(counts_row["total_calls"] or 0)
        return {
            "total_calls": total,
            "allowed_calls": int(counts_row["allowed_calls"] or 0),
            "blocked_calls": int(counts_row["blocked_calls"] or 0),
            "would_block_calls": int(counts_row["would_block_calls"] or 0),
            "shadow_calls": int(counts_row["shadow_calls"] or 0),
            "unique_shadow_agents": int(counts_row["unique_shadow_agents"] or 0),
            "avg_latency_ms": round(float(counts_row["avg_latency_ms"] or 0.0), 2),
            "top_tools": top_tools,
            "top_block_reasons": top_reasons,
            "shadow_agents": shadow_agents,
        }

    def export_jsonl(self, output_path: str | Path, limit: int = 500) -> int:
        """Write audit events to a JSONL file and return the count exported."""
        events = self.query_events(limit=limit)
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        lines = [json.dumps(evt.to_dict(), ensure_ascii=False) for evt in events]
        out.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        return len(lines)

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> AuditEvent:
        return AuditEvent(
            event_id=row["event_id"],
            timestamp=row["timestamp"],
            agent_id=row["agent_id"],
            agent_name=row["agent_name"],
            is_shadow=bool(row["is_shadow"]),
            server_name=row["server_name"],
            rpc_method=row["rpc_method"],
            tool_name=row["tool_name"],
            decision=row["decision"],
            reason_code=row["reason_code"],
            reason=row["reason"],
            arguments_json=row["arguments_json"],
            status_code=int(row["status_code"]),
            duration_ms=float(row["duration_ms"]),
            source_ip=row["source_ip"],
            gateway_mode=row["gateway_mode"],
        )
