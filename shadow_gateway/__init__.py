"""Shadow-Agent Policy & Audit Gateway (Runlayer-Lite).

Zero-dependency Python standard library control layer and local reverse proxy
for MCP and tool-call governance, shadow-agent blocking, and audit logging.
"""

from .audit import AuditStore
from .models import (
    AgentRecord,
    AuditEvent,
    DecisionType,
    GatewayMode,
    PolicyConfig,
    PolicyDecision,
    ToolCallRequest,
)
from .policy import PolicyEngine
from .proxy import GatewayServer, MockUpstreamServer, create_gateway_server
from .registry import AgentRegistry

__all__ = [
    "AgentRecord",
    "AgentRegistry",
    "AuditEvent",
    "AuditStore",
    "DecisionType",
    "GatewayMode",
    "GatewayServer",
    "MockUpstreamServer",
    "PolicyConfig",
    "PolicyDecision",
    "PolicyEngine",
    "ToolCallRequest",
    "create_gateway_server",
]

__version__ = "0.1.0"
