"""AgentShield: Real-Time Agentic Security Firewall for AI Agents & MCP Tools."""

from .engine import (
    AgentShieldEngine,
    AnalysisResult,
    Finding,
    PolicyConfig,
    Severity,
    Verdict,
)
from .middleware import AgentFirewall, SecurityBlockedError, shield_tool

__version__ = "1.0.0"
__all__ = [
    "AgentShieldEngine",
    "AnalysisResult",
    "Finding",
    "PolicyConfig",
    "Severity",
    "Verdict",
    "AgentFirewall",
    "SecurityBlockedError",
    "shield_tool",
]
