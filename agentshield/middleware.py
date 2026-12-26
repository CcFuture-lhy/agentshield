"""Drop-in middleware & decorator to protect any Python AI agent tool or MCP handler."""

from __future__ import annotations

import functools
import json
from typing import Any, Callable, List, Optional, TypeVar

from .engine import AgentShieldEngine, AnalysisResult, PolicyConfig, Verdict

F = TypeVar("F", bound=Callable[..., Any])


class SecurityBlockedError(PermissionError):
    """Raised when AgentShield blocks a malicious tool call."""

    def __init__(self, result: AnalysisResult, tool_name: str) -> None:
        self.result = result
        self.tool_name = tool_name
        rules = ", ".join(f.rule_id for f in result.findings)
        super().__init__(
            f"AgentShield BLOCKED tool '{tool_name}' (risk={result.risk_score}/100, rules=[{rules}])"
        )


class AgentFirewall:
    """Stateful firewall wrapper with audit logging for multi-step agent sessions."""

    def __init__(self, policy: Optional[PolicyConfig] = None) -> None:
        self.engine = AgentShieldEngine(policy=policy)
        self.audit_log: List[dict[str, Any]] = []

    def inspect_call(
        self,
        tool_name: str,
        arguments: Any,
        *,
        source: str = "untrusted_external",
    ) -> AnalysisResult:
        payload = arguments if isinstance(arguments, str) else json.dumps(arguments, ensure_ascii=False)
        result = self.engine.analyze(payload, source=source, tool_name=tool_name)
        self.audit_log.append(
            {
                "tool_name": tool_name,
                "source": source,
                "verdict": result.verdict.value,
                "risk_score": result.risk_score,
                "finding_count": len(result.findings),
                "latency_ms": round(result.latency_ms, 3),
            }
        )
        return result

    def guard(self, tool_name: Optional[str] = None, *, source: str = "untrusted_external") -> Callable[[F], F]:
        """Decorator that enforces AgentShield policy before executing any agent tool."""

        def decorator(func: F) -> F:
            resolved_name = tool_name or func.__name__

            @functools.wraps(func)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                payload = json.dumps({"args": args, "kwargs": kwargs}, default=str, ensure_ascii=False)
                result = self.inspect_call(resolved_name, payload, source=source)
                if result.verdict == Verdict.BLOCK:
                    raise SecurityBlockedError(result, resolved_name)
                return func(*args, **kwargs)

            return wrapper  # type: ignore[return-value]

        return decorator


_default_firewall = AgentFirewall()


def shield_tool(tool_name: Optional[str] = None, *, source: str = "untrusted_external") -> Callable[[F], F]:
    """Quick 1-line decorator using the default AgentShield firewall."""
    return _default_firewall.guard(tool_name=tool_name, source=source)
