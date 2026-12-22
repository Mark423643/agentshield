"""AgentShield — Runtime Security Firewall and Red-Team Sandbox for AI Agents."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from agentshield.models import (
    ContentScanResult,
    Decision,
    EvaluationResult,
    HighlightedSpan,
    RiskFinding,
    Severity,
    ToolCallRequest,
    ToolCategory,
)
from agentshield.policy import (
    inspect_file_path,
    inspect_python_code,
    inspect_shell_command,
    inspect_tool_call,
    inspect_url_ssrf,
    redact_arguments,
    redact_secrets,
    scan_secrets,
    shannon_entropy,
)
from agentshield.taint import SessionTaintState, TaintTracker

if TYPE_CHECKING:
    from agentshield.engine import AgentShieldEngine
    from agentshield.mcp_proxy import MCPProxyInterceptor
    from agentshield.ml_detector import PromptInjectionDetector
    from agentshield.sdk import AgentShield, ShieldBlockedError

__all__ = [
    "AgentShield",
    "AgentShieldEngine",
    "ContentScanResult",
    "Decision",
    "EvaluationResult",
    "HighlightedSpan",
    "MCPProxyInterceptor",
    "PromptInjectionDetector",
    "RiskFinding",
    "SessionTaintState",
    "Severity",
    "ShieldBlockedError",
    "TaintTracker",
    "ToolCallRequest",
    "ToolCategory",
    "inspect_file_path",
    "inspect_python_code",
    "inspect_shell_command",
    "inspect_tool_call",
    "inspect_url_ssrf",
    "redact_arguments",
    "redact_secrets",
    "scan_secrets",
    "shannon_entropy",
]

__version__ = "0.1.0"

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "AgentShield": ("agentshield.sdk", "AgentShield"),
    "AgentShieldEngine": ("agentshield.engine", "AgentShieldEngine"),
    "MCPProxyInterceptor": ("agentshield.mcp_proxy", "MCPProxyInterceptor"),
    "PromptInjectionDetector": ("agentshield.ml_detector", "PromptInjectionDetector"),
    "ShieldBlockedError": ("agentshield.sdk", "ShieldBlockedError"),
}


def __getattr__(name: str) -> Any:
    """Lazy-load heavy or CLI-runnable submodules (avoids runpy warnings on `python -m`)."""
    target = _LAZY_EXPORTS.get(name)
    if target is not None:
        module_path, attr = target
        module = __import__(module_path, fromlist=[attr])
        return getattr(module, attr)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
