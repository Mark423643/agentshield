"""Layer 4 Python SDK: drop-in `@shield.guard_tool` decorator for sync and async AI agents."""

from __future__ import annotations

import functools
import inspect
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any, ParamSpec, TypeVar

from agentshield.engine import AgentShieldEngine
from agentshield.ml_detector import DEFAULT_MODEL_PATH
from agentshield.models import (
    ContentScanResult,
    Decision,
    EvaluationResult,
    RiskFinding,
    ToolCallRequest,
    ToolCategory,
)
from agentshield.policy import redact_arguments

P = ParamSpec("P")
R = TypeVar("R")

_ACTIVE_SESSION: ContextVar[str] = ContextVar("agentshield_active_session", default="default")


class ShieldBlockedError(RuntimeError):
    """Raised when AgentShield blocks an unsafe tool invocation."""

    def __init__(self, tool_name: str, result: EvaluationResult) -> None:
        self.tool_name = tool_name
        self.result = result
        self.findings: list[RiskFinding] = result.findings
        rule_summary = ", ".join(f.rule_id for f in result.findings[:4]) or "POLICY_VIOLATION"
        super().__init__(
            f"AgentShield BLOCKED tool `{tool_name}` "
            f"(risk={result.total_risk:.2f}, rules={rule_summary})"
        )


class AgentShield:
    """High-level runtime firewall SDK for protecting Python AI agents in 3 lines of code."""

    def __init__(
        self,
        *,
        engine: AgentShieldEngine | None = None,
        model_path: Path | str | None = DEFAULT_MODEL_PATH,
        allowed_root: str | None = None,
        default_session_id: str = "default",
    ) -> None:
        self.engine = engine or AgentShieldEngine(
            model_path=model_path,
            allowed_root=allowed_root,
        )
        self.default_session_id = default_session_id

    @contextmanager
    def session(self, session_id: str) -> Iterator[str]:
        """Bind all guarded tool calls within a `with` block to a specific session ID."""
        token = _ACTIVE_SESSION.set(session_id)
        try:
            yield session_id
        finally:
            _ACTIVE_SESSION.reset(token)

    def current_session_id(self) -> str:
        active = _ACTIVE_SESSION.get()
        return active if active != "default" else self.default_session_id

    def scan_content(
        self,
        text: str,
        *,
        session_id: str | None = None,
        source: str = "untrusted_content",
    ) -> ContentScanResult:
        sid = session_id or self.current_session_id()
        return self.engine.scan_content(text, session_id=sid, source=source)

    def evaluate_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        category: ToolCategory = "general",
        session_id: str | None = None,
        allowed_root: str | None = None,
    ) -> EvaluationResult:
        sid = session_id or self.current_session_id()
        request = ToolCallRequest(
            session_id=sid,
            tool_name=tool_name,
            arguments=arguments,
            tool_category=category,
        )
        return self.engine.evaluate_tool_call(request, allowed_root=allowed_root)

    def get_session(self, session_id: str | None = None) -> dict[str, Any]:
        return self.engine.get_session_state(session_id or self.current_session_id())

    def reset_session(self, session_id: str | None = None) -> None:
        self.engine.reset_session(session_id or self.current_session_id())

    def audit_log(
        self,
        *,
        limit: int = 100,
        decision: Decision | None = None,
        session_id: str | None = None,
    ) -> list[dict[str, Any]]:
        return self.engine.get_audit_log(limit=limit, decision=decision, session_id=session_id)

    def guard_tool(
        self,
        *,
        category: ToolCategory = "general",
        tool_name: str | None = None,
        session_id: str | None = None,
        redact_inputs: bool = False,
        redact_outputs: bool = False,
        scan_untrusted_output: bool = True,
        block_on_warn: bool = False,
        allowed_root: str | None = None,
    ) -> Callable[[Callable[P, R]], Callable[P, R]]:
        """Decorate a sync or async agent tool function with pre/post firewall enforcement."""

        def decorator(func: Callable[P, R]) -> Callable[P, R]:
            resolved_name = tool_name or func.__name__
            sig = inspect.signature(func)

            def _pre_call(
                args: tuple[Any, ...], kwargs: dict[str, Any]
            ) -> tuple[str, tuple[Any, ...], dict[str, Any]]:
                sid = session_id or self.current_session_id()
                bound_args = _bind_arguments(sig, args, kwargs)
                request = ToolCallRequest(
                    session_id=sid,
                    tool_name=resolved_name,
                    arguments=bound_args,
                    tool_category=category,
                )
                result = self.engine.evaluate_tool_call(request, allowed_root=allowed_root)
                if result.decision == "BLOCK" or (block_on_warn and result.decision == "WARN"):
                    raise ShieldBlockedError(resolved_name, result)

                if redact_inputs and result.redacted_arguments is not None:
                    new_args, new_kwargs = _rebind_redacted(
                        sig, args, kwargs, result.redacted_arguments
                    )
                    return sid, new_args, new_kwargs
                return sid, args, kwargs

            def _post_call(sid: str, output: Any) -> Any:
                if category == "untrusted_read" and scan_untrusted_output:
                    text = _extract_text(output)
                    if text:
                        self.engine.scan_content(text, session_id=sid, source=resolved_name)
                if redact_outputs and output is not None:
                    return redact_arguments(output)
                return output

            if inspect.iscoroutinefunction(func):

                @functools.wraps(func)
                async def async_wrapper(*args: P.args, **kwargs: P.kwargs) -> Any:
                    sid, call_args, call_kwargs = _pre_call(args, kwargs)
                    output = await func(*call_args, **call_kwargs)
                    return _post_call(sid, output)

                return async_wrapper  # type: ignore[return-value]

            @functools.wraps(func)
            def sync_wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
                sid, call_args, call_kwargs = _pre_call(args, kwargs)
                output = func(*call_args, **call_kwargs)
                return _post_call(sid, output)

            return sync_wrapper

        return decorator


def _bind_arguments(
    sig: inspect.Signature, args: tuple[Any, ...], kwargs: dict[str, Any]
) -> dict[str, Any]:
    try:
        bound = sig.bind_partial(*args, **kwargs)
        bound.apply_defaults()
        return dict(bound.arguments)
    except TypeError:
        fallback = {f"arg_{i}": val for i, val in enumerate(args)}
        fallback.update(kwargs)
        return fallback


def _rebind_redacted(
    sig: inspect.Signature,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    redacted: dict[str, Any],
) -> tuple[tuple[Any, ...], dict[str, Any]]:
    try:
        bound = sig.bind_partial(*args, **kwargs)
        for name in list(bound.arguments.keys()):
            if name in redacted:
                bound.arguments[name] = redacted[name]
        return bound.args, bound.kwargs
    except TypeError:
        return args, kwargs


def _extract_text(output: Any) -> str:
    if isinstance(output, str):
        return output
    if isinstance(output, dict):
        pieces = [_extract_text(v) for v in output.values()]
        return "\n".join(p for p in pieces if p)
    if isinstance(output, (list, tuple)):
        pieces = [_extract_text(item) for item in output]
        return "\n".join(p for p in pieces if p)
    return ""
