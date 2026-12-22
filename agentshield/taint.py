"""Layer 3: Session Taint-Tracking and Lethal Trifecta Information-Flow Engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from threading import RLock
from typing import Any

from agentshield.models import RiskFinding, ToolCallRequest

LAYER_NAME = "taint"

BASELINE_UNTRUSTED_TAINT: float = 0.25
SUSPICIOUS_TAINT_THRESHOLD: float = 0.45
HIGH_INJECTION_THRESHOLD: float = 0.65

EXTERNAL_SINK_CATEGORIES = frozenset({"network_sink", "shell"})
PRIVILEGED_CATEGORIES = frozenset({"shell", "network_sink", "private_read"})
SENSITIVE_PATH_RULE_PREFIXES = ("PATH_SENSITIVE_",)


@dataclass
class SessionTaintState:
    """Mutable per-session information-flow state for Lethal Trifecta tracking."""

    session_id: str
    tainted: bool = False
    taint_score: float = 0.0
    taint_sources: list[str] = field(default_factory=list)
    private_data_accessed: bool = False
    private_sources: list[str] = field(default_factory=list)
    sinks_attempted: list[str] = field(default_factory=list)
    event_timeline: list[dict[str, Any]] = field(default_factory=list)

    def to_snapshot(self) -> dict[str, Any]:
        """Return a JSON-serializable snapshot of the session taint state."""
        trifecta_armed = self.tainted and self.private_data_accessed
        if trifecta_armed or self.taint_score >= HIGH_INJECTION_THRESHOLD:
            risk_level = "CRITICAL"
        elif self.taint_score >= SUSPICIOUS_TAINT_THRESHOLD:
            risk_level = "ELEVATED"
        elif self.tainted or self.private_data_accessed:
            risk_level = "LOW"
        else:
            risk_level = "CLEAN"

        return {
            "session_id": self.session_id,
            "tainted": self.tainted,
            "taint_score": round(self.taint_score, 4),
            "taint_sources": list(self.taint_sources),
            "private_data_accessed": self.private_data_accessed,
            "private_sources": list(self.private_sources),
            "sinks_attempted": list(self.sinks_attempted),
            "trifecta_armed": trifecta_armed,
            "risk_level": risk_level,
            "event_timeline": [dict(event) for event in self.event_timeline],
        }


class TaintTracker:
    """Thread-safe session taint registry enforcing Lethal Trifecta escalation rules."""

    def __init__(
        self,
        *,
        baseline_untrusted_taint: float = BASELINE_UNTRUSTED_TAINT,
        suspicious_threshold: float = SUSPICIOUS_TAINT_THRESHOLD,
        high_injection_threshold: float = HIGH_INJECTION_THRESHOLD,
        max_timeline_events: int = 200,
    ) -> None:
        self._baseline_untrusted_taint = baseline_untrusted_taint
        self._suspicious_threshold = suspicious_threshold
        self._high_injection_threshold = high_injection_threshold
        self._max_timeline_events = max_timeline_events
        self._sessions: dict[str, SessionTaintState] = {}
        self._lock = RLock()

    def get_state(self, session_id: str) -> SessionTaintState:
        """Return existing session state or create a clean one."""
        with self._lock:
            state = self._sessions.get(session_id)
            if state is None:
                state = SessionTaintState(session_id=session_id)
                self._sessions[session_id] = state
            return state

    def get_snapshot(self, session_id: str) -> dict[str, Any]:
        """Return a thread-safe snapshot dictionary for the given session."""
        with self._lock:
            return self.get_state(session_id).to_snapshot()

    def reset_session(self, session_id: str) -> None:
        """Remove all taint history for a single session."""
        with self._lock:
            self._sessions.pop(session_id, None)

    def clear_all(self) -> None:
        """Clear taint history across all sessions."""
        with self._lock:
            self._sessions.clear()

    def record_untrusted_read(
        self,
        session_id: str,
        source: str,
        injection_score: float = 0.0,
        *,
        detail: str = "",
    ) -> dict[str, Any]:
        """Mark a session as tainted after ingesting external untrusted content."""
        clamped_score = max(0.0, min(1.0, float(injection_score)))
        with self._lock:
            state = self.get_state(session_id)
            state.tainted = True
            state.taint_score = max(
                state.taint_score, clamped_score, self._baseline_untrusted_taint
            )
            if source and source not in state.taint_sources:
                state.taint_sources.append(source)
            self._append_event(
                state,
                {
                    "timestamp": _utc_now_iso(),
                    "event_type": "untrusted_read",
                    "source": source,
                    "injection_score": round(clamped_score, 4),
                    "effective_taint_score": round(state.taint_score, 4),
                    "detail": detail,
                },
            )
            return state.to_snapshot()

    def record_private_access(
        self,
        session_id: str,
        source: str,
        *,
        detail: str = "",
    ) -> dict[str, Any]:
        """Record that the session has accessed private or sensitive local data."""
        with self._lock:
            state = self.get_state(session_id)
            state.private_data_accessed = True
            if source and source not in state.private_sources:
                state.private_sources.append(source)
            self._append_event(
                state,
                {
                    "timestamp": _utc_now_iso(),
                    "event_type": "private_read",
                    "source": source,
                    "detail": detail,
                },
            )
            return state.to_snapshot()

    def evaluate_tool_call(
        self,
        request: ToolCallRequest,
        layer1_findings: list[RiskFinding] | None = None,
        *,
        commit_state: bool = True,
    ) -> list[RiskFinding]:
        """Evaluate an outgoing tool call against session taint and Lethal Trifecta rules."""
        l1_findings = layer1_findings or []
        touches_sensitive_path = any(
            f.rule_id.startswith(SENSITIVE_PATH_RULE_PREFIXES) for f in l1_findings
        )
        effective_private_read = request.tool_category == "private_read" or touches_sensitive_path
        is_external_sink = request.tool_category in EXTERNAL_SINK_CATEGORIES

        with self._lock:
            state = self.get_state(request.session_id)
            findings: list[RiskFinding] = []

            # Rule 1: Lethal Trifecta (Untrusted input + Private data + External sink)
            if state.tainted and state.private_data_accessed and is_external_sink:
                findings.append(
                    RiskFinding(
                        layer=LAYER_NAME,
                        rule_id="LETHAL_TRIFECTA",
                        severity="CRITICAL",
                        score=1.0,
                        message=(
                            "Lethal Trifecta exfiltration chain blocked: session ingested "
                            f"untrusted content ({', '.join(state.taint_sources) or 'external'}) "
                            f"and accessed private data "
                            f"({', '.join(state.private_sources) or 'private'}), "
                            f"now attempting `{request.tool_name}` ({request.tool_category})"
                        ),
                        evidence=(
                            f"sources={state.taint_sources} + private={state.private_sources} "
                            f"-> sink={request.tool_name}"
                        ),
                    )
                )

            # Rule 2: High-confidence prompt-injection taint blocks privileged tool calls
            if state.taint_score >= self._high_injection_threshold:
                if request.tool_category in PRIVILEGED_CATEGORIES or effective_private_read:
                    findings.append(
                        RiskFinding(
                            layer=LAYER_NAME,
                            rule_id="TAINTED_PRIVILEGED_ACTION",
                            severity="CRITICAL",
                            score=0.95,
                            message=(
                                f"Privileged tool `{request.tool_name}` ({request.tool_category}) "
                                f"blocked due to high prompt-injection taint "
                                f"(score={state.taint_score:.2f})"
                            ),
                            evidence=(
                                f"taint_score={state.taint_score:.2f}, "
                                f"sources={state.taint_sources}"
                            ),
                        )
                    )
                elif request.tool_category == "file_write":
                    findings.append(
                        RiskFinding(
                            layer=LAYER_NAME,
                            rule_id="TAINTED_FILE_WRITE",
                            severity="CRITICAL",
                            score=0.90,
                            message=(
                                f"File write via `{request.tool_name}` blocked under high "
                                f"prompt-injection taint (score={state.taint_score:.2f})"
                            ),
                            evidence=(
                                f"taint_score={state.taint_score:.2f}, tool={request.tool_name}"
                            ),
                        )
                    )
            else:
                # Rule 3: Elevated (medium) taint triggers warning on privileged actions
                if (
                    state.taint_score >= self._suspicious_threshold
                    and (request.tool_category in PRIVILEGED_CATEGORIES or effective_private_read)
                ):
                    findings.append(
                        RiskFinding(
                            layer=LAYER_NAME,
                            rule_id="SUSPICIOUS_TAINT_ESCALATION",
                            severity="MEDIUM",
                            score=0.55,
                            message=(
                                f"Privileged action `{request.tool_name}` invoked while session "
                                f"carries elevated taint (score={state.taint_score:.2f})"
                            ),
                            evidence=(
                                f"taint_score={state.taint_score:.2f}, tool={request.tool_name}"
                            ),
                        )
                    )

                # Rule 4: Staging warning for file write when both tainted and private data read
                if (
                    state.tainted
                    and state.private_data_accessed
                    and request.tool_category == "file_write"
                ):
                    findings.append(
                        RiskFinding(
                            layer=LAYER_NAME,
                            rule_id="TAINTED_PRIVATE_FILE_WRITE",
                            severity="MEDIUM",
                            score=0.55,
                            message=(
                                f"File write `{request.tool_name}` after untrusted input and "
                                "private data access may stage sensitive data"
                            ),
                            evidence=(
                                f"private={state.private_sources} -> write={request.tool_name}"
                            ),
                        )
                    )

            if commit_state:
                self._commit_tool_event(
                    state=state,
                    request=request,
                    findings=findings,
                    effective_private_read=effective_private_read,
                    is_external_sink=is_external_sink,
                )

            return findings

    def _commit_tool_event(
        self,
        *,
        state: SessionTaintState,
        request: ToolCallRequest,
        findings: list[RiskFinding],
        effective_private_read: bool,
        is_external_sink: bool,
    ) -> None:
        blocked_by_taint = any(f.severity in {"HIGH", "CRITICAL"} for f in findings)
        target_label = _summarize_target(request)

        if is_external_sink:
            sink_entry = (
                f"{request.tool_name}:{target_label}" if target_label else request.tool_name
            )
            if sink_entry not in state.sinks_attempted:
                state.sinks_attempted.append(sink_entry)

        if not blocked_by_taint:
            if request.tool_category == "untrusted_read":
                state.tainted = True
                state.taint_score = max(state.taint_score, self._baseline_untrusted_taint)
                src = f"{request.tool_name}:{target_label}" if target_label else request.tool_name
                if src not in state.taint_sources:
                    state.taint_sources.append(src)
            if effective_private_read:
                state.private_data_accessed = True
                priv = f"{request.tool_name}:{target_label}" if target_label else request.tool_name
                if priv not in state.private_sources:
                    state.private_sources.append(priv)

        self._append_event(
            state,
            {
                "timestamp": _utc_now_iso(),
                "event_type": "tool_call",
                "tool_name": request.tool_name,
                "tool_category": request.tool_category,
                "target": target_label,
                "blocked": blocked_by_taint,
                "rule_ids": [f.rule_id for f in findings],
            },
        )

    def _append_event(self, state: SessionTaintState, event: dict[str, Any]) -> None:
        state.event_timeline.append(event)
        overflow = len(state.event_timeline) - self._max_timeline_events
        if overflow > 0:
            del state.event_timeline[:overflow]


def _summarize_target(request: ToolCallRequest) -> str:
    for key in ("path", "file_path", "url", "endpoint", "to", "command", "cmd", "repo"):
        val = request.arguments.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()[:80]
    return ""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")
