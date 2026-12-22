"""Layer 4 Core Orchestrator coordinating Policy (L1), ML (L2), and Taint (L3) layers."""

from __future__ import annotations

import time
from collections import Counter, deque
from datetime import UTC, datetime
from pathlib import Path
from threading import RLock
from typing import Any

from agentshield.ml_detector import DEFAULT_MODEL_PATH, PromptInjectionDetector
from agentshield.models import (
    SEVERITY_WEIGHTS,
    ContentScanResult,
    Decision,
    EvaluationResult,
    RiskFinding,
    ToolCallRequest,
)
from agentshield.policy import inspect_tool_call
from agentshield.taint import TaintTracker

BLOCK_RISK_THRESHOLD: float = 0.70
WARN_RISK_THRESHOLD: float = 0.40


class AgentShieldEngine:
    """Thread-safe 3-layer runtime firewall engine with ring-buffer audit telemetry."""

    def __init__(
        self,
        *,
        detector: PromptInjectionDetector | None = None,
        taint_tracker: TaintTracker | None = None,
        model_path: Path | str | None = DEFAULT_MODEL_PATH,
        allowed_root: str | None = None,
        max_audit_events: int = 500,
    ) -> None:
        self.detector = detector or PromptInjectionDetector(model_path=model_path)
        self.taint = taint_tracker or TaintTracker()
        self.allowed_root = allowed_root
        self._audit_log: deque[dict[str, Any]] = deque(maxlen=max_audit_events)
        self._stats_lock = RLock()
        self._total_scans: int = 0
        self._total_tool_evals: int = 0
        self._decision_counts: Counter[str] = Counter()
        self._rule_counts: Counter[str] = Counter()
        self._latency_sum_ms: float = 0.0

    def scan_content(
        self,
        text: str,
        *,
        session_id: str | None = None,
        source: str = "untrusted_content",
    ) -> ContentScanResult:
        """Inspect untrusted external text via Layer 2 and optionally taint the session."""
        result = self.detector.scan(text)

        if session_id:
            self.taint.record_untrusted_read(
                session_id,
                source=source,
                injection_score=result.risk_score,
                detail=f"decision={result.decision}, spans={len(result.spans)}",
            )

        self._record_audit(
            event_type="content_scan",
            session_id=session_id or "stateless",
            tool_name=source,
            tool_category="untrusted_read",
            decision=result.decision,
            risk_score=result.risk_score,
            findings=result.findings,
            latency_ms=result.latency_ms,
            preview=text.strip()[:120],
        )
        return result

    def evaluate_tool_call(
        self,
        request: ToolCallRequest,
        *,
        allowed_root: str | None = None,
        commit_state: bool = True,
    ) -> EvaluationResult:
        """Evaluate an outgoing agent tool call across Layer 1 (policy) and Layer 3 (taint)."""
        start = time.perf_counter()
        effective_root = allowed_root if allowed_root is not None else self.allowed_root

        l1_findings, redacted_args = inspect_tool_call(request, allowed_root=effective_root)
        l3_findings = self.taint.evaluate_tool_call(
            request,
            layer1_findings=l1_findings,
            commit_state=commit_state,
        )

        all_findings = sorted(
            [*l1_findings, *l3_findings],
            key=lambda f: (SEVERITY_WEIGHTS[f.severity], f.score),
            reverse=True,
        )
        total_risk = max((f.score for f in all_findings), default=0.0)
        decision = _decide_from_findings(all_findings, total_risk)
        taint_snapshot = self.taint.get_snapshot(request.session_id)
        latency_ms = round((time.perf_counter() - start) * 1000.0, 3)

        evaluation = EvaluationResult(
            decision=decision,
            total_risk=round(total_risk, 4),
            findings=all_findings,
            taint_snapshot=taint_snapshot,
            redacted_arguments=redacted_args,
            latency_ms=latency_ms,
        )

        self._record_audit(
            event_type="tool_call",
            session_id=request.session_id,
            tool_name=request.tool_name,
            tool_category=request.tool_category,
            decision=decision,
            risk_score=evaluation.total_risk,
            findings=all_findings,
            latency_ms=latency_ms,
            preview=_summarize_args_preview(redacted_args or request.arguments),
        )
        return evaluation

    def record_private_access(
        self,
        session_id: str,
        source: str,
        *,
        detail: str = "",
    ) -> dict[str, Any]:
        """Explicitly mark that a session accessed private data."""
        return self.taint.record_private_access(session_id, source=source, detail=detail)

    def get_session_state(self, session_id: str) -> dict[str, Any]:
        """Return the latest JSON-serializable taint snapshot for a session."""
        return self.taint.get_snapshot(session_id)

    def reset_session(self, session_id: str) -> None:
        """Reset taint state for a single session."""
        self.taint.reset_session(session_id)

    def get_audit_log(
        self,
        *,
        limit: int = 100,
        decision: Decision | None = None,
        session_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return newest-first audit events with optional decision/session filters."""
        with self._stats_lock:
            entries = list(reversed(self._audit_log))
        if decision is not None:
            entries = [e for e in entries if e["decision"] == decision]
        if session_id is not None:
            entries = [e for e in entries if e["session_id"] == session_id]
        return entries[: max(1, limit)]

    def get_telemetry_summary(self) -> dict[str, Any]:
        """Return aggregate firewall metrics for live UI cards."""
        with self._stats_lock:
            total = self._total_scans + self._total_tool_evals
            avg_ms = round(self._latency_sum_ms / total, 3) if total > 0 else 0.0
            return {
                "total_inspections": total,
                "content_scans": self._total_scans,
                "tool_evaluations": self._total_tool_evals,
                "decisions": {
                    "ALLOW": self._decision_counts.get("ALLOW", 0),
                    "WARN": self._decision_counts.get("WARN", 0),
                    "BLOCK": self._decision_counts.get("BLOCK", 0),
                },
                "avg_latency_ms": avg_ms,
                "top_rules": [
                    {"rule_id": rule, "count": count}
                    for rule, count in self._rule_counts.most_common(6)
                ],
            }

    def _record_audit(
        self,
        *,
        event_type: str,
        session_id: str,
        tool_name: str,
        tool_category: str,
        decision: Decision,
        risk_score: float,
        findings: list[RiskFinding],
        latency_ms: float,
        preview: str,
    ) -> None:
        entry = {
            "timestamp": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "event_type": event_type,
            "session_id": session_id,
            "tool_name": tool_name,
            "tool_category": tool_category,
            "decision": decision,
            "risk_score": round(risk_score, 4),
            "rule_ids": [f.rule_id for f in findings],
            "layers": sorted({f.layer for f in findings}),
            "finding_count": len(findings),
            "latency_ms": latency_ms,
            "preview": preview,
        }
        with self._stats_lock:
            self._audit_log.append(entry)
            if event_type == "content_scan":
                self._total_scans += 1
            else:
                self._total_tool_evals += 1
            self._decision_counts[decision] += 1
            self._latency_sum_ms += latency_ms
            for finding in findings:
                self._rule_counts[finding.rule_id] += 1


def _decide_from_findings(findings: list[RiskFinding], total_risk: float) -> Decision:
    if (
        any(f.severity in {"CRITICAL", "HIGH"} for f in findings)
        or total_risk >= BLOCK_RISK_THRESHOLD
    ):
        return "BLOCK"
    if any(f.severity == "MEDIUM" for f in findings) or total_risk >= WARN_RISK_THRESHOLD:
        return "WARN"
    return "ALLOW"


def _summarize_args_preview(arguments: dict[str, Any]) -> str:
    if not arguments:
        return "{}"
    parts: list[str] = []
    for k, v in list(arguments.items())[:3]:
        text = str(v).replace("\n", " ")
        if len(text) > 50:
            text = f"{text[:47]}..."
        parts.append(f"{k}={text}")
    return ", ".join(parts)[:140]
