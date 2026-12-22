"""Core typed data models shared across all AgentShield layers."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Decision = Literal["ALLOW", "WARN", "BLOCK"]
Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
ToolCategory = Literal[
    "untrusted_read",
    "private_read",
    "shell",
    "network_sink",
    "file_write",
    "general",
]

SEVERITY_WEIGHTS: dict[Severity, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


class RiskFinding(BaseModel):
    """Single security finding produced by a firewall layer."""

    model_config = ConfigDict(frozen=True)

    layer: str
    rule_id: str
    severity: Severity
    score: float = Field(ge=0.0, le=1.0)
    message: str
    evidence: str = ""


class HighlightedSpan(BaseModel):
    """Sentence or clause-level attribution slice from content scanning."""

    model_config = ConfigDict(frozen=True)

    text: str
    score: float = Field(ge=0.0, le=1.0)
    is_malicious: bool


class ToolCallRequest(BaseModel):
    """Normalized representation of an outgoing agent tool invocation."""

    model_config = ConfigDict(frozen=True)

    session_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    tool_category: ToolCategory = "general"


class ContentScanResult(BaseModel):
    """Result returned by Layer 2 untrusted-content inspection."""

    model_config = ConfigDict(frozen=True)

    risk_score: float = Field(ge=0.0, le=1.0)
    ml_probability: float = Field(ge=0.0, le=1.0)
    structural_score: float = Field(ge=0.0, le=1.0)
    decision: Decision
    spans: list[HighlightedSpan] = Field(default_factory=list)
    findings: list[RiskFinding] = Field(default_factory=list)
    latency_ms: float = Field(default=0.0, ge=0.0)


class EvaluationResult(BaseModel):
    """Aggregated security verdict across firewall layers for a tool call."""

    model_config = ConfigDict(frozen=True)

    decision: Decision
    total_risk: float = Field(ge=0.0, le=1.0)
    findings: list[RiskFinding] = Field(default_factory=list)
    taint_snapshot: dict[str, Any] = Field(default_factory=dict)
    redacted_arguments: dict[str, Any] | None = None
    latency_ms: float = Field(default=0.0, ge=0.0)
