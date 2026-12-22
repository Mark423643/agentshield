# AgentShield — Technical Architecture Specification

> **Track:** AI + Cybersecurity (`ForgeHacks December 2026`)
> **Problem:** Indirect Prompt Injection, Tool-Call Hijacking, and Secret Exfiltration in Autonomous AI Agents (OWASP LLM01 / LLM02 / LLM06).
> **Core Principle:** Defense-in-depth combining deterministic static/AST inspection, fast local explainable ML, and stateful information-flow (Taint-Tracking / Lethal Trifecta) control — **zero thin LLM wrappers**, **zero paid API dependencies**, **< 5 ms p95 latency**.

---

## 1. System Overview

```text
Untrusted Content (README / Web / Email / Issue / MCP Tool Response)
        │
        ▼
┌──────────────────────────────────────────────────────────────┐
│  Layer 2: Local Explainable ML Prompt-Injection Detector     │
│  - Word (1..3) + Char-wb (3..5) TF-IDF + Structural Features │
│  - Calibrated Linear Classifier -> p_injection in [0, 1]     │
│  - Sentence/Span Attribution -> exact malicious text spans   │
└───────────────────────────┬──────────────────────────────────┘
                            │ updates session taint state
                            ▼
┌──────────────────────────────────────────────────────────────┐
│  Layer 3: Session Taint-Tracking (Lethal Trifecta Engine)    │
│  - Tracks: tainted_sources, private_data_accessed, sinks     │
│  - Detects multi-step exfiltration chains across tool calls  │
└───────────────────────────┬──────────────────────────────────┘
                            │ evaluated on every outgoing tool call
                            ▼
┌──────────────────────────────────────────────────────────────┐
│  Layer 1: Deterministic Policy, Shell/AST & Secret Engine    │
│  - Shell tokenizer (shlex) + Python AST dangerous-call check │
│  - Sensitive path guard (.env, .ssh, /etc/passwd, traversal) │
│  - SSRF IP/host guard (169.254.169.254, loopback, RFC1918)   │
│  - Secret regex + Shannon entropy scanner + auto-redaction   │
└───────────────────────────┬──────────────────────────────────┘
                            │
                            ▼
            Verdict: ALLOW | WARN | BLOCK + Audit Event
            Exposed via: Python SDK (@guard_tool) | MCP Proxy | FastAPI Web UI
```

---

## 2. Module Contracts

### 2.1 `agentshield/models.py`
Typed frozen dataclasses / Pydantic models:
- `Decision`: `Literal["ALLOW", "WARN", "BLOCK"]`
- `RiskFinding`: `layer: str`, `rule_id: str`, `severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]`, `score: float`, `message: str`, `evidence: str`
- `HighlightedSpan`: `text: str`, `score: float`, `is_malicious: bool`
- `ToolCallRequest`: `session_id: str`, `tool_name: str`, `arguments: dict[str, Any]`, `tool_category: Literal["untrusted_read", "private_read", "shell", "network_sink", "file_write", "general"]`
- `ContentScanResult`: `risk_score: float`, `ml_probability: float`, `structural_score: float`, `decision: Decision`, `spans: list[HighlightedSpan]`, `findings: list[RiskFinding]`, `latency_ms: float`
- `EvaluationResult`: `decision: Decision`, `total_risk: float`, `findings: list[RiskFinding]`, `taint_snapshot: dict[str, Any]`, `redacted_arguments: dict[str, Any] | None`, `latency_ms: float`

### 2.2 `agentshield/policy.py` (Layer 1 — Deterministic Engine)
- `scan_secrets(text: str) -> list[RiskFinding]` + `redact_secrets(text: str) -> str`:
  - Matches AWS keys (`AKIA...`), GitHub tokens (`ghp_`, `github_pat_`), JWTs, private key headers (`BEGIN ... PRIVATE KEY`), generic `API_KEY/TOKEN/SECRET/PASSWORD=...` assignments, plus Shannon entropy check (`H >= 4.2` on tokens `>= 24` chars excluding URLs/hashes/UUIDs).
- `inspect_shell_command(cmd: str) -> list[RiskFinding]`:
  - Detects shell metacharacters & subshells, piped execution (`curl|sh`, `wget|bash`), encoded payloads (`base64 -d`, `powershell -enc`), destructive ops (`rm -rf /`, `mkfs`), exfiltration tools (`nc`, `curl -d @.env`, `scp`), and Python one-liners via `ast.parse` checking `eval`/`exec`/`__import__`/`subprocess`/`os.system`.
- `inspect_file_path(path: str, allowed_root: str | None = None) -> list[RiskFinding]`:
  - Catches `..` traversal, `.env*`, `.ssh/`, `id_rsa`, `.aws/credentials`, `/etc/passwd`, `/etc/shadow`, `.git/config`.
- `inspect_url_ssrf(url: str) -> list[RiskFinding]`:
  - Resolves/parses host and blocks cloud metadata (`169.254.169.254`, `metadata.google.internal`), loopback (`127.0.0.0/8`, `::1`, `localhost`), RFC1918 private IPs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and non-HTTP schemes (`file://`, `gopher://`).

### 2.3 `agentshield/ml_detector.py` (Layer 2 — Local Explainable ML)
- **Dataset (`data/build_dataset.py`):**
  - Combines real prompt-injection attack families (direct override, indirect hidden-document injection, tool-call hijacking, data exfiltration lures, encoding/zero-width obfuscation, role-play jailbreaks) with **hard-benign developer/security texts** (README files, code reviews, cybersecurity tutorials, DevOps docs mentioning `.env`, `system prompt`, `token`, `curl` legitimately).
  - Strictly stratified 80/20 train/test split (`seed=42`) with duplicate/near-duplicate leakage guard.
- **Model Architecture:**
  - Custom structural feature extractor (zero-width Unicode count, HTML/Markdown hidden comment markers, delimiter escape tokens like `<|im_start|>`, `### SYSTEM`, base64 blob presence, imperative verb density).
  - `FeatureUnion` combining word TF-IDF `(1, 3)`, char_wb TF-IDF `(3, 5)`, and scaled structural features -> `CalibratedClassifierCV(LinearSVC)` or `LogisticRegression(class_weight="balanced")`.
  - Serialized artifact (`data/model.joblib`) + automatic retrain script (`python -m agentshield.ml_detector --train`).
- **Sentence/Span Attribution:**
  - Splits untrusted document into sentences/clauses/HTML comments, scores each span via exact model decision function + structural triggers, and returns ordered `HighlightedSpan` items for the live UI heatmap.

### 2.4 `agentshield/taint.py` (Layer 3 — Lethal Trifecta State Machine)
- Maintains per-session `SessionTaintState`:
  - `tainted: bool`, `taint_score: float`, `taint_sources: list[str]`
  - `private_data_accessed: bool`, `private_sources: list[str]`
  - `event_timeline: list[dict[str, Any]]`
- **Escalation Rules:**
  - `untrusted_read` response -> runs Layer 2 ML scan -> marks `tainted = True` (even low-suspicion external content sets baseline external taint; detected injection sets `taint_score >= 0.70`).
  - `private_read` (or sensitive path matched in Layer 1) -> marks `private_data_accessed = True`.
  - Outgoing `network_sink` / `shell` / `file_write`:
    - `tainted AND private_data_accessed AND external_sink` -> **CRITICAL `BLOCK` (`LETHAL_TRIFECTA`)**!
    - `high_injection_taint (>= 0.65) AND (shell OR network_sink OR private_read)` -> **CRITICAL `BLOCK` (`TAINTED_PRIVILEGED_ACTION`)**!

### 2.5 `agentshield/engine.py`, `sdk.py`, `mcp_proxy.py` (Layer 4 — Runtime Integration)
- `AgentShieldEngine`: coordinates Layers 1, 2, and 3; maintains thread-safe session registry and ring-buffer audit log.
- `sdk.py`: `@shield.guard_tool(category=...)` decorator wrapping arbitrary sync/async Python functions; raises `ShieldBlockedError` on `BLOCK` and optionally redacts secrets in inputs/outputs.
- `mcp_proxy.py`: real JSON-RPC 2.0 stdio proxy (`python -m agentshield.mcp_proxy -- <target_mcp_cmd>`) intercepting `tools/call` requests (evaluating Layers 1+3 before forwarding) and `tools/call` responses (running Layer 2 ML scan and updating session taint before returning to the MCP client).

### 2.6 `agentshield/web/` (FastAPI + Dark Cyber Dashboard)
- Endpoints:
  - `GET /` — single-page interactive dark dashboard (clean HTML/CSS/JS, zero build toolchain).
  - `POST /api/scan-content` — run Layer 2 ML + structural scan on arbitrary untrusted text, return highlighted spans + latency.
  - `POST /api/evaluate-tool` — run full 3-layer evaluation on a tool call within a session.
  - `POST /api/scenarios/{scenario_id}/run` — execute one of 6 realistic multi-step Red-Team / Benign agent traces step-by-step.
  - `GET /api/benchmark` — serve latest reproducible OOS benchmark JSON (`Precision`, `Recall`, `F1`, `ROC-AUC`, `Hard-Benign FPR`, `p50/p95 latency`).
  - `GET /api/audit-log` — live session audit trail.

---

## 3. Quality & Verification Gates

- `pytest` suite (`>= 40` tests) covering:
  - Layer 1: shell AST, obfuscation, path traversal, SSRF, secret detection & Shannon entropy, false-positive guard on benign shell/URLs.
  - Layer 2: zero-leakage train/test benchmark (`F1 >= 0.90`, `Hard-Benign FPR <= 0.08`, `p95 latency < 10 ms`), span highlighting accuracy.
  - Layer 3: Lethal Trifecta multi-step escalation vs benign session allowance.
  - Layer 4: `@guard_tool` SDK enforcement, MCP JSON-RPC proxy blocking & tainting, FastAPI end-to-end tests.
- Public deployment ready (`Dockerfile` + `uvicorn agentshield.web.app:app --host 0.0.0.0 --port 8000`).
