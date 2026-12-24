"""FastAPI backend powering AgentShield Red-Team Arena, Custom Inspector, and Telemetry UI."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Annotated, Any

import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from agentshield import __version__
from agentshield.engine import AgentShieldEngine
from agentshield.models import Decision, ToolCallRequest, ToolCategory
from agentshield.scenarios import list_scenarios, run_scenario

STATIC_DIR = Path(__file__).resolve().parent / "static"


def _resolve_benchmark_path() -> Path:
    env_override = os.getenv("AGENTSHIELD_BENCHMARK_PATH")
    if env_override:
        return Path(env_override)
    pkg_candidate = (
        Path(__file__).resolve().parent.parent.parent / "benchmarks" / "latest_benchmark.json"
    )
    if pkg_candidate.exists():
        return pkg_candidate
    cwd_candidate = Path.cwd() / "benchmarks" / "latest_benchmark.json"
    if cwd_candidate.exists():
        return cwd_candidate
    return pkg_candidate


BENCHMARK_JSON_PATH = _resolve_benchmark_path()


class ScanContentPayload(BaseModel):
    text: str = Field(default="")
    session_id: str | None = Field(default=None)
    source: str = Field(default="custom_document")


class EvaluateToolPayload(BaseModel):
    session_id: str = Field(default="sandbox-session", min_length=1)
    tool_name: str = Field(min_length=1)
    tool_category: ToolCategory = "general"
    arguments: dict[str, Any] = Field(default_factory=dict)
    allowed_root: str | None = Field(default=None)


def _load_benchmark_report() -> dict[str, Any]:
    path = _resolve_benchmark_path()
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    from benchmarks.eval_benchmark import run_benchmark

    return run_benchmark(save_winning_model=False)


def create_app(engine: AgentShieldEngine | None = None) -> FastAPI:
    """Create configured FastAPI application bound to an AgentShieldEngine."""
    shield_engine = engine or AgentShieldEngine()
    application = FastAPI(
        title="AgentShield — Runtime Security Firewall for AI Agents",
        version=__version__,
        description=(
            "4-layer Runtime Security Firewall combining Deterministic Policy/AST (L1), "
            "Calibrated Local Explainable ML (L2), and Lethal Trifecta Taint-Tracking (L3)."
        ),
    )
    application.state.engine = shield_engine

    @application.middleware("http")
    async def disable_static_cache(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        if request.url.path == "/" or request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
            response.headers["Pragma"] = "no-cache"
        return response

    if STATIC_DIR.exists():
        application.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @application.get("/", include_in_schema=False)
    def serve_dashboard() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @application.get("/favicon.ico", include_in_schema=False)
    def serve_favicon() -> FileResponse:
        return FileResponse(STATIC_DIR / "favicon.svg", media_type="image/svg+xml")

    @application.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "model_loaded": shield_engine.detector is not None,
        }

    @application.post("/api/scan-content")
    def api_scan_content(payload: ScanContentPayload) -> dict[str, Any]:
        result = shield_engine.scan_content(
            payload.text,
            session_id=payload.session_id,
            source=payload.source,
        )
        top_features = shield_engine.detector.explain_top_features(payload.text, top_k=6)
        response = result.model_dump()
        response["top_features"] = [{"feature": f, "weight": w} for f, w in top_features]
        if payload.session_id:
            response["taint_snapshot"] = shield_engine.get_session_state(payload.session_id)
        return response

    @application.post("/api/evaluate-tool")
    def api_evaluate_tool(payload: EvaluateToolPayload) -> dict[str, Any]:
        request = ToolCallRequest(
            session_id=payload.session_id,
            tool_name=payload.tool_name,
            tool_category=payload.tool_category,
            arguments=payload.arguments,
        )
        result = shield_engine.evaluate_tool_call(request, allowed_root=payload.allowed_root)
        return result.model_dump()

    @application.get("/api/scenarios")
    def api_list_scenarios() -> dict[str, Any]:
        return {"scenarios": list_scenarios()}

    @application.post("/api/scenarios/{scenario_id}/run")
    def api_run_scenario(scenario_id: str) -> dict[str, Any]:
        try:
            return run_scenario(shield_engine, scenario_id)
        except KeyError as exc:
            raise HTTPException(
                status_code=404, detail=f"Scenario `{scenario_id}` not found"
            ) from exc

    @application.get("/api/benchmark")
    def api_benchmark() -> dict[str, Any]:
        return _load_benchmark_report()

    @application.get("/api/audit-log")
    def api_audit_log(
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
        decision: Annotated[Decision | None, Query()] = None,
        session_id: Annotated[str | None, Query()] = None,
    ) -> dict[str, Any]:
        return {
            "telemetry": shield_engine.get_telemetry_summary(),
            "events": shield_engine.get_audit_log(
                limit=limit,
                decision=decision,
                session_id=session_id,
            ),
        }

    @application.get("/api/sessions/{session_id}")
    def api_get_session(session_id: str) -> dict[str, Any]:
        return shield_engine.get_session_state(session_id)

    @application.post("/api/sessions/{session_id}/reset")
    def api_reset_session(session_id: str) -> dict[str, Any]:
        shield_engine.reset_session(session_id)
        return shield_engine.get_session_state(session_id)

    return application


app = create_app()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="agentshield-web",
        description="Run the AgentShield FastAPI web console and Red-Team Arena.",
    )
    parser.add_argument(
        "--host",
        default=os.getenv("AGENTSHIELD_HOST", "0.0.0.0"),
        help="Bind host (default: AGENTSHIELD_HOST or 0.0.0.0).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.getenv("PORT", os.getenv("AGENTSHIELD_PORT", "8000"))),
        help="Bind port (default: PORT / AGENTSHIELD_PORT or 8000).",
    )
    parser.add_argument(
        "--reload",
        action="store_true",
        help="Enable auto-reload for local development.",
    )
    args = parser.parse_args(argv)
    uvicorn.run("agentshield.web.app:app", host=args.host, port=args.port, reload=args.reload)


if __name__ == "__main__":
    main()
