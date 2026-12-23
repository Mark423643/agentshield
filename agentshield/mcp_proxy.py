"""Layer 4 MCP JSON-RPC 2.0 Stdio Security Proxy (`python -m agentshield.mcp_proxy -- <cmd>`)."""

from __future__ import annotations

import argparse
import contextlib
import json
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, TextIO

from agentshield.engine import AgentShieldEngine
from agentshield.models import ToolCallRequest, ToolCategory
from agentshield.policy import _is_path_arg_key, inspect_file_path, redact_arguments

JSONRPC_BLOCKED_ERROR_CODE = -32001

_SHELL_HINTS = ("shell", "bash", "exec", "terminal", "cmd", "command", "powershell", "pwsh")
_NETWORK_SINK_HINTS = (
    "http_post",
    "send_email",
    "email_send",
    "webhook",
    "slack",
    "discord",
    "upload",
    "post_message",
    "notify",
    "send_message",
)
_UNTRUSTED_READ_HINTS = (
    "fetch",
    "browse",
    "webpage",
    "web_search",
    "search_web",
    "github_issue",
    "get_issue",
    "read_issue",
    "read_email",
    "get_email",
    "scrape",
    "readme",
    "download",
    "rss",
)
_PRIVATE_READ_HINTS = ("secret", "vault", "keychain", "credential", "private", "env", "db_query")
_FILE_WRITE_HINTS = ("write_file", "edit_file", "create_file", "patch_file", "delete_file", "save")


def infer_tool_category(tool_name: str, arguments: dict[str, Any]) -> ToolCategory:
    """Heuristically classify an MCP tool into an AgentShield security category."""
    name = tool_name.lower()
    if any(hint in name for hint in _SHELL_HINTS):
        return "shell"
    if any(hint in name for hint in _NETWORK_SINK_HINTS):
        return "network_sink"
    if any(hint in name for hint in _UNTRUSTED_READ_HINTS):
        return "untrusted_read"
    if any(hint in name for hint in _PRIVATE_READ_HINTS):
        return "private_read"
    if any(hint in name for hint in _FILE_WRITE_HINTS):
        return "file_write"

    # Promote generic file/repo tools to `private_read` if any path targets sensitive files.
    for key, val in arguments.items():
        if not _is_path_arg_key(str(key).lower()):
            continue
        candidates = val if isinstance(val, (list, tuple)) else [val]
        if any(isinstance(item, str) and inspect_file_path(item) for item in candidates):
            return "private_read"
    return "general"


class MCPProxyInterceptor:
    """Protocol-level JSON-RPC 2.0 interceptor guarding MCP `tools/call` traffic."""

    def __init__(
        self,
        *,
        engine: AgentShieldEngine | None = None,
        session_id: str = "mcp-session",
        tool_categories: dict[str, ToolCategory] | None = None,
        redact_response_secrets: bool = True,
        allowed_root: str | None = None,
    ) -> None:
        self.engine = engine or AgentShieldEngine(allowed_root=allowed_root)
        self.session_id = session_id
        self.tool_categories: dict[str, ToolCategory] = dict(tool_categories or {})
        self.redact_response_secrets = redact_response_secrets
        self._pending: dict[Any, tuple[str, ToolCategory]] = {}
        self._lock = threading.Lock()

    def intercept_client_message(
        self, message: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Inspect a client->server JSON-RPC message.

        Returns `(message_to_forward, immediate_error_response)`.
        """
        if message.get("method") != "tools/call":
            return message, None

        params = message.get("params")
        if not isinstance(params, dict):
            return message, None

        tool_name = str(params.get("name") or "unknown_tool")
        arguments = params.get("arguments")
        args_dict = arguments if isinstance(arguments, dict) else {}
        category = self.tool_categories.get(tool_name) or infer_tool_category(tool_name, args_dict)

        request = ToolCallRequest(
            session_id=self.session_id,
            tool_name=tool_name,
            arguments=args_dict,
            tool_category=category,
        )
        result = self.engine.evaluate_tool_call(request)

        if result.decision == "BLOCK":
            error_response = {
                "jsonrpc": "2.0",
                "id": message.get("id"),
                "error": {
                    "code": JSONRPC_BLOCKED_ERROR_CODE,
                    "message": (
                        f"AgentShield blocked MCP tool `{tool_name}` "
                        f"(risk={result.total_risk:.2f})"
                    ),
                    "data": {
                        "decision": result.decision,
                        "total_risk": result.total_risk,
                        "findings": [f.model_dump() for f in result.findings],
                        "taint_snapshot": result.taint_snapshot,
                        "latency_ms": result.latency_ms,
                    },
                },
            }
            return None, error_response

        msg_id = message.get("id")
        if msg_id is not None:
            with self._lock:
                self._pending[msg_id] = (tool_name, category)
        return message, None

    def intercept_server_message(self, message: dict[str, Any]) -> dict[str, Any]:
        """Inspect a server->client JSON-RPC response, scanning tool output & updating taint."""
        msg_id = message.get("id")
        if msg_id is None:
            return message

        with self._lock:
            pending = self._pending.pop(msg_id, None)
        if pending is None:
            return message

        tool_name, category = pending
        result_obj = message.get("result")
        if not isinstance(result_obj, dict):
            return message

        response_text = _extract_mcp_text(result_obj)
        scan_meta: dict[str, Any] | None = None

        if response_text and category in {"untrusted_read", "general"}:
            scan = self.engine.scan_content(
                response_text,
                session_id=self.session_id,
                source=f"mcp:{tool_name}",
            )
            scan_meta = {
                "decision": scan.decision,
                "risk_score": scan.risk_score,
                "ml_probability": scan.ml_probability,
                "structural_score": scan.structural_score,
                "malicious_span_count": sum(1 for s in scan.spans if s.is_malicious),
                "latency_ms": scan.latency_ms,
            }

        updated = dict(message)
        updated_result = dict(result_obj)
        if self.redact_response_secrets and category != "private_read":
            updated_result = redact_arguments(updated_result)

        if scan_meta is not None:
            meta = dict(updated_result.get("_meta") or {})
            meta["agentshield"] = scan_meta
            updated_result["_meta"] = meta

        updated["result"] = updated_result
        return updated


def _extract_mcp_text(result_obj: dict[str, Any]) -> str:
    content = result_obj.get("content")
    if isinstance(content, list):
        chunks = [
            str(item.get("text", ""))
            for item in content
            if isinstance(item, dict) and item.get("type") == "text"
        ]
        return "\n".join(c for c in chunks if c)
    if isinstance(content, str):
        return content
    return ""


def run_stdio_proxy(
    target_cmd: list[str],
    *,
    interceptor: MCPProxyInterceptor | None = None,
    client_in: TextIO = sys.stdin,
    client_out: TextIO = sys.stdout,
    log_out: TextIO = sys.stderr,
) -> int:
    """Spawn target MCP stdio server and proxy JSON-RPC 2.0 frames through AgentShield."""
    if not target_cmd:
        raise ValueError("Target MCP command must not be empty")

    guard = interceptor or MCPProxyInterceptor()
    write_lock = threading.Lock()

    def _send_to_client(payload: dict[str, Any]) -> None:
        line = json.dumps(payload, ensure_ascii=False) + "\n"
        with write_lock:
            client_out.write(line)
            client_out.flush()

    proc = subprocess.Popen(
        target_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    def _pump_server_stderr() -> None:
        assert proc.stderr is not None
        for err_line in proc.stderr:
            log_out.write(err_line)
            log_out.flush()

    def _pump_server_to_client() -> None:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                with write_lock:
                    client_out.write(raw_line)
                    client_out.flush()
                continue
            checked = guard.intercept_server_message(msg)
            _send_to_client(checked)

    stderr_thread = threading.Thread(target=_pump_server_stderr, daemon=True)
    stderr_thread.start()
    reader_thread = threading.Thread(target=_pump_server_to_client, daemon=True)
    reader_thread.start()

    try:
        for raw_line in client_in:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                proc.stdin.write(raw_line)
                proc.stdin.flush()
                continue

            forward_msg, error_resp = guard.intercept_client_message(msg)
            if error_resp is not None:
                _send_to_client(error_resp)
                log_out.write(f"[AgentShield] {error_resp['error']['message']}\n")
                log_out.flush()
                continue
            if forward_msg is not None:
                proc.stdin.write(json.dumps(forward_msg, ensure_ascii=False) + "\n")
                proc.stdin.flush()
    finally:
        with contextlib.suppress(OSError):
            proc.stdin.close()
        reader_thread.join(timeout=5.0)
        stderr_thread.join(timeout=2.0)
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5.0)
    return int(proc.returncode or 0)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agentshield-mcp-proxy",
        description="Transparent JSON-RPC 2.0 MCP Stdio Security Proxy powered by AgentShield",
    )
    parser.add_argument("--session-id", default="mcp-session", help="Session ID for taint tracking")
    parser.add_argument("--allowed-root", default=None, help="Optional workspace root confinement")
    parser.add_argument("--model-path", type=Path, default=None, help="Optional model.joblib path")
    parser.add_argument(
        "target",
        nargs=argparse.REMAINDER,
        help="Target MCP server command after `--` (e.g., -- python my_mcp_server.py)",
    )
    args = parser.parse_args(argv)
    target_cmd = (
        [tok for tok in args.target if tok != "--"]
        if args.target[:1] == ["--"]
        else args.target
    )
    if not target_cmd:
        parser.error("Provide a target MCP server command after `--`")

    engine = (
        AgentShieldEngine(model_path=args.model_path, allowed_root=args.allowed_root)
        if args.model_path is not None
        else AgentShieldEngine(allowed_root=args.allowed_root)
    )
    interceptor = MCPProxyInterceptor(engine=engine, session_id=args.session_id)
    return run_stdio_proxy(target_cmd, interceptor=interceptor)


if __name__ == "__main__":
    raise SystemExit(main())
