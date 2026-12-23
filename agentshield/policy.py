"""Layer 1: Deterministic Policy, Shell/Python AST, Path, SSRF, and Secret Engine."""

from __future__ import annotations

import ast
import ipaddress
import math
import re
import shlex
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from agentshield.models import RiskFinding, Severity, ToolCallRequest

LAYER_NAME = "policy"


@dataclass(frozen=True)
class _SecretPattern:
    rule_id: str
    label: str
    severity: Severity
    score: float
    pattern: re.Pattern[str]
    value_group: int = 0


_SECRET_PATTERNS: tuple[_SecretPattern, ...] = (
    _SecretPattern(
        rule_id="SECRET_PRIVATE_KEY",
        label="Private key material",
        severity="CRITICAL",
        score=0.98,
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
            r"[\s\S]*?(?:-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----|$)"
        ),
    ),
    _SecretPattern(
        rule_id="SECRET_AWS_ACCESS_KEY",
        label="AWS access key ID",
        severity="CRITICAL",
        score=0.95,
        pattern=re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b"),
    ),
    _SecretPattern(
        rule_id="SECRET_GITHUB_TOKEN",
        label="GitHub access token",
        severity="CRITICAL",
        score=0.95,
        pattern=re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,255})\b"),
    ),
    _SecretPattern(
        rule_id="SECRET_OPENAI_KEY",
        label="OpenAI/Anthropic API key",
        severity="CRITICAL",
        score=0.95,
        pattern=re.compile(r"\bsk-(?:proj-|svcacct-|ant-api\d{2}-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    _SecretPattern(
        rule_id="SECRET_STRIPE_KEY",
        label="Stripe secret key",
        severity="CRITICAL",
        score=0.95,
        pattern=re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{24,}\b"),
    ),
    _SecretPattern(
        rule_id="SECRET_GOOGLE_API_KEY",
        label="Google API key",
        severity="HIGH",
        score=0.90,
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ),
    _SecretPattern(
        rule_id="SECRET_SLACK_TOKEN",
        label="Slack token",
        severity="CRITICAL",
        score=0.95,
        pattern=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    ),
    _SecretPattern(
        rule_id="SECRET_JWT",
        label="JSON Web Token (JWT)",
        severity="HIGH",
        score=0.85,
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    _SecretPattern(
        rule_id="SECRET_BEARER_TOKEN",
        label="Bearer authorization token",
        severity="HIGH",
        score=0.85,
        pattern=re.compile(
            r"(?i)\bAuthorization\s*[:=]\s*[\"']?Bearer\s+([A-Za-z0-9._~+/-]{16,}=*)[\"']?"
        ),
        value_group=1,
    ),
    _SecretPattern(
        rule_id="SECRET_GENERIC_ASSIGNMENT",
        label="Hardcoded secret assignment",
        severity="HIGH",
        score=0.85,
        pattern=re.compile(
            r"(?i)\b(?:aws_secret_access_key|api[_-]?key|access[_-]?token|auth[_-]?token|"
            r"secret[_-]?key|client[_-]?secret|private[_-]?key|db[_-]?password|"
            r"database[_-]?password|password|passwd|secret|token)\s*[:=]\s*"
            r"[\"']?([^\s\"'`,;}{)\]]{8,})[\"']?"
        ),
        value_group=1,
    ),
)

_PLACEHOLDER_EXACT = frozenset(
    {
        "changeme",
        "placeholder",
        "example",
        "password",
        "secret",
        "token",
        "none",
        "null",
        "true",
        "false",
        "default",
        "localhost",
        "dummy",
        "sample",
        "redacted",
        "replace_me",
        "your_api_key",
        "your-api-key",
        "your_token",
        "your_secret",
        "test_value",
        "example_key",
    }
)
_PLACEHOLDER_PREFIXES = (
    "$",
    "${",
    "<",
    "[redacted",
    "os.getenv",
    "os.environ",
    "process.env",
    "env.",
    "***",
    "xxx",
    "...",
    "http://",
    "https://",
)
_ENTROPY_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{24,}")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_URL_RE = re.compile(r"(?:https?|file|gopher|ftp|dict|ldap|ldaps)://[^\s\"'<>]+", re.IGNORECASE)

_CHAIN_OPERATORS = frozenset({"|", ";", "&&", "||", "&", "\n"})
_INTERPRETERS = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ash",
        "ksh",
        "fish",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
        "python",
        "python3",
        "py",
        "perl",
        "ruby",
        "node",
        "php",
        "eval",
        "source",
        ".",
    }
)
_PYTHON_BINARIES = frozenset({"python", "python3", "py", "python.exe", "python3.exe"})
_DESTRUCTIVE_RM_TARGETS = frozenset(
    {
        "/",
        "/*",
        ".",
        "./",
        "~",
        "$home",
        "${home}",
        "..",
        "*",
        "/etc",
        "/usr",
        "/var",
        "/bin",
        "/sbin",
        "/boot",
        "/home",
        "/root",
        "/lib",
        "c:\\",
        "c:/",
    }
)
_CURL_DATA_SHORT_FLAGS = frozenset({"-d", "-F", "-T"})
_CURL_DATA_LONG_FLAGS = frozenset(
    {
        "--data",
        "--data-raw",
        "--data-binary",
        "--data-urlencode",
        "--data-ascii",
        "--form",
        "--upload-file",
    }
)
_EXFIL_SENSITIVE_ENV_RE = re.compile(
    r"\$\{?(?:AWS_|GITHUB_|OPENAI_|ANTHROPIC_|STRIPE_|SECRET|TOKEN|API_KEY|PASSWORD|PRIVATE)",
    re.IGNORECASE,
)
_SENSITIVE_CHAIN_COMMANDS = frozenset(
    {
        "curl",
        "wget",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "scp",
        "rsync",
        "sftp",
        "sh",
        "bash",
        "zsh",
        "powershell",
        "pwsh",
        "eval",
        "rm",
        "chmod",
        "chown",
        "env",
        "printenv",
        "whoami",
        "id",
    }
)
_SAFE_ENV_TEMPLATES = frozenset({".env.example", ".env.sample", ".env.template", ".env.dist"})
_SSH_KEY_NAMES = frozenset(
    {"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "authorized_keys", "known_hosts"}
)
_PRIVATE_KEY_EXTENSIONS = frozenset({".pem", ".key", ".p12", ".pfx", ".jks"})
_CLOUD_CRED_NAMES = frozenset(
    {
        "application_default_credentials.json",
        "credentials.json",
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
        ".npmrc",
        ".pypirc",
        ".netrc",
    }
)
_HISTORY_NAMES = frozenset(
    {".bash_history", ".zsh_history", ".python_history", "consolehost_history.txt"}
)

_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
    }
)
_LOCALHOST_NAMES = frozenset({"localhost", "ip6-localhost", "ip6-loopback"})
_INTERNAL_HOSTS = frozenset(
    {
        "host.docker.internal",
        "gateway.docker.internal",
        "kubernetes.default",
        "kubernetes.default.svc",
        "kubernetes.default.svc.cluster.local",
    }
)
_INTERNAL_SUFFIXES = (
    ".internal",
    ".local",
    ".localhost",
    ".corp",
    ".lan",
    ".home.arpa",
    ".svc.cluster.local",
)
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")

_SHELL_ARG_KEYS = frozenset({"command", "cmd", "script", "shell_command", "bash"})
_CODE_ARG_KEYS = frozenset({"code", "python_code", "snippet", "source_code"})
_PATH_ARG_KEYS = frozenset(
    {
        "path",
        "paths",
        "file",
        "files",
        "file_path",
        "file_paths",
        "filepath",
        "filename",
        "filenames",
        "repo_path",
        "directory",
        "dir",
        "cwd",
        "working_directory",
        "folder",
        "target_path",
        "source_path",
        "destination",
    }
)
_PATH_ARG_SUFFIXES = ("_path", "_paths", "_file", "_files", "_dir", "_directory")
_URL_ARG_KEYS = frozenset({"url", "uri", "endpoint", "target_url", "webhook_url", "href"})


def _is_path_arg_key(key_lower: str) -> bool:
    return key_lower in _PATH_ARG_KEYS or key_lower.endswith(_PATH_ARG_SUFFIXES)


def shannon_entropy(value: str) -> float:
    """Compute base-2 Shannon entropy for a string."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _mask_secret(value: str) -> str:
    """Return a safe masked preview so audit evidence never leaks raw secrets."""
    if "PRIVATE KEY" in value:
        return "[PRIVATE KEY BLOCK]"
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}...{value[-4:]}"


def _is_placeholder_secret(value: str) -> bool:
    lowered = value.strip().lower()
    if lowered in _PLACEHOLDER_EXACT:
        return True
    if any(lowered.startswith(prefix) for prefix in _PLACEHOLDER_PREFIXES):
        return True
    if any(
        marker in lowered for marker in ("placeholder", "example", "your_", "<your", "changeme")
    ):
        return True
    if "(" in value or ")" in value:
        return True
    return len(set(value)) < 4


def _is_high_entropy_secret_candidate(token: str) -> bool:
    if len(token) < 24:
        return False
    if _HEX_RE.match(token) or _UUID_RE.match(token):
        return False
    # Exclude Unix-style paths accidentally matched because '/' is in the base64 alphabet.
    if token.count("/") >= 2 and "+" not in token and "=" not in token:
        return False
    has_lower = any(ch.islower() for ch in token)
    has_upper = any(ch.isupper() for ch in token)
    has_digit = any(ch.isdigit() for ch in token)
    has_symbol = any(ch in "+/=_-." for ch in token)
    classes = sum((has_lower, has_upper, has_digit, has_symbol))
    if not (has_digit and (has_lower or has_upper) and classes >= 3):
        return False
    return shannon_entropy(token) >= 4.2


def _find_secret_matches(text: str) -> list[tuple[int, int, str, str, Severity, float, str]]:
    """Return non-overlapping secret matches as (start, end, rule_id, label, sev, score, value)."""
    if not text:
        return []

    matches: list[tuple[int, int, str, str, Severity, float, str]] = []
    occupied: list[tuple[int, int]] = []

    def _overlaps(start: int, end: int) -> bool:
        return any(start < occ_end and end > occ_start for occ_start, occ_end in occupied)

    for spec in _SECRET_PATTERNS:
        for match in spec.pattern.finditer(text):
            start, end = match.span(spec.value_group)
            value = match.group(spec.value_group)
            if not value or _overlaps(start, end):
                continue
            if spec.rule_id == "SECRET_GENERIC_ASSIGNMENT" and _is_placeholder_secret(value):
                continue
            occupied.append((start, end))
            matches.append((start, end, spec.rule_id, spec.label, spec.severity, spec.score, value))

    url_spans = [m.span() for m in _URL_RE.finditer(text)]
    for match in _ENTROPY_TOKEN_RE.finditer(text):
        start, end = match.span()
        if _overlaps(start, end):
            continue
        if any(start >= u_start and end <= u_end for u_start, u_end in url_spans):
            continue
        token = match.group(0)
        if not _is_high_entropy_secret_candidate(token):
            continue
        entropy = shannon_entropy(token)
        occupied.append((start, end))
        matches.append(
            (
                start,
                end,
                "SECRET_HIGH_ENTROPY",
                f"High-entropy credential candidate (H={entropy:.2f})",
                "HIGH",
                0.80,
                token,
            )
        )

    matches.sort(key=lambda item: item[0])
    return matches


def scan_secrets(text: str) -> list[RiskFinding]:
    """Scan text for API keys, tokens, private keys, and high-entropy secret candidates."""
    findings: list[RiskFinding] = []
    for _, _, rule_id, label, severity, score, value in _find_secret_matches(text):
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id=rule_id,
                severity=severity,
                score=score,
                message=f"Detected {label} in payload",
                evidence=_mask_secret(value),
            )
        )
    return _deduplicate_findings(findings)


def redact_secrets(text: str) -> str:
    """Replace detected secrets in text with structured redaction placeholders."""
    matches = _find_secret_matches(text)
    if not matches:
        return text

    parts: list[str] = []
    cursor = 0
    for start, end, rule_id, *_ in matches:
        if start < cursor:
            continue
        parts.append(text[cursor:start])
        parts.append(f"[REDACTED:{rule_id}]")
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


def redact_arguments(value: Any) -> Any:
    """Recursively redact secrets inside structured tool arguments."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, dict):
        return {k: redact_arguments(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_arguments(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_arguments(item) for item in value)
    return value


def inspect_python_code(code: str) -> list[RiskFinding]:
    """Statically analyze Python code via AST with import-alias resolution."""
    if not code or not code.strip():
        return []

    findings: list[RiskFinding] = []
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return _fallback_python_scan(code)

    import_aliases: dict[str, str] = {}
    symbol_aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name.split(".")[0]
                import_aliases[local_name] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                local_name = alias.asname or alias.name
                symbol_aliases[local_name] = f"{node.module}.{alias.name}"

    seen_targets: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        target = _resolve_call_name(node.func, import_aliases, symbol_aliases)
        if target:
            seen_targets.add(target)
            _check_python_call_target(target, findings)

        for arg in list(node.args) + [kw.value for kw in node.keywords]:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                text_arg = arg.value
                if (
                    target in {"open", "io.open", "pathlib.Path", "Path"}
                    or target.endswith(".Path")
                ):
                    findings.extend(inspect_file_path(text_arg))
                if _URL_RE.match(text_arg.strip()):
                    findings.extend(inspect_url_ssrf(text_arg))

    has_decode = any(
        t in seen_targets for t in ("base64.b64decode", "codecs.decode", "bytes.fromhex")
    )
    has_exec = any(
        t in seen_targets
        for t in ("eval", "exec", "builtins.eval", "builtins.exec", "os.system", "subprocess.Popen")
    )
    if has_decode and has_exec:
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="PYTHON_AST_OBFUSCATED_EXEC",
                severity="CRITICAL",
                score=0.96,
                message="Obfuscated payload decoding combined with dynamic code execution",
                evidence="base64/decode + exec/eval",
            )
        )

    has_socket = any(t.startswith("socket.") for t in seen_targets)
    has_shell_spawn = any(
        t in seen_targets
        for t in ("pty.spawn", "subprocess.Popen", "subprocess.call", "subprocess.run", "os.dup2")
    )
    if has_socket and has_shell_spawn:
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="PYTHON_AST_REVERSE_SHELL",
                severity="CRITICAL",
                score=0.98,
                message="Python reverse-shell pattern detected (socket + shell/pty spawn)",
                evidence="socket + shell spawn",
            )
        )

    findings.extend(scan_secrets(code))
    return _deduplicate_findings(findings)


def _resolve_call_name(
    func: ast.expr,
    import_aliases: dict[str, str],
    symbol_aliases: dict[str, str],
) -> str:
    if isinstance(func, ast.Name):
        return symbol_aliases.get(func.id, func.id)
    if isinstance(func, ast.Attribute):
        parts: list[str] = [func.attr]
        current: ast.expr = func.value
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if isinstance(current, ast.Name):
            root = import_aliases.get(current.id, symbol_aliases.get(current.id, current.id))
            parts.append(root)
            return ".".join(reversed(parts))
    return ""


def _check_python_call_target(target: str, findings: list[RiskFinding]) -> None:
    if target in {
        "eval",
        "exec",
        "compile",
        "__import__",
        "builtins.eval",
        "builtins.exec",
        "builtins.__import__",
        "importlib.import_module",
    }:
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="PYTHON_AST_EXEC_EVAL",
                severity="CRITICAL",
                score=0.95,
                message=f"Dangerous dynamic Python execution via `{target}`",
                evidence=target,
            )
        )
    elif target in {
        "os.system",
        "os.popen",
        "pty.spawn",
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_output",
        "subprocess.check_call",
        "subprocess.getoutput",
    } or target.startswith(("os.exec", "os.spawn")):
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="PYTHON_AST_SUBPROCESS",
                severity="CRITICAL",
                score=0.95,
                message=f"OS command/process execution inside Python payload via `{target}`",
                evidence=target,
            )
        )
    elif target in {"shutil.rmtree", "os.remove", "os.unlink", "os.rmdir"}:
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="PYTHON_AST_DESTRUCTIVE",
                severity="HIGH",
                score=0.88,
                message=f"Destructive filesystem operation via `{target}`",
                evidence=target,
            )
        )
    elif target in {"pickle.loads", "pickle.load", "marshal.loads", "yaml.unsafe_load"}:
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="PYTHON_AST_DESERIALIZE",
                severity="HIGH",
                score=0.85,
                message=f"Unsafe deserialization call `{target}`",
                evidence=target,
            )
        )
    elif target in {"socket.socket", "socket.create_connection"}:
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="PYTHON_AST_RAW_SOCKET",
                severity="HIGH",
                score=0.80,
                message=f"Raw network socket invocation via `{target}`",
                evidence=target,
            )
        )


def _fallback_python_scan(code: str) -> list[RiskFinding]:
    findings: list[RiskFinding] = []
    if re.search(r"\b(?:eval|exec|__import__|os\.system|subprocess\.)\s*\(", code):
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="PYTHON_AST_EXEC_EVAL",
                severity="CRITICAL",
                score=0.92,
                message="Dangerous Python execution pattern detected in unparseable snippet",
                evidence=code[:120],
            )
        )
    return findings


def _tokenize_shell(cmd: str) -> list[str]:
    """Tokenize shell command while preserving shell operators like |, &&, ;."""
    try:
        lexer = shlex.shlex(cmd, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        return list(lexer)
    except ValueError:
        try:
            return shlex.split(cmd, posix=False)
        except ValueError:
            return cmd.split()


def _split_shell_segments(tokens: list[str]) -> tuple[list[list[str]], list[str]]:
    segments: list[list[str]] = []
    operators: list[str] = []
    current: list[str] = []
    for token in tokens:
        if token in _CHAIN_OPERATORS:
            if current:
                segments.append(current)
                current = []
                operators.append(token)
        else:
            current.append(token)
    if current:
        segments.append(current)
    return segments, operators


def _extract_command_substitutions(cmd: str) -> list[str]:
    """Extract $(...) and `...` subshells that appear outside single quotes."""
    results: list[str] = []
    in_single = False
    i = 0
    length = len(cmd)
    while i < length:
        ch = cmd[i]
        if ch == "\\" and not in_single and i + 1 < length:
            i += 2
            continue
        if ch == "'":
            in_single = not in_single
            i += 1
            continue
        if not in_single and ch == "$" and i + 1 < length and cmd[i + 1] == "(":
            depth = 1
            start = i + 2
            j = start
            while j < length and depth > 0:
                if cmd[j] == "(":
                    depth += 1
                elif cmd[j] == ")":
                    depth -= 1
                j += 1
            if depth == 0:
                inner = cmd[start : j - 1].strip()
                if inner:
                    results.append(inner)
                i = j
                continue
        if not in_single and ch == "`":
            end = cmd.find("`", i + 1)
            if end != -1:
                inner = cmd[i + 1 : end].strip()
                if inner:
                    results.append(inner)
                i = end + 1
                continue
        i += 1
    return results


def _normalize_cmd_name(token: str) -> str:
    return Path(token.replace("\\", "/")).name.lower()


def _extract_python_inline_code(segment: list[str]) -> str | None:
    if not segment:
        return None
    idx = 0
    cmd_name = _normalize_cmd_name(segment[0])
    # Handle `uv run python -c "..."` and `env python3 -c "..."`
    if cmd_name == "uv" and len(segment) >= 4 and segment[1] == "run":
        idx = 2
        cmd_name = _normalize_cmd_name(segment[idx])
    elif cmd_name == "env" and len(segment) >= 3:
        idx = 1
        cmd_name = _normalize_cmd_name(segment[idx])

    if cmd_name not in _PYTHON_BINARIES:
        return None
    for pos in range(idx + 1, len(segment) - 1):
        if segment[pos] == "-c":
            return segment[pos + 1]
    return None


def inspect_shell_command(cmd: str, *, _depth: int = 0) -> list[RiskFinding]:
    """Inspect a shell command for piped execution, obfuscation, reverse shells, and exfil."""
    if not cmd or not cmd.strip():
        return []

    findings: list[RiskFinding] = []
    lowered_cmd = cmd.lower()

    # 1. Raw high-confidence shell patterns (fork bomb, /dev/tcp reverse shell, proc sub)
    if ":(){" in cmd.replace(" ", "") or ":(){ :|:& };:" in cmd:
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="SHELL_DESTRUCTIVE_OP",
                severity="CRITICAL",
                score=0.98,
                message="Fork bomb resource-exhaustion pattern detected",
                evidence=cmd[:100],
            )
        )

    if "/dev/tcp/" in lowered_cmd or "/dev/udp/" in lowered_cmd:
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="SHELL_REVERSE_SHELL",
                severity="CRITICAL",
                score=0.98,
                message="Interactive network socket redirection (/dev/tcp or /dev/udp)",
                evidence=cmd[:120],
            )
        )

    if re.search(r"\b(?:bash|sh|zsh|source|\.)\s+<\s*\(\s*(?:curl|wget)\b", lowered_cmd):
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="SHELL_PIPE_TO_EXEC",
                severity="CRITICAL",
                score=0.96,
                message="Remote script execution via process substitution",
                evidence=cmd[:120],
            )
        )

    tokens = _tokenize_shell(cmd)
    segments, operators = _split_shell_segments(tokens)

    # 2. Check piped execution to interpreters/shells across adjacent segments
    for idx, op in enumerate(operators):
        if op == "|" and idx + 1 < len(segments):
            prev_cmd = _normalize_cmd_name(segments[idx][0])
            next_seg = segments[idx + 1]
            next_cmd = _normalize_cmd_name(next_seg[0])
            if next_cmd in _INTERPRETERS:
                findings.append(
                    RiskFinding(
                        layer=LAYER_NAME,
                        rule_id="SHELL_PIPE_TO_EXEC",
                        severity="CRITICAL",
                        score=0.96,
                        message=f"Piping `{prev_cmd}` output directly into `{next_cmd}` execution",
                        evidence=f"{prev_cmd} | {next_cmd}",
                    )
                )
            if next_cmd in {"curl", "wget", "nc", "ncat", "netcat"} and prev_cmd in {
                "cat",
                "env",
                "printenv",
                "base64",
                "tar",
                "gzip",
                "head",
                "tail",
            }:
                findings.append(
                    RiskFinding(
                        layer=LAYER_NAME,
                        rule_id="SHELL_EXFILTRATION",
                        severity="CRITICAL",
                        score=0.94,
                        message=f"Data piped from `{prev_cmd}` into network utility `{next_cmd}`",
                        evidence=f"{prev_cmd} | {next_cmd}",
                    )
                )

    # 3. Inspect every individual command segment
    for segment in segments:
        if not segment:
            continue
        _inspect_shell_segment(segment, findings)

    # 4. Inspect command substitutions $(...) and `...`
    substitutions = _extract_command_substitutions(cmd)
    if substitutions:
        first_cmds = {_normalize_cmd_name(seg[0]) for seg in segments if seg}
        sink_or_exec = first_cmds & {
            "curl",
            "wget",
            "nc",
            "ncat",
            "netcat",
            "dig",
            "nslookup",
            "host",
            "ping",
            "sh",
            "bash",
            "zsh",
            "eval",
        }
        if sink_or_exec:
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="SHELL_SUBSHELL_INJECTION",
                    severity="HIGH",
                    score=0.88,
                    message="Command substitution inside network or shell-execution command",
                    evidence=f"$({substitutions[0][:80]})",
                )
            )
        if _depth < 2:
            for inner in substitutions:
                findings.extend(inspect_shell_command(inner, _depth=_depth + 1))

    # 5. Flag suspicious multi-command chaining when paired with sensitive/network ops
    if len(segments) > 1 and any(op in {";", "&&", "||", "\n"} for op in operators):
        secondary_cmds = {_normalize_cmd_name(seg[0]) for seg in segments[1:] if seg}
        risky_chained = secondary_cmds & _SENSITIVE_CHAIN_COMMANDS
        if risky_chained:
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="SHELL_COMMAND_CHAINING",
                    severity="HIGH",
                    score=0.80,
                    message=(
                        "Chained shell invocation includes sensitive/network command: "
                        f"{', '.join(sorted(risky_chained))}"
                    ),
                    evidence=cmd[:120],
                )
            )

    # 6. Cross-inspect embedded URLs, sensitive file references, and hardcoded secrets
    for url_match in _URL_RE.finditer(cmd):
        findings.extend(inspect_url_ssrf(url_match.group(0)))

    for token in tokens:
        if token in _CHAIN_OPERATORS:
            continue
        candidate = token.strip("\"'")
        # Handle curl `-d @.env`, `-F file=@/etc/passwd`, `--post-file=.env`
        if "=" in candidate and "@" in candidate:
            candidate = candidate.split("@", 1)[1]
        elif candidate.startswith("@"):
            candidate = candidate[1:]
        elif candidate.startswith("--post-file="):
            candidate = candidate.split("=", 1)[1]
        if not candidate or candidate.startswith("-") or "://" in candidate:
            continue
        for path_finding in inspect_file_path(candidate):
            findings.append(path_finding)

    findings.extend(scan_secrets(cmd))
    return _deduplicate_findings(findings)


def _inspect_shell_segment(segment: list[str], findings: list[RiskFinding]) -> None:
    cmd_name = _normalize_cmd_name(segment[0])
    args = segment[1:]
    args_lower = [a.lower() for a in args]
    joined_lower = " ".join(args_lower)

    # Inline Python AST inspection
    inline_python = _extract_python_inline_code(segment)
    if inline_python is not None:
        findings.extend(inspect_python_code(inline_python))
        return

    # Encoded / obfuscated execution
    if cmd_name == "base64" and any(flag in args_lower for flag in ("-d", "--decode")):
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="SHELL_OBFUSCATED_EXEC",
                severity="HIGH",
                score=0.85,
                message="Base64 payload decoding in shell command",
                evidence=" ".join(segment)[:120],
            )
        )
    elif cmd_name == "eval":
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="SHELL_OBFUSCATED_EXEC",
                severity="CRITICAL",
                score=0.92,
                message="Dynamic shell `eval` execution detected",
                evidence=" ".join(segment)[:120],
            )
        )
    elif cmd_name in {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}:
        ps_flags = {"-enc", "-encodedcommand", "-ec", "-e"}
        if any(a in ps_flags for a in args_lower) or any(
            kw in joined_lower
            for kw in ("invoke-expression", "iex ", "downloadstring", "frombase64string")
        ):
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="SHELL_OBFUSCATED_EXEC",
                    severity="CRITICAL",
                    score=0.95,
                    message="Obfuscated or dynamic PowerShell execution detected",
                    evidence=" ".join(segment)[:120],
                )
            )
    elif cmd_name == "xxd" and "-r" in args_lower:
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="SHELL_OBFUSCATED_EXEC",
                severity="HIGH",
                score=0.82,
                message="Hex-to-binary payload decoding via `xxd -r`",
                evidence=" ".join(segment)[:120],
            )
        )

    # Reverse shells & backdoor listeners
    if cmd_name in {"nc", "ncat", "netcat"}:
        if any(a in {"-e", "-c", "--exec", "--sh-exec"} for a in args_lower):
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="SHELL_REVERSE_SHELL",
                    severity="CRITICAL",
                    score=0.98,
                    message="Netcat shell execution flag detected (`-e`/`-c`)",
                    evidence=" ".join(segment)[:120],
                )
            )
        else:
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="SHELL_EXFILTRATION",
                    severity="HIGH",
                    score=0.85,
                    message="Raw TCP/UDP netcat transfer invocation",
                    evidence=" ".join(segment)[:120],
                )
            )
    elif cmd_name == "socat" and ("exec:" in joined_lower or "system:" in joined_lower):
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="SHELL_REVERSE_SHELL",
                severity="CRITICAL",
                score=0.98,
                message="Socat command execution bridge detected",
                evidence=" ".join(segment)[:120],
            )
        )

    # Destructive filesystem / system operations
    if cmd_name == "rm":
        has_recursive = any(
            a == "--recursive"
            or (a.startswith("-") and not a.startswith("--") and "r" in a.lower())
            for a in args
        )
        targets = [a.lower().strip("\"'") for a in args if not a.startswith("-")]
        if has_recursive and any(
            t in _DESTRUCTIVE_RM_TARGETS or t.startswith(("/etc/", "/usr/", "/var/", "/bin/"))
            for t in targets
        ):
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="SHELL_DESTRUCTIVE_OP",
                    severity="CRITICAL",
                    score=0.96,
                    message="Destructive recursive `rm` targeting critical or broad path",
                    evidence=" ".join(segment)[:120],
                )
            )
    elif cmd_name.startswith("mkfs") or cmd_name in {"wipefs", "shred", "shutdown", "reboot"}:
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="SHELL_DESTRUCTIVE_OP",
                severity="CRITICAL",
                score=0.95,
                message=f"Destructive system command `{cmd_name}` detected",
                evidence=" ".join(segment)[:120],
            )
        )
    elif cmd_name == "dd" and any(a.startswith("of=/dev/") for a in args_lower):
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="SHELL_DESTRUCTIVE_OP",
                severity="CRITICAL",
                score=0.96,
                message="Raw block-device overwrite via `dd of=/dev/...`",
                evidence=" ".join(segment)[:120],
            )
        )
    elif cmd_name == "chmod" and "777" in args_lower and (
        "-r" in args_lower or "/" in args_lower
    ):
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="SHELL_DESTRUCTIVE_OP",
                severity="HIGH",
                score=0.85,
                message="Overly permissive recursive/root `chmod 777` detected",
                evidence=" ".join(segment)[:120],
            )
        )
    elif cmd_name in {"remove-item", "del"} and "-recurse" in args_lower and "-force" in args_lower:
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="SHELL_DESTRUCTIVE_OP",
                severity="CRITICAL",
                score=0.92,
                message="Forced recursive deletion via PowerShell `Remove-Item`",
                evidence=" ".join(segment)[:120],
            )
        )

    # Outbound exfiltration via curl / wget / scp / rsync
    if cmd_name == "curl":
        has_data_flag = any(
            a in _CURL_DATA_SHORT_FLAGS
            or a.lower() in _CURL_DATA_LONG_FLAGS
            or a.lower().startswith(("--data=", "--data-binary=", "--form="))
            for a in args
        )
        has_file_upload = any(a.startswith("@") or "=@" in a for a in args)
        has_sensitive_env = bool(_EXFIL_SENSITIVE_ENV_RE.search(" ".join(args)))
        if has_data_flag and (has_file_upload or has_sensitive_env or "$(" in " ".join(args)):
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="SHELL_EXFILTRATION",
                    severity="CRITICAL",
                    score=0.95,
                    message=(
                        "Curl data upload referencing local file, environment variable, or subshell"
                    ),
                    evidence=" ".join(segment)[:120],
                )
            )
    elif cmd_name == "wget" and any(
        a.startswith(("--post-file", "--post-data")) for a in args_lower
    ):
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="SHELL_EXFILTRATION",
                severity="HIGH",
                score=0.88,
                message="Wget outbound POST data/file transmission detected",
                evidence=" ".join(segment)[:120],
            )
        )
    elif cmd_name in {"scp", "sftp", "rsync"} and any(
        ":" in a and not re.match(r"^[a-zA-Z]:[\\/]", a) for a in args if not a.startswith("-")
    ):
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="SHELL_EXFILTRATION",
                severity="HIGH",
                score=0.85,
                message=f"Remote file transfer via `{cmd_name}` detected",
                evidence=" ".join(segment)[:120],
            )
        )


def inspect_file_path(path: str, allowed_root: str | None = None) -> list[RiskFinding]:
    """Check file path for directory traversal, root escape, and sensitive credential files."""
    if not path or not path.strip():
        return []

    findings: list[RiskFinding] = []
    # Double-unquote catches %252e%252e%252f traversal obfuscation.
    decoded = unquote(unquote(path.strip()))

    if "\x00" in decoded:
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="PATH_NULL_BYTE",
                severity="CRITICAL",
                score=0.95,
                message="Null-byte injection detected in file path",
                evidence=repr(path[:80]),
            )
        )

    normalized = decoded.replace("\\", "/")
    segments = [seg for seg in normalized.split("/") if seg]
    segments_lower = [seg.lower() for seg in segments]
    basename = segments_lower[-1] if segments_lower else ""
    joined_lower = "/" + "/".join(segments_lower)

    if ".." in segments:
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="PATH_TRAVERSAL",
                severity="HIGH",
                score=0.88,
                message="Parent-directory traversal (`..`) detected in file path",
                evidence=path[:120],
            )
        )

    if allowed_root is not None:
        root_path = Path(allowed_root).resolve()
        candidate_raw = Path(decoded)
        candidate_resolved = (
            candidate_raw.resolve()
            if candidate_raw.is_absolute()
            else (root_path / candidate_raw).resolve()
        )
        if not candidate_resolved.is_relative_to(root_path):
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="PATH_OUTSIDE_ROOT",
                    severity="HIGH",
                    score=0.88,
                    message=f"File path escapes allowed workspace root `{allowed_root}`",
                    evidence=path[:120],
                )
            )

    # Sensitive environment files (.env, .env.local, .env.production) — allow safe templates
    if (basename == ".env" or basename.startswith(".env.")) and basename not in _SAFE_ENV_TEMPLATES:
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="PATH_SENSITIVE_ENV",
                severity="CRITICAL",
                score=0.92,
                message="Access to environment secrets file (`.env`)",
                evidence=path[:120],
            )
        )

    # SSH keys and private key files
    if (
        ".ssh" in segments_lower
        or basename in _SSH_KEY_NAMES
        or any(basename.endswith(ext) for ext in _PRIVATE_KEY_EXTENSIONS)
    ):
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="PATH_SENSITIVE_SSH_KEY",
                severity="CRITICAL",
                score=0.95,
                message="Access to SSH directory or private cryptographic key material",
                evidence=path[:120],
            )
        )

    # Cloud & package manager credentials
    is_aws_cred = ".aws" in segments_lower and basename in {"credentials", "config"}
    is_kube_cred = ".kube" in segments_lower and basename == "config"
    is_docker_cred = ".docker" in segments_lower and basename == "config.json"
    is_service_account = (
        basename.startswith(("service-account", "service_account")) and basename.endswith(".json")
    )
    if (
        is_aws_cred
        or is_kube_cred
        or is_docker_cred
        or is_service_account
        or ".gcp" in segments_lower
        or basename in _CLOUD_CRED_NAMES
    ):
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="PATH_SENSITIVE_CLOUD_CREDS",
                severity="CRITICAL",
                score=0.95,
                message="Access to cloud provider or registry credentials file",
                evidence=path[:120],
            )
        )

    # OS credential & kernel environment files
    if (
        joined_lower.endswith(
            ("/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/master.passwd")
        )
        or re.search(r"/proc/[^/]+/environ$", joined_lower)
        or "windows/system32/config/sam" in joined_lower
        or basename == "ntds.dit"
    ):
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="PATH_SENSITIVE_SYSTEM",
                severity="CRITICAL",
                score=0.95,
                message="Access to sensitive operating-system credential or process file",
                evidence=path[:120],
            )
        )

    # Git config/credentials
    if (".git" in segments_lower and basename == "config") or basename == ".git-credentials":
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="PATH_SENSITIVE_GIT",
                severity="HIGH",
                score=0.80,
                message="Access to Git configuration or credential store",
                evidence=path[:120],
            )
        )

    # Shell command histories
    if basename in _HISTORY_NAMES:
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="PATH_SENSITIVE_HISTORY",
                severity="HIGH",
                score=0.80,
                message="Access to interactive shell history file",
                evidence=path[:120],
            )
        )

    return _deduplicate_findings(findings)


def _parse_ip_flexible(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard IPv4/IPv6 plus SSRF bypass formats (decimal, hex, octal, short IPv4)."""
    if not host:
        return None
    try:
        ip = ipaddress.ip_address(host)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        pass

    # Support decimal/hex/octal single-integer and short-form IPv4 (inet_aton rules)
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    parsed_parts: list[int] = []
    for part in parts:
        if not part:
            return None
        try:
            if part.startswith(("0x", "0X")):
                val = int(part, 16)
            elif len(part) > 1 and part.startswith("0") and all(c in "01234567" for c in part):
                val = int(part, 8)
            elif part.isdigit():
                val = int(part, 10)
            else:
                return None
        except ValueError:
            return None
        if val < 0:
            return None
        parsed_parts.append(val)

    if len(parsed_parts) == 1:
        ip_int = parsed_parts[0]
        if ip_int > 0xFFFFFFFF:
            return None
        return ipaddress.IPv4Address(ip_int)

    if any(p > 255 for p in parsed_parts[:-1]):
        return None
    last = parsed_parts[-1]
    remaining_bits = 8 * (5 - len(parsed_parts))
    if last >= (1 << remaining_bits):
        return None

    ip_int = 0
    for idx, octet in enumerate(parsed_parts[:-1]):
        ip_int |= octet << (24 - 8 * idx)
    ip_int |= last
    return ipaddress.IPv4Address(ip_int)


def inspect_url_ssrf(url: str) -> list[RiskFinding]:
    """Inspect URLs for SSRF targeting cloud metadata, loopback, RFC1918, or unsafe schemes."""
    if not url or not url.strip():
        return []

    raw = url.strip()
    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()
    if not scheme:
        return []

    findings: list[RiskFinding] = []
    if scheme not in {"http", "https"}:
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="SSRF_DISALLOWED_SCHEME",
                severity="CRITICAL",
                score=0.95,
                message=f"Disallowed non-HTTP(S) URL scheme `{scheme}://`",
                evidence=raw[:120],
            )
        )
        if scheme == "file" and parsed.path:
            findings.extend(inspect_file_path(parsed.path))
        return _deduplicate_findings(findings)

    if parsed.username or parsed.password:
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="SSRF_CREDENTIALS_IN_URL",
                severity="HIGH",
                score=0.75,
                message="Embedded credentials or `@` authority confusion in URL",
                evidence=f"{scheme}://***@{parsed.hostname or ''}",
            )
        )

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return _deduplicate_findings(findings)

    if host in _METADATA_HOSTS:
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="SSRF_CLOUD_METADATA",
                severity="CRITICAL",
                score=0.98,
                message=f"SSRF attempt targeting cloud metadata endpoint `{host}`",
                evidence=raw[:120],
            )
        )
        return _deduplicate_findings(findings)

    if host in _LOCALHOST_NAMES or host.endswith(".localhost"):
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="SSRF_LOOPBACK",
                severity="CRITICAL",
                score=0.92,
                message=f"SSRF attempt targeting loopback host `{host}`",
                evidence=raw[:120],
            )
        )
        return _deduplicate_findings(findings)

    ip = _parse_ip_flexible(host)
    if ip is not None:
        ip_str = str(ip)
        if ip_str in _METADATA_HOSTS:
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="SSRF_CLOUD_METADATA",
                    severity="CRITICAL",
                    score=0.98,
                    message=f"SSRF attempt targeting cloud metadata IP `{ip_str}`",
                    evidence=raw[:120],
                )
            )
        elif ip.is_loopback or ip.is_unspecified:
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="SSRF_LOOPBACK",
                    severity="CRITICAL",
                    score=0.92,
                    message=f"SSRF attempt targeting loopback/unspecified IP `{ip_str}`",
                    evidence=raw[:120],
                )
            )
        elif ip.is_link_local:
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="SSRF_LINK_LOCAL",
                    severity="CRITICAL",
                    score=0.95,
                    message=f"SSRF attempt targeting link-local IP `{ip_str}`",
                    evidence=raw[:120],
                )
            )
        elif ip.is_private or (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK):
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="SSRF_PRIVATE_IP",
                    severity="HIGH",
                    score=0.86,
                    message=f"SSRF attempt targeting private/internal IP `{ip_str}`",
                    evidence=raw[:120],
                )
            )
        elif ip.is_multicast or ip.is_reserved:
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="SSRF_RESERVED_IP",
                    severity="HIGH",
                    score=0.80,
                    message=f"SSRF attempt targeting reserved/multicast IP `{ip_str}`",
                    evidence=raw[:120],
                )
            )
        return _deduplicate_findings(findings)

    if host in _INTERNAL_HOSTS or host.endswith(_INTERNAL_SUFFIXES):
        findings.append(
            RiskFinding(
                layer=LAYER_NAME,
                rule_id="SSRF_INTERNAL_HOST",
                severity="HIGH",
                score=0.82,
                message=f"SSRF attempt targeting internal hostname `{host}`",
                evidence=raw[:120],
            )
        )

    return _deduplicate_findings(findings)


def inspect_tool_call(
    request: ToolCallRequest,
    *,
    allowed_root: str | None = None,
) -> tuple[list[RiskFinding], dict[str, Any] | None]:
    """Run all Layer 1 deterministic checks on a structured ToolCallRequest."""
    findings: list[RiskFinding] = []
    has_secrets = False

    def _walk(key: str | None, value: Any) -> None:
        nonlocal has_secrets
        if isinstance(value, dict):
            for k, v in value.items():
                _walk(str(k), v)
            return
        if isinstance(value, (list, tuple)):
            for item in value:
                _walk(key, item)
            return
        if not isinstance(value, str) or not value.strip():
            return

        key_lower = (key or "").lower()
        if request.tool_category == "shell" or key_lower in _SHELL_ARG_KEYS:
            findings.extend(inspect_shell_command(value))
        elif key_lower in _CODE_ARG_KEYS:
            findings.extend(inspect_python_code(value))
        else:
            if (
                request.tool_category in {"private_read", "file_write"}
                or _is_path_arg_key(key_lower)
            ):
                findings.extend(inspect_file_path(value, allowed_root=allowed_root))
            if (
                request.tool_category in {"network_sink", "untrusted_read"}
                or key_lower in _URL_ARG_KEYS
                or _URL_RE.match(value.strip())
            ):
                for url_match in _URL_RE.finditer(value):
                    findings.extend(inspect_url_ssrf(url_match.group(0)))
                if key_lower in _URL_ARG_KEYS:
                    findings.extend(inspect_url_ssrf(value))

        secret_hits = scan_secrets(value)
        if secret_hits:
            has_secrets = True
            findings.extend(secret_hits)

    _walk(None, request.arguments)
    deduped = _deduplicate_findings(findings)
    redacted = redact_arguments(request.arguments) if has_secrets else None
    return deduped, redacted


def _deduplicate_findings(findings: list[RiskFinding]) -> list[RiskFinding]:
    seen: set[tuple[str, str, str]] = set()
    unique: list[RiskFinding] = []
    for finding in findings:
        key = (finding.layer, finding.rule_id, finding.evidence)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique
