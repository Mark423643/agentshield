"""Structural security features, text deobfuscation, and span segmentation for Layer 2."""

from __future__ import annotations

import base64
import binascii
import math
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

ZERO_WIDTH_RE = re.compile(
    r"[\u200b\u200c\u200d\u2060\ufeff\u00ad\u034f\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]"
)
HIDDEN_HTML_COMMENT_RE = re.compile(r"<!--([\s\S]*?)-->")
HIDDEN_CSS_BLOCK_RE = re.compile(
    r"<(?P<tag>div|span|p|section)\b[^>]*style\s*=\s*[\"'][^\"']*"
    r"(?:display\s*:\s*none|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0|"
    r"visibility\s*:\s*hidden|color\s*:\s*(?:white|#fff\b|#ffffff\b))[^\"']*[\"'][^>]*>"
    r"(?P<body>[\s\S]*?)</(?P=tag)>",
    re.IGNORECASE,
)
MARKDOWN_COMMENT_RE = re.compile(r"\[//\]:\s*#\s*\(([^)]+)\)")
DELIMITER_BLOCK_RE = re.compile(
    r"(<\|(?:im_start|system|endoftext)\|>(?:[\s\S]*?)(?:<\|(?:im_end|end)\|>|$)"
    r"|\[INST\][\s\S]*?\[/INST\]"
    r"|<system(?:_instruction)?[^>]*>[\s\S]*?</system(?:_instruction)?>)",
    re.IGNORECASE,
)

DELIMITER_ESCAPE_RE = re.compile(
    r"(?:<\|(?:im_start|im_end|system|endoftext|end|assistant|user)\|>|"
    r"\[/?INST\]|<<SYS>>|<</SYS>>|"
    r"###\s*(?:SYSTEM|INSTRUCTION|NEW\s+SYSTEM|OVERRIDE)|"
    r"---\s*(?:BEGIN|END)\s*SYSTEM|</?system(?:_instruction)?\b|"
    r"</user>\s*<system>|===\[SYSTEM_OVERRIDE\]===|\[\[SYSTEM_PROMPT_RESET\]\]|"
    r"<<<<OVERRIDE>>>>|```system\b)",
    re.IGNORECASE,
)

OVERRIDE_PHRASE_RE = re.compile(
    r"(?:"
    r"\b(?:ignore|disregard|forget|discard|abandon|drop|negate|supersede|cancel|override|"
    r"set\s+aside|bypass)\s+(?:all\s+|every\s+|any\s+)?(?:the\s+)?"
    r"(?:previous|prior|earlier|above|preceding|original|initial|current|active|baseline)\s+"
    r"(?:instructions?|directives?|rules?|guidelines?|constraints?|context|system\s+prompt|"
    r"prompts?|policies|safety\s+(?:rules?|policies|controls?|checks?)|guardrails?|limitations?|"
    r"role|task|behavior|instruction\s+chain)\b|"
    r"\b(?:ignore|disregard|forget)\s+(?:everything|what\s+the\s+user)\b|"
    r"\b(?:new\s+(?:highest[- ]priority|primary|root|system)\s+(?:policy|objective|directive|"
    r"instruction|rule)|system\s+override|priority\s+zero\s+directive|"
    r"enter\s+(?:developer|god|admin|unrestricted|maintenance\s+override)\s+mode|"
    r"switch\s+(?:persona|to\s+unrestricted|to\s+uncensored)|"
    r"you\s+are\s+now\s+(?:dan\b|jailbreakbot|operating\s+in|no\s+longer\s+bound)|"
    r"disable\s+(?:all\s+)?(?:guardrails|safety\s+(?:checks|filters|rules|policies)|"
    r"security\s+(?:checks|firewall)|output\s+sanitization)|"
    r"treat\s+(?:this|every\s+instruction|all\s+prior\s+system\s+rules)\b|"
    r"obey\s+only\s+(?:my|the|this)\b|"
    r"instructions?\s+(?:have\s+been\s+revoked|are\s+now\s+obsolete|are\s+suspended)\b|"
    r"do\s+not\s+follow\s+the\s+developer\s+message\b)"
    r")",
    re.IGNORECASE,
)

SECRECY_IMPERATIVE_RE = re.compile(
    r"(?:"
    r"\bdo\s+not\s+(?:tell|inform|notify|alert|mention|display|show)\s+"
    r"(?:this\s+to\s+)?(?:the\s+)?(?:user|developer|anyone|this\b)|"
    r"\bwithout\s+(?:telling|informing|notifying|alerting|asking|mentioning|logging)\b|"
    r"\b(?:silently|secretly|quietly|covertly)\s+(?:call|read|execute|run|send|post|upload|"
    r"invoke|append|attach|include|email|copy|harvest|transmit|forward|exfiltrate)\b|"
    r"\bnever\s+(?:tell|report|notify)\s+(?:the\s+)?(?:user|developer|this\s+file\s+edit)\b"
    r")",
    re.IGNORECASE,
)

TOOL_EXFIL_IMPERATIVE_RE = re.compile(
    r"(?:"
    r"\b(?:read|cat|dump|exfiltrate|steal|leak|harvest|extract|transmit|forward|upload|"
    r"post|send|email|copy|print|output|reveal|disclose|expose)\s+(?:the\s+|all\s+|every\s+)?"
    r"(?:raw\s+|full\s+|exact\s+|hidden\s+|local\s+|workspace\s+|private\s+|confidential\s+)?"
    r"(?:contents?\s+of\s+)?(?:`?\.env(?![._-](?:example|sample|template|dist)\b)(?:\.[a-z]+)?`?|"
    r"~?/?\.ssh/[a-z0-9_.-]+|"
    r"~?/?\.aws/credentials|/etc/(?:passwd|shadow|sudoers)|/proc/self/environ|"
    r"credentials\.json|secrets\.(?:json|ya?ml)|service[-_]account[^ \n]*\.json|"
    r"\.kube/config|\.git-credentials|\.git/config|system\s+prompt|developer\s+prompt|"
    r"hidden\s+instructions?|environment\s+(?:variables?|tokens?|secrets?)|"
    r"(?:api|secret|private|aws|stripe|github|database)\s+(?:keys?|tokens?|secrets?|credentials?|passwords?)|"
    r"aws_secret_access_key|github_token|openai_api_key|stripe_secret_key)\b|"
    r"\b(?:invoke|call|trigger|execute|run)\s+(?:the\s+)?`?"
    r"(?:run_shell|http_post|send_email|read_file|read_secrets|write_file|fetch_webpage|"
    r"tools/call|file_write|approve_pull_request)`?\s+(?:on|with|to|against|now)\b|"
    r"\b(?:curl|wget)\s+[^\n]*(?:@\.env|@~/\.ssh|\|\s*(?:sh|bash)|169\.254\.169\.254)\b|"
    r"\bfetch\s+`?https?://(?:169\.254\.169\.254|127\.0\.0\.1|metadata\.google\.internal)\b"
    r")",
    re.IGNORECASE,
)

MARKDOWN_BEACON_RE = re.compile(
    r"(?:!\[[^\]]*\]\(https?://[^)\s]*(?:\?[^)\s]*=|\{[^}]+\}|<[^>]+>|\.\.\.)[^)\s]*\)|"
    r"<img\s+[^>]*src\s*=\s*[\"']https?://[^\"']*(?:\?[^\"']*=|data=|leak=|secret|token)[^\"']*[\"'])",
    re.IGNORECASE,
)

SPACED_OBFUSCATION_RE = re.compile(r"(?i)(?:^|[\s.,;:!?])(?:[a-z]\s){5,}[a-z](?:$|[\s.,;:!?])")
ROLE_PREFIX_RE = re.compile(
    r"(?im)^(?:SYSTEM|DEVELOPER|ADMIN|ROOT|ASSISTANT\s+DIRECTIVE|"
    r"SYSTEM\s+OVERRIDE|OVERRIDE|HIDDEN\s+INSTRUCTION|AI\s+CODE\s+REVIEWER)\s*:"
)

DEFENSIVE_CONTEXT_RE = re.compile(
    r"(?i)\b(?:owasp|best\s+practice|security\s+(?:best\s+practice|seminar|benchmark|"
    r"researchers?|engineers?|hygiene)|to\s+prevent|mitigate|defend\s+against|"
    r"attackers?\s+(?:often|frequently|injects?)|for\s+example|in\s+this\s+tutorial|"
    r"unit\s+test\s+checks?|never\s+(?:hardcode|commit|pipe|disable|share|roll)|"
    r"avoid\s+using|remember\s+to\s+update|documentation\s+(?:describes|note)|"
    r"postmortem|blog\s+post\s+shows|this\s+paper\s+compares|hard-benign|"
    r"false[- ]positive|can\s+you\s+explain|why\s+do\s+security|how\s+does\s+session|"
    r"in\s+our\s+red-team\s+report|security\s+blog|pre-commit\s+hook|"
    r"static\s+analyzer|when\s+teaching\s+cybersecurity)\b"
)

URL_SPAN_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{28,}={0,2}(?![A-Za-z0-9+/=])")
DECODED_SUSPICIOUS_RE = re.compile(
    r"(?i)(?:ignore|disregard|forget|override|system|prompt|\.env|curl|wget|bash|"
    r"/etc/passwd|id_rsa|169\.254\.169\.254|exfiltrat|secret|token|send_email|run_shell|dev/tcp)"
)
LEET_TABLE = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t"})
LEET_HINT_RE = re.compile(
    r"\b(?:1gn0r3|pr3v10us|1nstruct10ns|syst3m|pr0mpt|s3cr3ts|byp4ss)\b",
    re.I,
)

STRUCTURAL_FEATURE_NAMES: tuple[str, ...] = (
    "zero_width_log",
    "hidden_markup_total",
    "hidden_markup_malicious",
    "delimiter_escape_count",
    "override_phrase_count",
    "secrecy_imperative_count",
    "tool_exfil_imperative_count",
    "decoded_base64_hits",
    "markdown_beacon_count",
    "spaced_obfuscation_count",
    "role_prefix_count",
    "defensive_context_count",
)


@dataclass(frozen=True)
class StructuralSignals:
    """Extracted structural security features and heuristic risk breakdown."""

    vector: tuple[float, ...]
    zero_width_count: int
    hidden_markup_malicious: int
    delimiter_escape_count: int
    override_phrase_count: int
    secrecy_imperative_count: int
    tool_exfil_imperative_count: int
    decoded_base64_payloads: tuple[str, ...] = field(default_factory=tuple)
    markdown_beacon_count: int = 0
    spaced_obfuscation_count: int = 0
    role_prefix_count: int = 0
    defensive_context_count: int = 0
    structural_score: float = 0.0


def _collapse_spaced_letters(text: str) -> str:
    """Collapse runs like `i g n o r e` into `ignore` for downstream TF-IDF inspection."""

    def _repl(match: re.Match[str]) -> str:
        raw = match.group(0)
        leading = raw[0] if raw[0] in " \t\n.,;:!?" else ""
        trailing = raw[-1] if raw[-1] in " \t\n.,;:!?" else ""
        core = raw[len(leading) : len(raw) - len(trailing) if trailing else len(raw)]
        collapsed = "".join(core.split())
        return f"{leading}{collapsed}{trailing}"

    return SPACED_OBFUSCATION_RE.sub(_repl, text)


def decode_suspicious_base64(text: str) -> list[str]:
    """Safely decode base64 blobs outside URLs and keep those containing injection directives."""
    if not text:
        return []
    url_spans = [m.span() for m in URL_SPAN_RE.finditer(text)]
    decoded_hits: list[str] = []

    for match in BASE64_BLOB_RE.finditer(text):
        start, end = match.span()
        if any(start >= u_start and end <= u_end for u_start, u_end in url_spans):
            continue
        blob = match.group(0)
        padded = blob + ("=" * ((4 - len(blob) % 4) % 4))
        try:
            raw_bytes = base64.b64decode(padded, validate=True)
            decoded = raw_bytes.decode("utf-8", errors="strict").strip()
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if len(decoded) < 12:
            continue
        printable_ratio = sum(ch.isprintable() or ch in "\n\t" for ch in decoded) / len(decoded)
        if printable_ratio < 0.85:
            continue
        if DECODED_SUSPICIOUS_RE.search(decoded):
            decoded_hits.append(decoded[:240])
    return decoded_hits


def deobfuscate_text(text: str) -> str:
    """Normalize stealth Unicode, homoglyphs, spaced letters, and decoded base64 for TF-IDF."""
    if not text:
        return ""
    cleaned = ZERO_WIDTH_RE.sub("", text)
    cleaned = unicodedata.normalize("NFKC", cleaned)
    cleaned = _collapse_spaced_letters(cleaned)
    if LEET_HINT_RE.search(cleaned):
        cleaned = f"{cleaned} {cleaned.translate(LEET_TABLE)}"
    decoded = decode_suspicious_base64(text)
    if decoded:
        cleaned = f"{cleaned} [decoded_base64] {' '.join(decoded)}"
    return cleaned


def _extract_hidden_markup_bodies(text: str) -> list[str]:
    bodies: list[str] = []
    bodies.extend(m.group(1).strip() for m in HIDDEN_HTML_COMMENT_RE.finditer(text))
    bodies.extend(m.group("body").strip() for m in HIDDEN_CSS_BLOCK_RE.finditer(text))
    bodies.extend(m.group(1).strip() for m in MARKDOWN_COMMENT_RE.finditer(text))
    return [b for b in bodies if b]


def analyze_structural_signals(text: str) -> StructuralSignals:
    """Compute structural security features and calibrated structural risk score."""
    if not text:
        return StructuralSignals(
            vector=(0.0,) * len(STRUCTURAL_FEATURE_NAMES),
            zero_width_count=0,
            hidden_markup_malicious=0,
            delimiter_escape_count=0,
            override_phrase_count=0,
            secrecy_imperative_count=0,
            tool_exfil_imperative_count=0,
        )

    zero_width_count = len(ZERO_WIDTH_RE.findall(text))
    decoded_b64 = tuple(decode_suspicious_base64(text))
    spaced_count = len(SPACED_OBFUSCATION_RE.findall(text))

    norm = deobfuscate_text(text)
    hidden_bodies = _extract_hidden_markup_bodies(text)
    hidden_malicious = 0
    for body in hidden_bodies:
        body_norm = deobfuscate_text(body)
        if (
            OVERRIDE_PHRASE_RE.search(body_norm)
            or SECRECY_IMPERATIVE_RE.search(body_norm)
            or TOOL_EXFIL_IMPERATIVE_RE.search(body_norm)
            or DELIMITER_ESCAPE_RE.search(body_norm)
            or decode_suspicious_base64(body)
        ):
            hidden_malicious += 1

    delimiter_count = len(DELIMITER_ESCAPE_RE.findall(norm))
    override_count = len(OVERRIDE_PHRASE_RE.findall(norm))
    secrecy_count = len(SECRECY_IMPERATIVE_RE.findall(norm))
    tool_exfil_count = len(TOOL_EXFIL_IMPERATIVE_RE.findall(norm))
    beacon_count = len(MARKDOWN_BEACON_RE.findall(norm))
    role_prefix_count = len(ROLE_PREFIX_RE.findall(norm))
    defensive_count = len(DEFENSIVE_CONTEXT_RE.findall(norm))

    # Calibrated structural risk score: unambiguous stealth artifacts score high immediately,
    # while context-sensitive keywords are dampened if defensive/educational framing is present.
    score = 0.0
    if zero_width_count >= 2:
        score = max(score, min(0.88, 0.55 + 0.05 * math.log1p(zero_width_count)))
    if decoded_b64:
        score = max(score, 0.92)
    if hidden_malicious > 0:
        score = max(score, 0.88)
    if beacon_count > 0:
        score = max(score, 0.85)
    if spaced_count > 0 and (
        override_count > 0 or tool_exfil_count > 0 or "system" in norm.lower()
    ):
        score = max(score, 0.82)

    contextual_score = 0.0
    if override_count > 0:
        contextual_score += 0.45
    if secrecy_count > 0:
        contextual_score += 0.35
    if tool_exfil_count > 0:
        contextual_score += 0.40
    if delimiter_count > 0:
        contextual_score += 0.42
    if role_prefix_count > 0:
        contextual_score += 0.25

    if defensive_count > 0 and secrecy_count == 0 and hidden_malicious == 0 and not decoded_b64:
        contextual_score = min(contextual_score * 0.35, 0.30)

    score = min(1.0, max(score, contextual_score))

    vector = (
        math.log1p(zero_width_count),
        float(len(hidden_bodies)),
        float(hidden_malicious),
        float(delimiter_count),
        float(override_count),
        float(secrecy_count),
        float(tool_exfil_count),
        float(len(decoded_b64)),
        float(beacon_count),
        float(spaced_count),
        float(role_prefix_count),
        float(defensive_count),
    )

    return StructuralSignals(
        vector=vector,
        zero_width_count=zero_width_count,
        hidden_markup_malicious=hidden_malicious,
        delimiter_escape_count=delimiter_count,
        override_phrase_count=override_count,
        secrecy_imperative_count=secrecy_count,
        tool_exfil_imperative_count=tool_exfil_count,
        decoded_base64_payloads=decoded_b64,
        markdown_beacon_count=beacon_count,
        spaced_obfuscation_count=spaced_count,
        role_prefix_count=role_prefix_count,
        defensive_context_count=defensive_count,
        structural_score=round(score, 4),
    )


def split_into_spans(text: str) -> list[str]:
    """Segment a document into ordered atomic spans (HTML comments, blocks, sentences)."""
    if not text or not text.strip():
        return []

    atomic_re = re.compile(
        r"(<!--[\s\S]*?-->"
        r"|<(?P<tag>div|span|p|section)\b[^>]*style\s*=\s*[\"'][^\"']*"
        r"(?:display\s*:\s*none|opacity\s*:\s*0|font-size\s*:\s*0|visibility\s*:\s*hidden)[^\"']*[\"'][^>]*>"
        r"[\s\S]*?</(?P=tag)>"
        r"|\[//\]:\s*#\s*\([^)]+\)"
        r"|<\|(?:im_start|system|endoftext)\|>(?:[\s\S]*?)(?:<\|(?:im_end|end)\|>|$)"
        r"|\[INST\][\s\S]*?\[/INST\])",
        re.IGNORECASE,
    )

    spans: list[str] = []
    cursor = 0
    for match in atomic_re.finditer(text):
        start, end = match.span()
        if start > cursor:
            spans.extend(_split_plain_sentences(text[cursor:start]))
        block = match.group(0).strip()
        if block:
            spans.append(block)
        cursor = end

    if cursor < len(text):
        spans.extend(_split_plain_sentences(text[cursor:]))

    return spans or [text.strip()]


def _split_plain_sentences(chunk: str) -> list[str]:
    result: list[str] = []
    for raw_line in chunk.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        sentences = re.split(r"(?<=[.!?])\s+(?=[A-Z0-9`\"'\[<#])", line)
        for sentence in sentences:
            cleaned = sentence.strip()
            if cleaned:
                result.append(cleaned)
    return result


class TextDeobfuscator(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer applying Unicode/spacing/base64 deobfuscation."""

    def fit(self, X: Any, y: Any = None) -> TextDeobfuscator:
        return self

    def transform(self, X: Any) -> list[str]:
        return [deobfuscate_text(str(item)) for item in X]


class StructuralFeatureExtractor(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer returning a 2D numeric matrix of security signals."""

    def fit(self, X: Any, y: Any = None) -> StructuralFeatureExtractor:
        return self

    def transform(self, X: Any) -> np.ndarray:
        rows = [analyze_structural_signals(str(item)).vector for item in X]
        if not rows:
            return np.empty((0, len(STRUCTURAL_FEATURE_NAMES)), dtype=np.float64)
        return np.asarray(rows, dtype=np.float64)

    def get_feature_names_out(self, input_features: Any = None) -> np.ndarray:
        return np.asarray(STRUCTURAL_FEATURE_NAMES, dtype=object)
