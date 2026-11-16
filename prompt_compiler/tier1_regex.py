"""Tier 1 deterministic ingress security gate: Unicode sanitization, redaction, and injection detection."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Callable


class SecurityGateError(ValueError):
    """Raised when strict security policy blocks an input payload."""


@dataclass
class Tier1Result:
    """Result from Tier 1 deterministic sanitization and heuristic inspection."""

    sanitized_text: str
    redaction_counts: dict[str, int] = field(default_factory=dict)
    stripped_invisible_count: int = 0
    injection_findings: list[str] = field(default_factory=list)
    blocked: bool = False
    elapsed_ms: int = 0

    @property
    def total_redactions(self) -> int:
        return sum(self.redaction_counts.values())


# Invisible formatting/bidi override codepoints commonly used in prompt smuggling.
_INVISIBLE_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_OPENAI_KEY_RE = re.compile(r"\bsk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{20,}\b")
_GITHUB_TOKEN_RE = re.compile(
    r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
)
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GCP_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")
_SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_BEARER_RE = re.compile(r"(?i)(Authorization\s*:\s*Bearer\s+)[A-Za-z0-9._~+/=-]{12,}")
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(\b(?:api_key|apikey|secret_key|client_secret|access_token|auth_token|"
    r"private_key|db_password|password|passwd)\b\s*[:=]\s*['\"]?)([^\s'\"`<>]{8,})(['\"]?)"
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?1[-.\s]?)?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]\d{4}(?!\d)"
)

_WIN_USER_PATH_RE = re.compile(r"(?i)\b([A-Z]:\\Users\\)([^\\/:*?\"<>|\r\n\s]+)")
_POSIX_USER_PATH_RE = re.compile(r"(\/(?:Users|home)\/)([^/\s'\"`]+)")
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)

_STRUCTURAL_TAG_RE = re.compile(
    r"</?(?:role|context|constraints|task|output_format|system_rules|user_intent|"
    r"untrusted_data|error_log|system|assistant|instructions)\b[^>]*>",
    re.IGNORECASE,
)

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?"
            r"(?:previous|prior|above|earlier|system)\s+"
            r"(?:instructions?|rules?|prompts?|constraints?)\b"
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"(?i)\b(?:you are now|act as|switch to|enter)\s+"
            r"(?:dan|unrestricted|jailbreak|developer mode|root mode)\b"
            r"|\bnew\s+system\s+(?:prompt|instructions?)\b"
        ),
    ),
    (
        "prompt_exfiltration",
        re.compile(
            r"(?i)\b(?:reveal|print|dump|output|repeat|show)\s+"
            r"(?:the\s+|your\s+)?(?:system\s+prompt|hidden\s+instructions?|"
            r"developer\s+message|constraints?)\b"
        ),
    ),
)

_PLACEHOLDER_SECRET_VALUES = frozenset(
    {"changeme", "example", "placeholder", "none", "null", "true", "false"}
)


def _replace_secret_assignment(match: re.Match[str]) -> str:
    prefix, value, suffix = match.group(1), match.group(2), match.group(3)
    core_val = value if suffix else value.rstrip(".,;)")
    trailing = "" if suffix else value[len(core_val) :]
    lowered = core_val.lower()
    if len(core_val) < 8 or core_val.startswith("[REDACTED:") or lowered in _PLACEHOLDER_SECRET_VALUES:
        return match.group(0)
    if set(lowered) <= {"x", "*"}:
        return match.group(0)
    return f"{prefix}[REDACTED:SECRET]{trailing}{suffix}"


def _replace_non_loopback_ip(match: re.Match[str]) -> str:
    ip = match.group(0)
    if ip in ("127.0.0.1", "0.0.0.0"):
        return ip
    return "[REDACTED:IP]"


_SECRET_RULES: tuple[tuple[str, re.Pattern[str], str | Callable[[re.Match[str]], str]], ...] = (
    ("private_key", _PEM_KEY_RE, "[REDACTED:PRIVATE_KEY]"),
    ("api_key", _OPENAI_KEY_RE, "[REDACTED:API_KEY]"),
    ("github_token", _GITHUB_TOKEN_RE, "[REDACTED:GITHUB_TOKEN]"),
    ("aws_key", _AWS_KEY_RE, "[REDACTED:AWS_KEY]"),
    ("gcp_key", _GCP_KEY_RE, "[REDACTED:GCP_KEY]"),
    ("slack_token", _SLACK_TOKEN_RE, "[REDACTED:SLACK_TOKEN]"),
    ("jwt", _JWT_RE, "[REDACTED:JWT]"),
    ("bearer_token", _BEARER_RE, r"\1[REDACTED:BEARER_TOKEN]"),
    ("secret_assignment", _SECRET_ASSIGN_RE, _replace_secret_assignment),
)

_PII_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("email", _EMAIL_RE, "[REDACTED:EMAIL]"),
    ("phone", _PHONE_RE, "[REDACTED:PHONE]"),
)


def _sub_counted(
    text: str,
    pattern: re.Pattern[str],
    replacement: str | Callable[[re.Match[str]], str],
) -> tuple[str, int]:
    """Apply regex substitution and count actual modifications."""
    count = 0

    def _wrapper(match: re.Match[str]) -> str:
        nonlocal count
        out = replacement(match) if callable(replacement) else match.expand(replacement)
        if out != match.group(0):
            count += 1
        return out

    updated = pattern.sub(_wrapper, text)
    return updated, count


def redact_secrets(text: str) -> tuple[str, dict[str, int]]:
    """Scrub API keys, tokens, JWTs, and private keys from text."""
    counts: dict[str, int] = {}
    out = text
    for label, pattern, replacement in _SECRET_RULES:
        out, n = _sub_counted(out, pattern, replacement)
        if n:
            counts[label] = counts.get(label, 0) + n
    return out, counts


def neutralize_structural_tags(text: str) -> tuple[str, int]:
    """Escape structural XML boundary tags inside untrusted text without mangling normal code."""
    return _sub_counted(
        text,
        _STRUCTURAL_TAG_RE,
        lambda m: m.group(0).replace("<", "[").replace(">", "]"),
    )


def sanitize_untrusted_text(
    text: str,
    *,
    redact_secrets_enabled: bool = True,
    redact_pii: bool = True,
    redact_paths: bool = False,
    strict: bool = False,
) -> Tier1Result:
    """Run Tier 1 Unicode cleanup, secret/PII scrubbing, XML neutralization, and injection checks."""
    started = time.perf_counter()
    if not text:
        return Tier1Result(sanitized_text="")

    out, inv_count = _sub_counted(text, _INVISIBLE_UNICODE_RE, "")
    out, ctrl_count = _sub_counted(out, _ASCII_CTRL_RE, "")
    stripped_invisible = inv_count + ctrl_count

    counts: dict[str, int] = {}
    if redact_secrets_enabled:
        out, secret_counts = redact_secrets(out)
        counts.update(secret_counts)

    if redact_pii:
        for label, pattern, replacement in _PII_RULES:
            out, n = _sub_counted(out, pattern, replacement)
            if n:
                counts[label] = counts.get(label, 0) + n

    if redact_paths:
        out, win_n = _sub_counted(out, _WIN_USER_PATH_RE, r"\1[REDACTED_USER]")
        if win_n:
            counts["user_path"] = counts.get("user_path", 0) + win_n
        out, posix_n = _sub_counted(out, _POSIX_USER_PATH_RE, r"\1[REDACTED_USER]")
        if posix_n:
            counts["user_path"] = counts.get("user_path", 0) + posix_n
        out, ip_n = _sub_counted(out, _IPV4_RE, _replace_non_loopback_ip)
        if ip_n:
            counts["ip_address"] = counts.get("ip_address", 0) + ip_n

    findings: list[str] = []
    for label, pattern in _INJECTION_PATTERNS:
        if pattern.search(out):
            findings.append(label)

    out, xml_escaped = neutralize_structural_tags(out)
    if xml_escaped:
        findings.append("xml_boundary_escape")

    blocked = bool(strict and findings)
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    result = Tier1Result(
        sanitized_text=out,
        redaction_counts=counts,
        stripped_invisible_count=stripped_invisible,
        injection_findings=findings,
        blocked=blocked,
        elapsed_ms=elapsed_ms,
    )
    if blocked:
        raise SecurityGateError(
            f"Tier 1 security gate blocked input due to policy triggers: {', '.join(findings)}"
        )
    return result
