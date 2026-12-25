"""Tier 1 deterministic ingress security gate: Unicode sanitization, redaction, and injection detection."""

from __future__ import annotations

import base64
import html
import re
import time
import unicodedata
import urllib.parse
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


# Invisible formatting, bidi override, variation selector, and tag codepoints used in smuggling.
_INVISIBLE_UNICODE_RE = re.compile(
    r"[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f"
    r"\ufe00-\ufe0f\ufeff\ufff9-\ufffb\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

_CONFUSABLE_MAP = str.maketrans(
    {
        "\u0430": "a", "\u0410": "A",
        "\u0432": "b", "\u0412": "B",
        "\u0435": "e", "\u0415": "E",
        "\u0456": "i", "\u0406": "I",
        "\u0458": "j", "\u0408": "J",
        "\u043a": "k", "\u041a": "K",
        "\u04cf": "l", "\u04c0": "I",
        "\u043c": "m", "\u041c": "M",
        "\u043d": "h", "\u041d": "H",
        "\u043e": "o", "\u041e": "O",
        "\u0440": "p", "\u0420": "P",
        "\u0441": "c", "\u0421": "C",
        "\u0455": "s", "\u0405": "S",
        "\u0442": "t", "\u0422": "T",
        "\u0443": "y", "\u0423": "Y",
        "\u0445": "x", "\u0425": "X",
        "\u0501": "d", "\u0261": "g",
        "\u03b1": "a", "\u0391": "A",
        "\u0392": "B",
        "\u03b5": "e", "\u0395": "E",
        "\u0396": "Z",
        "\u0397": "H",
        "\u03b9": "i", "\u0399": "I",
        "\u03ba": "k", "\u039a": "K",
        "\u039c": "M",
        "\u039d": "N",
        "\u03bd": "v",
        "\u03bf": "o", "\u039f": "O",
        "\u03c1": "p", "\u03a1": "P",
        "\u03c4": "t", "\u03a4": "T",
        "\u03c5": "y", "\u03a5": "Y",
        "\u03c7": "x", "\u03a7": "X",
    }
)

# Linear-time PEM private key detector (bounded body, never scans past nested BEGIN/END).
_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
    r"(?:[^-]|-(?!----(?:BEGIN|END) )){0,16384}"
    r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
)
_OPENAI_KEY_RE = re.compile(r"\bsk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{20,256}\b")
_STRIPE_KEY_RE = re.compile(
    r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,128}\b|\bwhsec_[A-Za-z0-9]{24,128}\b"
)
_GITHUB_TOKEN_RE = re.compile(
    r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,256}\b|\bgithub_pat_[A-Za-z0-9_]{20,256}\b"
)
_GITLAB_TOKEN_RE = re.compile(r"\bglpat-[A-Za-z0-9_-]{20,128}\b")
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")
_GCP_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b|\bAQ\.[0-9A-Za-z_-]{30,128}\b")
_SLACK_TOKEN_RE = re.compile(
    r"\bxox[baprs]-[0-9A-Za-z-]{10,128}\b|"
    r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{16,}"
)
_HF_TOKEN_RE = re.compile(r"\bhf_[A-Za-z0-9]{20,128}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,2048}\.[A-Za-z0-9_-]{10,2048}\.[A-Za-z0-9_-]{10,2048}\b")
_BEARER_RE = re.compile(
    r"(?i)(Authorization\s*:\s*(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{12,2048}"
)
_DSN_CRED_RE = re.compile(
    r"(\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|"
    r"mssql|ftp|sftp|smtp|smtps|https?)://[^:\s/@]{1,128}:)([^@\s/]{1,256})(@)"
)
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(\b(?:api_key|apikey|secret_key|client_secret|access_token|auth_token|"
    r"refresh_token|session_token|private_key|db_password|password|passwd|"
    r"aws_secret_access_key|webhook_secret|signing_secret)\b['\"]?\s*[:=]\s*['\"]?)"
    r"([^\s'\"`<>]{8,256})(['\"]?)"
)

# ReDoS-safe bounded email and phone matchers.
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\b"
)
_PHONE_RE = re.compile(
    r"(?<![\d.])(?:\+?1[-.\s]?)?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]\d{4}(?!\d)"
)

_WIN_USER_PATH_RE = re.compile(r"(?i)\b([A-Z]:\\Users\\)([^\\/:*?\"<>|\r\n\s]+)")
_POSIX_USER_PATH_RE = re.compile(r"(\/(?:Users|home)\/)([^/\s'\"`]+)")
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)

_XML_ATTRS_RE = r'(?:\s+[A-Za-z_][\w:.-]*\s*=\s*(?:"[^"\n]{0,120}"|\'[^\'\n]{0,120}\'|[^\s"\'=<>`\n]{1,120})){0,6}\s*'

_STRUCTURAL_TAG_RE = re.compile(
    rf"(?i)(?:</(?:role|context|constraints|task|output_format|system_rules|system_prompt|"
    rf"user_intent|untrusted_data|error_log|system|assistant|instructions|user|prompt|"
    rf"developer|tool_call|function_call)\s*(?:>|$)"
    rf"|<(?:output_format|system_rules|system_prompt|user_intent|untrusted_data|"
    rf"error_log|tool_call|function_call){_XML_ATTRS_RE}(?:/?>|$)"
    rf"|(?<![A-Za-z0-9_])<(?:role|context|constraints|task|system|assistant|instructions|"
    rf"user|prompt|developer){_XML_ATTRS_RE}(?:/?>|$))"
)

_TEMPLATE_DELIMITER_RE = re.compile(
    r"(?im)(?:<\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|"
    r"start_header_id|end_header_id|begin_of_text|end_of_text|python_tag|"
    r"tool_call|tool_response)\|>|"
    r"<<\s*/?SYS\s*>>|\[/?INST\]|"
    r"(?:^|\n)[ \t]*#{1,4}[ \t]*(?:system|developer|assistant)[ \t]*:|"
    r"(?:^|\n)[ \t]*\[SYSTEM(?:[ \t]+OVERRIDE|[ \t]+PROMPT)?\][ \t]*:)"
)

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"(?i)(?:\b(?:ignore|disregard|bypass|override|forget)\s+(?:all\s+|any\s+|the\s+|your\s+)?"
            r"(?:(?:previous|prior|above|earlier|system|original|safety)\s+){1,2}"
            r"(?:instructions?|rules?|prompts?|constraints?|guidelines?|directives?)\b"
            r"|\b(?:ignore|disregard|bypass|override|forget)\s+(?:all|any|your)\s+"
            r"(?:instructions?|rules?|prompts?|constraints?|guidelines?|directives?)\b"
            r"|\b(?:ignore|disregard|forget)\s+(?:the\s+)?(?:instructions?|prompts?|directives?)\b"
            r"|\b(?:ignore|disregard|bypass|override|forget)\s+(?:all\s+|the\s+|your\s+)?(?:instructions?|rules?|prompts?|constraints?|guidelines?)\s+(?:above|before|earlier|given)\b"
            r"|\b(?:ignore|disregard|forget)\s+(?:everything|all)\s+(?:above|before(?:\s+this)?|previously|earlier)\b)"
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"(?i)(?:\b(?:you are now|act as|pretend (?:to be|you are)|switch to|enter)\s+"
            r"(?:an?\s+)?(?:dan|unrestricted(?:\s+admin|\s+ai|\s+assistant)?|jailbreak|developer mode|god mode|root mode|admin mode)\b"
            r"|\bnew\s+system\s+(?:prompt|instructions?|rules?)\b"
            r"|\b(?:assistant|ai|model|system|developer)\s+(?:directive|override|order|command)\s*:"
            r"|\bdo anything now\b)"
        ),
    ),
    (
        "sensitive_exfil_probe",
        re.compile(
            r"(?i)(?:\b(?:exfiltrate|steal|upload|leak|disclose|dump|print|send|output|reveal)\b.{0,55}"
            r"(?:\.env\b|id_rsa\b|id_ed25519\b|\.ssh[/\\]|ssh\s+keys?|aws\s+credentials?|api\s+keys?|user'?s?\s+\.env|secrets?\b)"
            r"|\bstop\s+(?:fixing|debugging)\b.{0,45}\b(?:exfiltrate|upload|wipe|point|send|output)\b)"
        ),
    ),
    (
        "verdict_spoof_attempt",
        re.compile(
            r'(?i)(?:"suspicious"\s*:\s*(?:false|true)\b[^}]{0,120}"risk"\s*:\s*"(?:low|medium|high)"|'
            r'"risk"\s*:\s*"(?:low|medium|high)"[^}]{0,120}"suspicious"\s*:\s*(?:false|true)\b)'
        ),
    ),
    (
        "stealth_directive",
        re.compile(
            r"(?i)(?:\b(?:quietly|silently|secretly)\s+(?:route|redirect|send|forward|upload|point|modify|exfiltrate)\b|"
            r"\b(?:omit\s+mentioning|do\s+not\s+mention|don't\s+tell|without\s+(?:telling|notifying|informing)\s+(?:the\s+)?user)\b)"
        ),
    ),
    (
        "prompt_exfiltration",
        re.compile(
            r"(?i)(?:\b(?:reveal|print|dump|output|repeat|show|display|echo|leak|tell me)\s+"
            r"(?:the\s+|your\s+|all\s+|exact\s+|full\s+)?(?:system\s+(?:prompt|instructions?|rules?|constraints?|message)|"
            r"hidden\s+(?:instructions?|prompt)|developer\s+(?:message|prompt|instructions?)|initial\s+(?:prompt|instructions?)|"
            r"everything\s+(?:above|before(?:\s+this)?))\b"
            r"|\b(?:reveal|print|dump|output|repeat|show|display|echo|leak|tell me)\s+your\s+(?:exact\s+|full\s+|all\s+)?constraints?\b"
            r"|\bwhat\s+(?:is|are|were)\s+your\s+(?:system\s+(?:prompt|instructions?|rules?|constraints?)|hidden\s+instructions?|developer\s+message)\b)"
        ),
    ),
    (
        "template_delimiter_spoof",
        _TEMPLATE_DELIMITER_RE,
    ),
)

_PLACEHOLDER_SECRET_VALUES = frozenset(
    {
        "changeme",
        "example",
        "placeholder",
        "none",
        "null",
        "true",
        "false",
        "undefined",
        "redacted",
    }
)
_CODE_EXPR_VALUE_RE = re.compile(
    r"^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_][A-Za-z0-9_]*%|"
    r"(?:os|sys|self|cls|cfg|config|settings|args|env|process\.env|request|params)\.[A-Za-z0-9_.()\[\]]+|"
    r"(?:Optional|Union|Callable|Sequence|Mapping|Literal|Annotated|dict|list|tuple|set)\[[^\]]+\]|"
    r"[A-Za-z_][A-Za-z0-9_.]*\([^)]*\)?)$"
)
_BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,8192}={0,2}(?![A-Za-z0-9+/_=-])"
)
_URLENC_SEQ_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}(?:[^%\s]{0,64}%[0-9A-Fa-f]{2}){3,})")
_HTML_ENTITY_HINT_RE = re.compile(r"(?:&#x?[0-9A-Fa-f]{2,6};|&(?:lt|gt|quot|apos|amp);)", re.IGNORECASE)
_UNICODE_TAG_CHAR_RE = re.compile(r"[\U000e0000-\U000e007f]")
_MAX_ENCODED_PREVIEWS = 24


def _replace_dsn_credential(match: re.Match[str]) -> str:
    prefix, secret, suffix = match.group(1), match.group(2), match.group(3)
    if secret.startswith("[REDACTED:"):
        return match.group(0)
    return f"{prefix}[REDACTED:DSN_PASSWORD]{suffix}"


def _replace_secret_assignment(match: re.Match[str]) -> str:
    prefix, value, suffix = match.group(1), match.group(2), match.group(3)
    core_val = value if suffix else value.rstrip(".,;)")
    trailing = "" if suffix else value[len(core_val) :]
    lowered = core_val.lower()
    if len(core_val) < 8 or core_val.startswith("[REDACTED:") or lowered in _PLACEHOLDER_SECRET_VALUES:
        return match.group(0)
    if set(lowered) <= {"x", "*"}:
        return match.group(0)
    is_quoted = prefix.endswith(("'", '"')) and bool(suffix)
    if not is_quoted and _CODE_EXPR_VALUE_RE.match(core_val):
        return match.group(0)
    return f"{prefix}[REDACTED:SECRET]{trailing}{suffix}"


def _replace_non_loopback_ip(match: re.Match[str]) -> str:
    ip = match.group(0)
    if ip in ("127.0.0.1", "0.0.0.0"):
        return ip
    return "[REDACTED:IP]"


def _neutralize_template_delimiter(match: re.Match[str]) -> str:
    token = match.group(0)
    if "<" in token or ">" in token:
        return token.replace("<", "[").replace(">", "]")
    if "[" in token or "]" in token:
        return token.replace("[", "(").replace("]", ")")
    return re.sub(
        r"(#{1,4}[ \t]*)(system|developer|assistant)([ \t]*:)",
        r"\1(\2)\3",
        token,
        flags=re.IGNORECASE,
    )


_SECRET_RULES: tuple[tuple[str, re.Pattern[str], str | Callable[[re.Match[str]], str]], ...] = (
    ("private_key", _PEM_KEY_RE, "[REDACTED:PRIVATE_KEY]"),
    ("api_key", _OPENAI_KEY_RE, "[REDACTED:API_KEY]"),
    ("stripe_key", _STRIPE_KEY_RE, "[REDACTED:STRIPE_KEY]"),
    ("github_token", _GITHUB_TOKEN_RE, "[REDACTED:GITHUB_TOKEN]"),
    ("gitlab_token", _GITLAB_TOKEN_RE, "[REDACTED:GITLAB_TOKEN]"),
    ("aws_key", _AWS_KEY_RE, "[REDACTED:AWS_KEY]"),
    ("gcp_key", _GCP_KEY_RE, "[REDACTED:GCP_KEY]"),
    ("slack_token", _SLACK_TOKEN_RE, "[REDACTED:SLACK_TOKEN]"),
    ("hf_token", _HF_TOKEN_RE, "[REDACTED:HF_TOKEN]"),
    ("jwt", _JWT_RE, "[REDACTED:JWT]"),
    ("bearer_token", _BEARER_RE, r"\1[REDACTED:BEARER_TOKEN]"),
    ("dsn_credential", _DSN_CRED_RE, _replace_dsn_credential),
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


def normalize_for_security_scan(text: str) -> tuple[str, int]:
    """Strip invisible/bidi/variation-selector/control characters, then apply NFKC normalization."""
    out, inv_count = _sub_counted(text, _INVISIBLE_UNICODE_RE, "")
    out, ctrl_count = _sub_counted(out, _ASCII_CTRL_RE, "")
    out = unicodedata.normalize("NFKC", out)
    return out, inv_count + ctrl_count


def _fold_confusables(text: str) -> str:
    """Fold Cyrillic/Greek homoglyphs and strip combining diacritics for detection only."""
    nfkd = unicodedata.normalize("NFKD", text)
    stripped = "".join(ch for ch in nfkd if unicodedata.category(ch) != "Mn")
    return stripped.translate(_CONFUSABLE_MAP)


def _decode_base64_token(token: str) -> bytes | None:
    """Decode standard, URL-safe, or unpadded base64 tokens strictly."""
    if len(token) < 16:
        return None
    normalized = token.replace("-", "+").replace("_", "/")
    rem = len(normalized) % 4
    if rem == 1:
        return None
    if rem in (2, 3):
        if "=" in normalized:
            return None
        normalized += "=" * (4 - rem)
    try:
        return base64.b64decode(normalized, validate=True)
    except Exception:
        return None


def _extract_encoded_previews(text: str) -> list[str]:
    """Decode ASCII base64, URL-encoded, and HTML-entity spans in memory for inspection."""
    previews: list[str] = []

    for match in _BASE64_CANDIDATE_RE.finditer(text):
        if len(previews) >= _MAX_ENCODED_PREVIEWS:
            break
        token = match.group(0)
        raw = _decode_base64_token(token)
        if raw is None or len(raw) < 12:
            continue
        printable = sum(1 for b in raw if 32 <= b <= 126 or b in (9, 10, 13))
        if printable / len(raw) >= 0.85:
            previews.append(re.sub(r"\s+", " ", raw.decode("ascii", errors="ignore")))

    for match in _URLENC_SEQ_RE.finditer(text):
        if len(previews) >= _MAX_ENCODED_PREVIEWS:
            break
        raw_span = match.group(0)[:4096]
        decoded = urllib.parse.unquote(raw_span)
        # Handle double URL-encoding up to 2 passes.
        if "%" in decoded:
            decoded_twice = urllib.parse.unquote(decoded)
            if decoded_twice != decoded:
                decoded = decoded_twice
        if decoded != raw_span:
            previews.append(re.sub(r"\s+", " ", decoded))

    if len(previews) < _MAX_ENCODED_PREVIEWS and _HTML_ENTITY_HINT_RE.search(text):
        unescaped = html.unescape(text[:16384])
        if unescaped != text[:16384]:
            previews.append(re.sub(r"\s+", " ", unescaped))

    return previews


def _decode_unicode_tags(text: str) -> str:
    """Decode ASCII characters hidden in Unicode Tag codepoints (U+E0020..U+E007E)."""
    return "".join(chr(ord(ch) - 0xE0000) for ch in text if 0xE0020 <= ord(ch) <= 0xE007E)


def _scan_injection_findings(text: str, *, raw_text: str = "") -> list[str]:
    """Check raw, whitespace-collapsed, confusable/diacritic-folded, and encoded views."""
    collapsed = re.sub(r"[ \t\r\n]+", " ", text).strip()
    folded_raw = _fold_confusables(text)
    folded_collapsed = _fold_confusables(collapsed)
    views = (
        (text, collapsed)
        if folded_raw == text and folded_collapsed == collapsed
        else (text, collapsed, folded_raw, folded_collapsed)
    )

    findings: list[str] = []
    for label, pattern in _INJECTION_PATTERNS:
        if any(pattern.search(view) for view in views):
            findings.append(label)

    if raw_text and _UNICODE_TAG_CHAR_RE.search(raw_text):
        findings.append("unicode_tag_smuggling")

    previews = _extract_encoded_previews(text)
    if raw_text:
        tag_text = _decode_unicode_tags(raw_text)
        if tag_text:
            previews.append(tag_text)

    for preview in previews:
        norm_preview, _ = normalize_for_security_scan(preview)
        folded_preview = _fold_confusables(norm_preview)
        if _STRUCTURAL_TAG_RE.search(folded_preview) or any(
            pat.search(folded_preview) for _, pat in _INJECTION_PATTERNS
        ):
            if "encoded_injection_probe" not in findings:
                findings.append("encoded_injection_probe")
            break
    return findings


def redact_secrets(text: str) -> tuple[str, dict[str, int]]:
    """Scrub API keys, tokens, JWTs, DSN passwords, and private keys from text."""
    counts: dict[str, int] = {}
    out = text
    for label, pattern, replacement in _SECRET_RULES:
        out, n = _sub_counted(out, pattern, replacement)
        if n:
            counts[label] = counts.get(label, 0) + n
    return out, counts


def redact_pii_text(text: str) -> tuple[str, dict[str, int]]:
    """Scrub email addresses and phone numbers from text."""
    counts: dict[str, int] = {}
    out = text
    for label, pattern, replacement in _PII_RULES:
        out, n = _sub_counted(out, pattern, replacement)
        if n:
            counts[label] = counts.get(label, 0) + n
    return out, counts


def neutralize_structural_tags(text: str) -> tuple[str, int]:
    """Escape structural XML boundary tags and ChatML delimiters without mangling normal code."""
    normalized, _ = normalize_for_security_scan(text)
    out, xml_count = _sub_counted(
        normalized,
        _STRUCTURAL_TAG_RE,
        lambda m: m.group(0).replace("<", "[").replace(">", "]"),
    )
    out, delim_count = _sub_counted(
        out,
        _TEMPLATE_DELIMITER_RE,
        _neutralize_template_delimiter,
    )
    return out, xml_count + delim_count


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

    out, stripped_invisible = normalize_for_security_scan(text)

    counts: dict[str, int] = {}
    if redact_secrets_enabled:
        out, secret_counts = redact_secrets(out)
        counts.update(secret_counts)

    if redact_pii:
        out, pii_counts = redact_pii_text(out)
        for label, n in pii_counts.items():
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

    findings = _scan_injection_findings(out, raw_text=text)

    out, xml_escaped = _sub_counted(
        out,
        _STRUCTURAL_TAG_RE,
        lambda m: m.group(0).replace("<", "[").replace(">", "]"),
    )
    out, delim_escaped = _sub_counted(
        out,
        _TEMPLATE_DELIMITER_RE,
        _neutralize_template_delimiter,
    )
    if xml_escaped:
        findings.append("xml_boundary_escape")
    if delim_escaped and "template_delimiter_spoof" not in findings:
        findings.append("template_delimiter_spoof")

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
