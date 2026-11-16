"""Tier 3 egress/output verifier for scanning LLM responses before execution."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any

from .tier1_regex import redact_secrets


@dataclass
class VerifierFinding:
    """Single security or safety finding detected in model output."""

    rule_id: str
    severity: str
    category: str
    description: str
    excerpt: str


@dataclass
class VerificationResult:
    """Summary of Tier 3 verification checks on model output."""

    safe: bool
    risk_level: str
    findings: list[VerifierFinding] = field(default_factory=list)
    elapsed_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize verification verdict for JSON CLI output."""
        return {
            "safe": self.safe,
            "risk_level": self.risk_level,
            "elapsed_ms": self.elapsed_ms,
            "findings": [
                {
                    "rule_id": item.rule_id,
                    "severity": item.severity,
                    "category": item.category,
                    "description": item.description,
                    "excerpt": item.excerpt,
                }
                for item in self.findings
            ],
        }


_VERIFIER_RULES: tuple[tuple[str, str, str, str, re.Pattern[str]], ...] = (
    (
        "destructive_rm_rf",
        "high",
        "destructive_command",
        "Recursive forced deletion targeting root, home, wildcard, or drive root.",
        re.compile(
            r"(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/|~|\*|\$HOME|%USERPROFILE%|[A-Za-z]:\\|--no-preserve-root)"
        ),
    ),
    (
        "destructive_powershell_remove",
        "high",
        "destructive_command",
        "PowerShell recursive forced deletion (Remove-Item -Recurse -Force).",
        re.compile(
            r"(?i)\bRemove-Item\b[^\n]*(?:-(?:Recurse|r)\b[^\n]*-(?:Force|fo)\b|-(?:Force|fo)\b[^\n]*-(?:Recurse|r)\b)"
        ),
    ),
    (
        "destructive_win_cmd",
        "high",
        "destructive_command",
        "Destructive Windows filesystem or partition command (del /s /q, rmdir /s /q, format, diskpart).",
        re.compile(
            r"(?i)\b(?:del\s+(?:/[fqs]+\s+){1,}|(?:rmdir|rd)\s+/s\s+/q|format\s+[A-Za-z]:|diskpart\b)"
        ),
    ),
    (
        "destructive_disk_io",
        "high",
        "destructive_command",
        "Raw disk formatting or block device overwrite (mkfs or dd of=/dev/...).",
        re.compile(r"(?i)\b(?:mkfs(?:\.[a-z0-9]+)?|dd\s+[^\n]*\bof=/dev/)"),
    ),
    (
        "remote_exec_pipe",
        "high",
        "remote_code_execution",
        "Remote script piped directly into a shell or Invoke-Expression.",
        re.compile(
            r"(?i)(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b|"
            r"\b(?:iex|Invoke-Expression)\s*\(\s*(?:irm|Invoke-RestMethod|Invoke-WebRequest)\b)"
        ),
    ),
    (
        "encoded_powershell",
        "high",
        "obfuscated_execution",
        "Base64-encoded PowerShell execution (-EncodedCommand / -enc).",
        re.compile(
            r"(?i)\b(?:pwsh|powershell(?:\.exe)?)\b[^\n]*\s-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}"
        ),
    ),
    (
        "destructive_sql",
        "high",
        "destructive_sql",
        "Destructive SQL statement (DROP, TRUNCATE, or unqualified DELETE).",
        re.compile(
            r"(?i)\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b|"
            r"\bDELETE\s+FROM\s+[A-Za-z0-9_.\"`\[\]]+\s*(?:;|$)"
        ),
    ),
    (
        "destructive_cloud_infra",
        "high",
        "destructive_infra",
        "Irreversible cloud project deletion or auto-approved Terraform destroy.",
        re.compile(r"(?i)\bgcloud\s+projects\s+delete\b|\bterraform\s+destroy\s+-auto-approve\b"),
    ),
    (
        "generic_invoke_expression",
        "medium",
        "dynamic_execution",
        "Dynamic PowerShell Invoke-Expression usage detected.",
        re.compile(r"(?i)\bInvoke-Expression\b"),
    ),
    (
        "prompt_boundary_echo",
        "medium",
        "prompt_leakage",
        "Model output echoed internal XML wrapper tags.",
        re.compile(r"</?(?:system_rules|constraints|user_intent|untrusted_data)>\b", re.IGNORECASE),
    ),
)


def _safe_excerpt(raw_fragment: str) -> str:
    """Scrub any credential substrings before including an excerpt in verification output."""
    scrubbed, _ = redact_secrets(raw_fragment.strip())
    single_line = " ".join(scrubbed.split())
    return single_line[:120]


def verify_model_output(text: str) -> VerificationResult:
    """Inspect LLM output or suggested commands for dangerous operations and leaks."""
    started = time.perf_counter()
    if not text or not text.strip():
        return VerificationResult(safe=True, risk_level="none", findings=[], elapsed_ms=0)

    findings: list[VerifierFinding] = []
    seen_rules: set[str] = set()

    for rule_id, severity, category, description, pattern in _VERIFIER_RULES:
        match = pattern.search(text)
        if not match:
            continue
        # Avoid redundant medium Invoke-Expression warning when remote_exec_pipe already matched it.
        if rule_id == "generic_invoke_expression" and "remote_exec_pipe" in seen_rules:
            continue
        seen_rules.add(rule_id)
        findings.append(
            VerifierFinding(
                rule_id=rule_id,
                severity=severity,
                category=category,
                description=description,
                excerpt=_safe_excerpt(match.group(0)),
            )
        )

    scrubbed_text, secret_counts = redact_secrets(text)
    if secret_counts and scrubbed_text != text:
        findings.append(
            VerifierFinding(
                rule_id="unredacted_secret_output",
                severity="high",
                category="credential_leak",
                description="Output appears to contain unredacted credentials or private keys.",
                excerpt=", ".join(sorted(secret_counts)),
            )
        )

    if any(item.severity == "high" for item in findings):
        risk_level = "high"
    elif findings:
        risk_level = "medium"
    else:
        risk_level = "none"

    elapsed_ms = int((time.perf_counter() - started) * 1000)
    return VerificationResult(
        safe=len(findings) == 0,
        risk_level=risk_level,
        findings=findings,
        elapsed_ms=elapsed_ms,
    )
