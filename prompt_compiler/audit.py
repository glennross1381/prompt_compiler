"""Non-blocking JSONL security audit logger (counts and verdicts only, never raw secrets)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import PROJECT_ROOT


def resolve_audit_log_path(cfg: dict[str, Any]) -> Path:
    """Resolve configured audit log path, anchoring relative paths to the project root."""
    sec_cfg = cfg.get("security", {})
    raw_path = str(sec_cfg.get("audit_log_path", "logs/security_audit.jsonl")).strip()
    path = Path(raw_path or "logs/security_audit.jsonl")
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    return path


def record_security_event(
    event: str,
    payload: dict[str, Any],
    cfg: dict[str, Any],
) -> bool:
    """Append a structured JSONL audit event if audit logging is enabled."""
    sec_cfg = cfg.get("security", {})
    if not sec_cfg.get("audit_log_enabled", True):
        return False

    log_path = resolve_audit_log_path(cfg)
    entry = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "event": event,
        **payload,
    }
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=True) + "\n")
        return True
    except OSError:
        return False
