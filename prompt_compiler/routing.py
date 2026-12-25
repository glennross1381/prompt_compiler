"""Target-specific routing modes and hardcoded negative constraints."""

from __future__ import annotations

from typing import Any


def available_modes(cfg: dict[str, Any]) -> list[str]:
    """Return configured routing mode keys."""
    modes = cfg.get("modes")
    if not isinstance(modes, dict):
        return []
    return list(modes.keys())


def resolve_mode(cfg: dict[str, Any], mode: str | None) -> tuple[str, dict[str, Any]]:
    """Resolve requested or default routing mode configuration."""
    modes = cfg.get("modes")
    if not isinstance(modes, dict) or not modes:
        raise ValueError("No routing modes configured.")
    req_mode = mode.strip() if isinstance(mode, str) else ""
    default_mode = str(cfg.get("default_mode") or "antigravity").strip()
    chosen = (req_mode or default_mode).lower()
    if chosen not in modes or not isinstance(modes[chosen], dict):
        valid = ", ".join(sorted(modes)) or "(none)"
        raise ValueError(f"Unknown mode '{chosen}'. Available modes: {valid}")
    return chosen, modes[chosen]


def build_constraints(cfg: dict[str, Any], mode_cfg: dict[str, Any]) -> list[str]:
    """Combine hardcoded global negative constraints with mode-specific rules."""
    global_items = cfg.get("negative_constraints")
    extra_items = mode_cfg.get("extra_constraints") if isinstance(mode_cfg, dict) else []
    combined: list[Any] = []
    if isinstance(global_items, list):
        combined.extend(global_items)
    if isinstance(extra_items, list):
        combined.extend(extra_items)

    merged: list[str] = []
    seen: set[str] = set()
    for item in combined:
        clean = str(item).strip()
        if clean and clean not in seen:
            seen.add(clean)
            merged.append(clean)
    return merged
