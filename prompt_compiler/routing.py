"""Target-specific routing modes and hardcoded negative constraints."""

from __future__ import annotations

from typing import Any


def available_modes(cfg: dict[str, Any]) -> list[str]:
    """Return configured routing mode keys."""
    return list(cfg.get("modes", {}).keys())


def resolve_mode(cfg: dict[str, Any], mode: str | None) -> tuple[str, dict[str, Any]]:
    """Resolve requested or default routing mode configuration."""
    modes = cfg.get("modes", {})
    chosen = (mode or cfg.get("default_mode") or "antigravity").strip().lower()
    if chosen not in modes:
        valid = ", ".join(sorted(modes)) or "(none)"
        raise ValueError(f"Unknown mode '{chosen}'. Available modes: {valid}")
    return chosen, modes[chosen]


def build_constraints(cfg: dict[str, Any], mode_cfg: dict[str, Any]) -> list[str]:
    """Combine hardcoded global negative constraints with mode-specific rules."""
    merged: list[str] = []
    seen: set[str] = set()
    for item in list(cfg.get("negative_constraints", [])) + list(
        mode_cfg.get("extra_constraints", [])
    ):
        clean = str(item).strip()
        if clean and clean not in seen:
            seen.add(clean)
            merged.append(clean)
    return merged
