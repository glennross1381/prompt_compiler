"""Configuration loading, validation, and local override merging."""

from __future__ import annotations

import copy
import json
import os
import sys
from pathlib import Path
from typing import Any

PACKAGE_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_ROOT.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config.json"
LOCAL_OVERRIDE_PATH = PROJECT_ROOT / "config.local.json"

VALID_BACKENDS = ("auto", "lmstudio", "ollama", "lan", "deterministic")
OFFLINE_BACKEND_ALIASES = ("deterministic", "none", "offline", "fast")
ALL_BACKEND_CHOICES = frozenset(VALID_BACKENDS + OFFLINE_BACKEND_ALIASES)

_ALLOWED_INJECTION_POLICIES = frozenset({"warn", "block"})


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge override keys into a copy of base."""
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def _resolve_primary_config_path(config_path: Path | None = None) -> tuple[Path, bool]:
    """Resolve the active base config path and whether PROMPT_COMPILER_CONFIG set it."""
    if config_path is not None:
        return Path(config_path), False
    env_cfg = os.environ.get("PROMPT_COMPILER_CONFIG", "").strip()
    if env_cfg:
        return Path(env_cfg), True
    return DEFAULT_CONFIG_PATH, False


def _coerce_float(
    mapping: dict[str, Any],
    key: str,
    default: float,
    *,
    min_val: float | None = None,
    max_val: float | None = None,
    warnings: list[str] | None = None,
) -> float:
    raw = mapping.get(key, default)
    if isinstance(raw, bool):
        if warnings is not None:
            warnings.append(f"Invalid boolean for '{key}'; using default {default}.")
        mapping[key] = default
        return default
    try:
        val = float(raw)
    except (TypeError, ValueError):
        if warnings is not None:
            warnings.append(f"Invalid numeric value for '{key}'; using default {default}.")
        mapping[key] = default
        return default
    if (min_val is not None and val < min_val) or (max_val is not None and val > max_val):
        if warnings is not None:
            warnings.append(f"Out-of-range value for '{key}' ({val}); using default {default}.")
        mapping[key] = default
        return default
    mapping[key] = val
    return val


def _coerce_int(
    mapping: dict[str, Any],
    key: str,
    default: int,
    *,
    min_val: int | None = None,
    max_val: int | None = None,
    warnings: list[str] | None = None,
) -> int:
    raw = mapping.get(key, default)
    if isinstance(raw, bool):
        if warnings is not None:
            warnings.append(f"Invalid boolean for '{key}'; using default {default}.")
        mapping[key] = default
        return default
    try:
        val = int(raw)
    except (TypeError, ValueError):
        if warnings is not None:
            warnings.append(f"Invalid integer value for '{key}'; using default {default}.")
        mapping[key] = default
        return default
    if (min_val is not None and val < min_val) or (max_val is not None and val > max_val):
        if warnings is not None:
            warnings.append(f"Out-of-range value for '{key}' ({val}); using default {default}.")
        mapping[key] = default
        return default
    mapping[key] = val
    return val


def _normalize_config(
    data: dict[str, Any],
    warnings: list[str] | None = None,
) -> dict[str, Any]:
    """Validate and normalize critical config sections and defaults in place."""
    for section in ("llm", "context", "security", "modes", "hotkeys"):
        if not isinstance(data.get(section), dict):
            if section in data and warnings is not None:
                warnings.append(f"Section '{section}' must be an object; reset to empty dict.")
            data[section] = {}

    if not isinstance(data.get("negative_constraints"), list):
        if "negative_constraints" in data and warnings is not None:
            warnings.append("Section 'negative_constraints' must be a list; reset to empty list.")
        data["negative_constraints"] = []

    llm_cfg = data["llm"]
    raw_backend = llm_cfg.get("backend", "auto")
    backend_str = str(raw_backend).strip().lower() if isinstance(raw_backend, str) else ""
    if not backend_str or backend_str not in ALL_BACKEND_CHOICES:
        if "backend" in llm_cfg and warnings is not None:
            warnings.append(
                f"Invalid llm.backend '{raw_backend}'; defaulting to 'auto'."
            )
        llm_cfg["backend"] = "auto"
    else:
        llm_cfg["backend"] = backend_str

    _coerce_float(llm_cfg, "probe_timeout_sec", 0.45, min_val=0.02, max_val=30.0, warnings=warnings)
    _coerce_float(llm_cfg, "inference_timeout_sec", 12.0, min_val=0.5, max_val=300.0, warnings=warnings)
    _coerce_float(llm_cfg, "temperature", 0.15, min_val=0.0, max_val=2.0, warnings=warnings)
    _coerce_int(llm_cfg, "max_tokens", 550, min_val=16, max_val=32768, warnings=warnings)

    raw_allow_remote = llm_cfg.get("allow_remote_http", False)
    if not isinstance(raw_allow_remote, bool):
        if "allow_remote_http" in llm_cfg and warnings is not None:
            warnings.append("Invalid llm.allow_remote_http; defaulting to False.")
        llm_cfg["allow_remote_http"] = False
    else:
        llm_cfg["allow_remote_http"] = raw_allow_remote

    raw_key_env = llm_cfg.get("lan_api_key_env", "RYZEN_LLM_API_KEY")
    if not isinstance(raw_key_env, str):
        if "lan_api_key_env" in llm_cfg and warnings is not None:
            warnings.append("Invalid llm.lan_api_key_env; defaulting to 'RYZEN_LLM_API_KEY'.")
        llm_cfg["lan_api_key_env"] = "RYZEN_LLM_API_KEY"
    else:
        llm_cfg["lan_api_key_env"] = raw_key_env.strip()

    ctx_cfg = data["context"]
    _coerce_int(ctx_cfg, "tree_max_depth", 2, min_val=0, max_val=10, warnings=warnings)
    _coerce_int(ctx_cfg, "tree_max_entries", 45, min_val=0, max_val=1000, warnings=warnings)
    _coerce_int(ctx_cfg, "max_error_chars", 2200, min_val=100, max_val=50000, warnings=warnings)
    if "tree_ignore" in ctx_cfg and not isinstance(ctx_cfg["tree_ignore"], list):
        if warnings is not None:
            warnings.append("Invalid context.tree_ignore; expected list.")
        ctx_cfg.pop("tree_ignore", None)

    sec_cfg = data["security"]
    raw_policy = sec_cfg.get("injection_policy", "block")
    policy_str = str(raw_policy).strip().lower() if isinstance(raw_policy, str) else ""
    if policy_str not in _ALLOWED_INJECTION_POLICIES:
        if "injection_policy" in sec_cfg and warnings is not None:
            warnings.append(
                f"Invalid security.injection_policy '{raw_policy}'; defaulting to 'block'."
            )
        sec_cfg["injection_policy"] = "block"
    else:
        sec_cfg["injection_policy"] = policy_str

    raw_roots = sec_cfg.get("allowed_workspace_roots", [])
    if not isinstance(raw_roots, list):
        if "allowed_workspace_roots" in sec_cfg and warnings is not None:
            warnings.append("Invalid security.allowed_workspace_roots; defaulting to empty list.")
        sec_cfg["allowed_workspace_roots"] = []
    else:
        clean_roots: list[str] = []
        for item in raw_roots:
            if isinstance(item, str):
                stripped = item.strip()
                if stripped:
                    clean_roots.append(stripped)
            elif warnings is not None:
                warnings.append("Ignoring non-string entry in security.allowed_workspace_roots.")
        sec_cfg["allowed_workspace_roots"] = clean_roots

    return data


def _read_json_object(path: Path) -> dict[str, Any]:
    """Read a JSON file and ensure its top-level structure is a dict."""
    with path.open("r", encoding="utf-8") as handle:
        parsed = json.load(handle)
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected a JSON object at top level, got {type(parsed).__name__}.")
    return parsed


def inspect_config_sources(config_path: Path | None = None) -> dict[str, Any]:
    """Inspect active config file, local override status, and environment overrides."""
    primary_path, env_override = _resolve_primary_config_path(config_path)
    local_exists = config_path is None and LOCAL_OVERRIDE_PATH.exists()
    local_loaded = False
    local_error: str | None = None

    if local_exists:
        try:
            _read_json_object(LOCAL_OVERRIDE_PATH)
            local_loaded = True
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            local_error = str(exc)

    return {
        "config_path": primary_path,
        "env_override": env_override,
        "local_override_path": LOCAL_OVERRIDE_PATH,
        "local_override_exists": local_exists,
        "local_override_loaded": local_loaded,
        "local_override_error": local_error,
        "ryzen_lan_env": bool(os.environ.get("RYZEN_LLM_URL", "").strip()),
    }


def load_config(config_path: Path | None = None) -> dict[str, Any]:
    """Load config.json plus optional machine-local config.local.json overrides."""
    path, _ = _resolve_primary_config_path(config_path)
    try:
        data = _read_json_object(path)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"Failed to load configuration from {path}: {exc}") from exc

    warnings: list[str] = []

    if config_path is None and LOCAL_OVERRIDE_PATH.exists():
        try:
            local_data = _read_json_object(LOCAL_OVERRIDE_PATH)
            data = _deep_merge(data, local_data)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            warnings.append(
                f"Ignoring malformed local override {LOCAL_OVERRIDE_PATH}: {exc}"
            )

    env_lan = os.environ.get("RYZEN_LLM_URL", "").strip()
    if env_lan:
        if not isinstance(data.get("llm"), dict):
            data["llm"] = {}
        data["llm"]["ryzen_lan_lmstudio_url"] = env_lan

    _normalize_config(data, warnings=warnings)
    for note in warnings:
        print(f"[config] {note}", file=sys.stderr)

    return data
