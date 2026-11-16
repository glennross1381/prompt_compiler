"""Configuration loading and local override merging."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any

PACKAGE_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_ROOT.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config.json"
LOCAL_OVERRIDE_PATH = PROJECT_ROOT / "config.local.json"


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge override keys into a copy of base."""
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def load_config(config_path: Path | None = None) -> dict[str, Any]:
    """Load config.json plus optional machine-local config.local.json overrides."""
    path = config_path or Path(
        os.environ.get("PROMPT_COMPILER_CONFIG", str(DEFAULT_CONFIG_PATH))
    )
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)

    if config_path is None and LOCAL_OVERRIDE_PATH.exists():
        with LOCAL_OVERRIDE_PATH.open("r", encoding="utf-8") as handle:
            local_data = json.load(handle)
        data = _deep_merge(data, local_data)

    env_lan = os.environ.get("RYZEN_LLM_URL", "").strip()
    if env_lan:
        data.setdefault("llm", {})["ryzen_lan_lmstudio_url"] = env_lan

    return data
