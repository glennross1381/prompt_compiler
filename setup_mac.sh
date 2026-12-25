#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PARENT_DIR="$(dirname -- "$SCRIPT_DIR")"
STIGNORE="$PARENT_DIR/.stignore"

# Only manage Syncthing .stignore when the parent folder is a Syncthing root.
if [[ -d "$PARENT_DIR/.stfolder" || -f "$STIGNORE" ]]; then
    for pattern in "**/.venv" "**/.venv-*" "**/__pycache__" "**/*.pyc" "**/.pytest_cache" "**/prompt_compiler/config.local.json" "**/prompt_compiler/logs"; do
        if [[ ! -f "$STIGNORE" ]] || ! grep -Fqx "$pattern" "$STIGNORE"; then
            printf '%s\n' "$pattern" >> "$STIGNORE"
        fi
    done
fi

cd -- "$SCRIPT_DIR"

if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 was not found on PATH. Install Python 3.10+ and re-run ./setup_mac.sh." >&2
    exit 1
fi

if ! python3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)"; then
    echo "Error: Python 3.10+ is required. Found: $(python3 --version 2>&1)" >&2
    exit 1
fi

VENV_PYTHON="$SCRIPT_DIR/.venv/bin/python"

if [[ ! -x "$VENV_PYTHON" ]]; then
    echo "Creating local macOS .venv..."
    python3 -m venv "$SCRIPT_DIR/.venv"
fi

echo "Installing dependencies into .venv..."
"$VENV_PYTHON" -m pip install --upgrade pip
"$VENV_PYTHON" -m pip install -r "$SCRIPT_DIR/requirements.txt"

chmod +x "$SCRIPT_DIR/pc.py" "$SCRIPT_DIR/Launch_Prompt_Compiler_Mac.command" "$SCRIPT_DIR/setup_mac.sh"

echo ""
echo "Running diagnostics:"
"$VENV_PYTHON" "$SCRIPT_DIR/pc.py" doctor

echo ""
echo "macOS Note: Grant Accessibility + Input Monitoring permissions to Terminal/iTerm/Python"
echo "in System Settings -> Privacy & Security so global hotkeys work across all apps."
echo "Launch Studio UI + hotkeys: ./Launch_Prompt_Compiler_Mac.command (or ./.venv/bin/python pc.py ui)"
echo "Launch headless daemon:     ./.venv/bin/python pc.py daemon"
