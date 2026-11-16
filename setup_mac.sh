#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BRAIN_ROOT="$(dirname "$SCRIPT_DIR")"
STIGNORE="$BRAIN_ROOT/.stignore"

# Ensure Syncthing on macOS ignores OS-specific virtualenvs and caches.
for pattern in "**/.venv" "**/.venv-*" "**/__pycache__" "**/*.pyc" "**/.pytest_cache" "**/prompt_compiler/config.local.json" "**/prompt_compiler/logs"; do
    if [[ ! -f "$STIGNORE" ]] || ! grep -Fqx "$pattern" "$STIGNORE"; then
        echo "$pattern" >> "$STIGNORE"
    fi
done

cd "$SCRIPT_DIR"
if [[ ! -x ".venv/bin/python" ]]; then
    echo "Creating local macOS .venv..."
    python3 -m venv .venv
fi

echo "Installing dependencies into .venv..."
.venv/bin/python -m pip install --upgrade pip
.venv/bin/pip install -r requirements.txt

chmod +x "$SCRIPT_DIR/pc.py" "$SCRIPT_DIR/Launch_Prompt_Compiler_Mac.command"

echo ""
echo "Running diagnostics:"
.venv/bin/python pc.py doctor

echo ""
echo "macOS Note: Grant Accessibility + Input Monitoring permissions to Terminal/iTerm/Python"
echo "in System Settings -> Privacy & Security so global hotkeys work across all apps."
echo "Start daemon with: ./.venv/bin/python pc.py daemon"
