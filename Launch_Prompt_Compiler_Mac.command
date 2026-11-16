#!/usr/bin/env bash
cd "$(dirname "$0")"
if [[ -x ".venv/bin/python" ]]; then
    exec .venv/bin/python pc.py daemon "$@"
else
    exec python3 pc.py daemon "$@"
fi
