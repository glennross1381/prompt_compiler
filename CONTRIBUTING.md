# Contributing to `prompt_compiler`

Contributions are welcome. Keep changes minimal, modular, well-tested, and safe for public distribution.

## Local Setup

Requires Python 3.10+.

### Windows
```powershell
.\setup_windows.ps1
```

### macOS / Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Running Checks

Before opening a pull request, run the same checks enforced by `.github/workflows/ci.yml`:

```bash
# Syntax check
python -m compileall -q prompt_compiler tests pc.py

# Full unit and security test suite (83 tests)
python -m unittest discover -s tests -v

# CLI smoke checks
python pc.py --version
python pc.py modes
python pc.py compile -m coding -b deterministic --no-tree "add unit tests for config loader"
python pc.py verify --quiet "git status"
```

## Repository Conventions

- **Python 3.10+ compatibility:** Avoid Python 3.12+ f-string syntax (such as backslashes inside `{...}` expressions) and Python 3.11+-only stdlib APIs so CI passes on Python 3.10, 3.12, and 3.13.
- **Minimal dependencies:** Core security, HTTP, clipboard, and LLM client modules use the Python standard library only.
- **Public repository hygiene:**
  - All text files must be UTF-8 without a BOM.
  - Never commit `logs/`, `.venv/`, `.env*`, `config.local.json`, real credentials, or hardcoded personal paths/hostnames.
  - Construct synthetic secret-like test fixtures safely so secret scanners do not trigger false positives.
  - Avoid em-dashes (`\u2014`) in Markdown docs and `prompt_compiler/ui_assets/`.
- **Security fixes:** Add targeted regression tests in `tests/test_security.py`, `tests/test_compiler.py`, or `tests/test_ui_server.py`. For private vulnerability reports, see [SECURITY.md](SECURITY.md).
- **Documentation:** Keep `README.md`, `ARCHITECTURE.md`, and `CHANGELOG.md` accurate when behavior, config keys, or test counts change.

## Pull Requests

1. Branch from `main` with a focused change.
2. Verify all unit tests and hygiene checks pass locally.
3. Describe what changed, why, and which tests you ran.
