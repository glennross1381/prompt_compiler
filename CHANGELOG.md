# Changelog

All notable changes to `prompt_compiler` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to Semantic Versioning.

## [Unreleased]

### Added
- Tier 1 financial and SSN PII redaction in `prompt_compiler/tier1_regex.py` (gated by `redact_pii`, inherited by `audit.py` and `tier3_verifier.py` excerpts): Luhn-validated credit cards (`[REDACTED:CREDIT_CARD]`), US SSNs (`[REDACTED:SSN]`), labeled and ABA-validated US routing numbers (`[REDACTED:ROUTING_NUMBER]`), and labeled bank account numbers (`[REDACTED:BANK_ACCOUNT]`), plus regression, false-positive, ordering, and ReDoS tests in `tests/test_security.py`.
- Sanitized Prompt Compiler Studio screenshot embedded in `README.md` (`docs/studio-screenshot.png`).
- Live GitHub Actions CI status badge in `README.md`.
- `pyproject.toml`, `CHANGELOG.md`, and `CONTRIBUTING.md`.

### Changed
- Bumped GitHub Actions to `actions/checkout@v7.0.1` and `actions/setup-python@v7.1.0` and skipped binary image extensions in the UTF-8 hygiene check.
- Generalized optional multi-device sync wording in `README.md` and `ROADMAP.md`.
- Updated the automated test count in `README.md`, `ARCHITECTURE.md`, and `ROADMAP.md` (83 tests: `test_compiler.py`: 34, `test_security.py`: 33, `test_ui_server.py`: 16).

## [1.0.0] - 2026-12-24

### Added
- **Tier 1 deterministic ingress gate (`tier1_regex.py`):** Unicode/bidi/variation-selector stripping, ReDoS-safe secret/DSN/PII redaction, homoglyph and 8-language override detection, base64/URL/HTML-entity/hex decoding, `CF_HTML` and raw HTML visual-smuggling inspection (pinpoint, WCAG 2.1 low-contrast, hidden CSS), XML/ChatML/Llama-3 delimiter neutralization, and deny-by-default blocking (`security.injection_policy: "block"`).
- **Voice cleanup & post-cleanup re-scan (`cleaner.py`, `compiler.py`):** Strips dictation and comma-wrapped fillers outside code blocks, re-runs Tier 1 after cleanup to block filler-split injections, and attaches bounded directory trees and sanitized error logs.
- **Tier 2 isolation & optional SLM triage (`tier2_local_llm.py`):** Wraps untrusted clipboard/error logs in `<untrusted_data source="clipboard_or_log">` with overlapping chunk scanning, fail-closed JSON validation, and deterministic high-risk floor rules.
- **Tier 3 output/command verifier (`tier3_verifier.py`):** Pre-execution checks with PowerShell backtick and Bash quote/backslash de-obfuscation for destructive shell/script/SQL/cloud commands, download-and-execute pipes, obfuscated dynamic eval, reverse shells, and secret leaks.
- **Local LLM failover & egress guard (`llm_backend.py`):** Loopback-enforced LM Studio and Ollama endpoints, optional private-LAN/HTTPS `lan_lmstudio_url` (`LAN_LLM_URL`) with env-only Bearer auth (`LAN_LLM_API_KEY`), and instant deterministic offline fallback.
- **Prompt Compiler Studio & global hotkeys (`ui_server.py`, `hotkey_daemon.py`):** Loopback-only (`127.0.0.1`) UI with CSPRNG token/CSRF/CSP protection, workspace `cwd` containment, rich HTML paste capture, default-browser launcher (Chromium `--app` with isolated per-browser profile or `webbrowser.open()` fallback), native Win32 `RegisterHotKey` default on Windows (`pynput` on macOS/Linux), and bidirectional mode/compile/verify sync.
- **Generic routing modes (`config.json`):** `coding`, `academic`, and `field` modes with hardcoded negative constraints and zero-fluff formatting invariants.
- **Cross-platform CI, security policy, and license:** GitHub Actions matrix (Ubuntu, Windows, macOS on Python 3.10, 3.12, 3.13; 81 tests), `SECURITY.md`, and MIT `LICENSE`.

### Fixed
- Python 3.10 compatibility: removed a backslash inside an f-string expression in `prompt_compiler/env_context.py`.
- Replaced a static synthetic Stripe webhook test fixture in `tests/test_security.py` with dynamic string assembly to avoid false-positive secret-scanner alerts.
