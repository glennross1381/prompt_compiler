# Roadmap: Turning `prompt_compiler` into an AI Security Portfolio Repo

Rule for every milestone: **build one small vertical slice, write adversarial tests, verify green, commit.** Never leave the main branch broken between ideas.

---

## Milestone 0: Git Baseline & Public Hygiene
- [x] Initialize `git` (`main` branch) with `.gitignore` excluding `.venv/`, caches, `config.local.json`, and `logs/`.
- [x] Document target system design and OWASP threat model in `ARCHITECTURE.md`.
- [x] Confirm baseline suite passes (`python -m unittest discover -s tests -v`).
- [x] Audited `prompt_compiler/env_context.py`, `README.md`, `tests/test_compiler.py`, and `tests/test_security.py` to enforce placeholder paths and public repository hygiene before publishing.

## Milestone 1: Tier 1 Deterministic Security Gate + Red-Team Tests
- [x] Implement deterministic scrubber & heuristic gate (`prompt_compiler/tier1_regex.py`):
  - Redact common secrets (`sk-...`, `ghp_...`, `AKIA...`, `AIza...`, `xox...`, JWTs, Bearer tokens, `PRIVATE KEY` blocks, secret assignments) and PII (emails, phone numbers).
  - Add opt-in `--redact-paths` / `security.redact_paths_and_ips` for external sharing so `coding` and `field` modes keep working normally.
  - Strip zero-width / bidirectional control Unicode characters (`U+200B`..`U+200F`, `U+202A`..`U+202E`, `U+2060`, `U+2066`..`U+2069`, `U+FEFF`).
  - Neutralize XML structural tag escapes (`<untrusted_data>`, `<system_rules>`, `<user_intent>`, plus existing structural tags).
  - Flag obvious prompt-injection patterns with structured warning metadata and optional `--strict` blocking.
- [x] Wire Tier 1 cleanly into `compile_prompt()` in `prompt_compiler/compiler.py`.
- [x] Create `tests/test_security.py` covering leaked secrets, Unicode smuggling, XML tag breakout, and poisoned stack traces.

## Milestone 2: Tier 2 `<untrusted_data>` Isolation + Optional SLM Triage
- [x] Update `_format_context_xml()` in `prompt_compiler/compiler.py` so clipboard error logs are wrapped in `<untrusted_data source="clipboard_or_log">` boundaries with explicit passive-data constraints.
- [x] Add local SLM triage (`prompt_compiler/tier2_local_llm.py`) using `Llama-3.2-3B-Instruct` via shared `llm_backend.request_chat_completion()` failover to inspect `<untrusted_data>` for indirect prompt injection.
- [x] Enforce deterministic failover when no local LLM endpoint is reachable.
- [x] Add unit tests with mocked LM Studio HTTP responses plus offline fallback verification.

## Milestone 3: Tier 3 Output Verifier, Audit Log & GitHub Polish
- [x] Add `pc.py verify` CLI subcommand and `Ctrl+Alt+Shift+V` daemon hotkey (`verify_clipboard`) backed by `prompt_compiler/tier3_verifier.py` to inspect copied LLM output before execution.
- [x] Add lightweight local JSONL audit logging (`prompt_compiler/audit.py` -> `logs/security_audit.jsonl`, gitignored) recording timestamp, mode, backend used, Tier 1 redaction counts, and Tier 3 flags (never raw secret values).
- [x] Update `README.md` and `ARCHITECTURE.md` with current 3-tier pipeline details, CLI usage, and adversarial test instructions.

## Milestone 4: Production Hardening, Studio UI Security & Cross-Platform CI
- [x] Harden Tier 1/2/3 security gates for ReDoS safety, Unicode variation selectors, unpadded/URL-safe base64 & double-URL/HTML-entity evasions, fail-closed malformed SLM JSON handling, reverse-shell/exfil/cloud/Windows evasion variants, and thread-safe rotating `0o600` JSONL audit logging.
- [x] Harden core compiler, config loader, LLM HTTP failover, CLI (`--version`, expanded `doctor`, UTF-8 stdio), symlink-safe directory tree, and Win32/pynput hotkey daemon lifecycle.
- [x] Harden and polish Prompt Compiler Studio (`ui_server.py` + `ui_assets/`) with strict CSP/frame/CSRF headers, `0o600` session file, ARIA accessibility, keyboard shortcuts, and live bidirectional hotkey mode/compile/verify sync.
- [x] Harden Windows/macOS setup and launcher scripts (space-safe quoting, UTF-8 `requirements.txt`, Syncthing `.stignore` guard) and add cross-platform GitHub Actions CI (`.github/workflows/ci.yml`) with syntax, hygiene, and automated `unittest` verification.

## Milestone 5: Strict Least-Privilege Hardening
- [x] Switch `security.injection_policy` default to `"block"` (deny-by-default) across `config.json`, CLI (`--allow-warn` opt-out), and Studio UI (`#chk-strict` default on), with tightened Tier 1 precision so benign dev prompts and Python tracebacks compile cleanly.
- [x] Make zero-hook native Win32 `RegisterHotKey` the default hotkey engine on Windows (`--pynput` opt-in, `--win32` kept for compatibility), keeping `pynput` default on macOS/Linux.
- [x] Add Studio workspace `cwd` containment (`security.allowed_workspace_roots`, defaulting to active `cwd` or `Path.home()`, `403 Forbidden` on out-of-scope paths, and policy-filtered presets).
- [x] Enforce LLM endpoint egress guards (loopback-only local URLs; private-LAN or `https://` for `lan_lmstudio_url` unless `llm.allow_remote_http: true`) and env-only `Authorization: Bearer` (`llm.lan_api_key_env: "LAN_LLM_API_KEY"`) sent solely to LAN endpoints.
- [x] Apply owner-only file ACLs on both POSIX (`0o600`) and Windows (best-effort `icacls` with `CREATE_NO_WINDOW`) on creation/rotation for `logs/security_audit.jsonl` and `logs/ui_session.json`.

## Milestone 6: Visual Smuggling, Voice Filler-Split, Multilingual & Tier 3 De-Obfuscation
- [x] Add `inspect_html_hidden_text()` in `tier1_regex.py` via bounded stdlib `html.parser.HTMLParser` (256 KB cap, CSS style-stack inheritance, WCAG 2.1 contrast calculation) detecting any-color pinpoint text (`hidden_pinpoint_text`), low-contrast/transparent camouflaged text (`hidden_camouflaged_text`), and hidden-CSS text (`hidden_css_text`) in Windows `CF_HTML` fragments and raw HTML (blocking by default; stripping and warning under `--allow-warn` / `strict=False`).
- [x] Add fail-safe cross-platform rich HTML clipboard capture (`get_clipboard_html()` in `clipboard.py`: Win32 `CF_HTML`, macOS `osascript` hex decode, Linux `wl-paste`/`xclip`) wired end-to-end through `compile_prompt()`, CLI, hotkey daemon, and Studio UI (`GET /api/clipboard`, `POST /api/compile`, **Paste Clipboard**, and native `Ctrl+V` HTML capture).
- [x] Close spoken/voice filler-split injection bypasses by stripping parenthetical comma-wrapped fillers cleanly in `cleaner.py` and running a second post-filler-cleanup Tier 1 `sanitize_untrusted_text()` pass in `compiler.py`.
- [x] Add 8-language `multilingual_injection_override` rules (Spanish, French, German, Portuguese, Russian, Chinese, Japanese, Arabic), `\xHH`/`\uHHHH`/continuous hex decoding in Tier 1, and Tier 2 high-risk deterministic floor coverage for visual-smuggling and multilingual findings.
- [x] Add Tier 3 shell de-obfuscation (`_deobfuscate_shell_commands()` for PowerShell backticks and Bash quote/backslash splitting) and high-severity rules for `destructive_script_remove` (`shutil.rmtree`, `fs.rmSync`), `encoded_shell_pipe` (`base64 -d | sh`), `download_then_exec`, and `obfuscated_dynamic_eval`.
- [x] Expand Tier 1 PII redaction (`tier1_regex.py`, gated by `redact_pii`) with Luhn-validated credit card numbers (`[REDACTED:CREDIT_CARD]`), US SSNs (`[REDACTED:SSN]`), labeled and ABA-validated US routing numbers (`[REDACTED:ROUTING_NUMBER]`), and labeled bank account numbers (`[REDACTED:BANK_ACCOUNT]`), verified across 83 automated tests (`test_compiler.py`: 34, `test_security.py`: 33, `test_ui_server.py`: 16).
