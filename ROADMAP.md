# Roadmap: Turning `prompt_compiler` into an AI Security Portfolio Repo

Rule for every milestone: **build one small vertical slice, write adversarial tests, verify green, commit.** Never leave the main branch broken between ideas.

---

## Milestone 0: Git Baseline & Public Hygiene
- [x] Initialize `git` (`main` branch) with `.gitignore` excluding `.venv/`, caches, `config.local.json`, and `logs/`.
- [x] Document target system design and OWASP threat model in `ARCHITECTURE.md`.
- [x] Confirm baseline suite passes (`python -m unittest discover -s tests -v`).
- [x] Audited `prompt_compiler/env_context.py`, `README.md`, `tests/test_compiler.py`, and `tests/test_security.py` to remove hardcoded personal usernames and private workspace names before pushing publicly.

## Milestone 1: Tier 1 Deterministic Security Gate + Red-Team Tests
- [x] Implement deterministic scrubber & heuristic gate (`prompt_compiler/tier1_regex.py`):
  - Redact common secrets (`sk-...`, `ghp_...`, `AKIA...`, `AIza...`, `xox...`, JWTs, Bearer tokens, `PRIVATE KEY` blocks, secret assignments) and PII (emails, phone numbers).
  - Add opt-in `--redact-paths` / `security.redact_paths_and_ips` for external sharing so `antigravity` and `field` modes keep working normally.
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
