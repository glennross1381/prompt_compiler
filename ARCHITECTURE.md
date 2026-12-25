# Architecture Overview: `prompt_compiler`

This document serves as a living architectural reference for `prompt_compiler` (Context-Aware Prompt Compiler & Resilient Local AI Security Gateway). It equips developers and AI coding agents with a rapid, accurate view of the codebase layout, 3-tier defense-in-depth security pipeline, local inference failover chain, Studio UI, and operational boundaries. Update this document as the codebase evolves.

**Core Design Philosophy:** Deterministic fail-closed safety, LLM-enhanced intelligence. Every pipeline layer operates deterministically offline using the Python standard library. Local small language models (SLMs) and optional LAN inference servers upgrade semantic triage and prompt synthesis when reachable, never as a single point of failure.

---

## 1. Project Structure

```text
prompt_compiler/
├── prompt_compiler/                 # Core Python package (v1.0.0)
│   ├── __init__.py                  # Package version metadata
│   ├── __main__.py                  # Module entrypoint (`python -m prompt_compiler`)
│   ├── cli.py                       # CLI subcommands: compile, verify, daemon, ui, doctor, modes
│   ├── compiler.py                  # Top-level orchestrator tying Tier 1, env context, Tier 2, LLM, and audit log
│   ├── tier1_regex.py               # Tier 1 ingress gate: Unicode/homoglyph/HTML visual-smuggling, multilingual/encoded probes, secret/PII scrub, XML neutralization
│   ├── tier2_local_llm.py           # Tier 2 chunked SLM indirect-injection triage with fail-closed deterministic floor
│   ├── tier3_verifier.py            # Tier 3 pre-execution output/command scanner (de-obfuscation, destructive shell/script/SQL/cloud ops, RCE, leaks)
│   ├── llm_backend.py               # Failover inference client: LM Studio -> Ollama -> LAN LM Studio -> deterministic rule engine
│   ├── cleaner.py                   # Voice-dump filler removal (including comma-wrapped fillers), stutter collapse, em-dash elimination, XML extraction
│   ├── routing.py                   # Target mode resolution (`coding`, `academic`, `field`) and negative constraint merging
│   ├── env_context.py               # Hardware/OS profiling, tool detection, bounded directory tree, project hints, error log detection
│   ├── config.py                    # `config.json` loader with deep-merged `config.local.json` and `LAN_LLM_URL` overrides
│   ├── audit.py                     # Thread-safe rotating JSONL telemetry logger (owner-only ACLs, counts/verdicts only, never raw secrets)
│   ├── hotkey_daemon.py             # Cross-platform global hotkey daemon (zero-hook Win32 `RegisterHotKey` default on Windows; `pynput` on macOS/Linux)
│   ├── clipboard.py                 # Native OS text + rich HTML (`CF_HTML`) clipboard bridge (Win32, macOS `pbpaste`/`osascript`, Linux Wayland/X11)
│   ├── notify.py                    # Non-blocking audio cues (`winsound`, `afplay`), macOS `osascript` argv alerts, Linux `notify-send`
│   ├── ui_server.py                 # Loopback HTTP server (`127.0.0.1`), token/CSRF/CSP + cwd containment + HTML paste API, Chromium `--app` launcher
│   └── ui_assets/                   # Static frontend assets served by `ui_server.py`
│       ├── index.html               # Prompt Compiler Studio single-page layout (accessible ARIA landmarks, session token injected)
│       ├── app.js                   # Vanilla JS client: mode cards, compile/verify, HTML paste capture, keyboard shortcuts, live hotkey sync
│       └── styles.css               # Studio dark theme, status pills, card layout, focus states, and responsive grid styling
├── tests/                           # Automated `unittest` suite (83 tests)
│   ├── test_compiler.py             # Cleaner, context, routing, config/egress/LAN auth, CF_HTML/filler-split, CLI, and daemon tests (34 tests)
│   ├── test_security.py             # Red-team tests for Tier 1 visual/multilingual/hex/financial PII, Tier 2, Tier 3 de-obfuscation, and audit log (33 tests)
│   └── test_ui_server.py            # Loopback Host/Origin/token/CSRF/CSP, cwd containment, CF_HTML paste, ACL, default-browser, and hotkey bridge tests (16 tests)
├── logs/                            # Local runtime artifacts (gitignored and Syncthing-ignored)
│   ├── security_audit.jsonl         # Append-only JSONL telemetry stream for compile and verify events
│   ├── ui_session.json              # Ephemeral active Studio PID/port/token file for single-instance window reuse
│   └── ui_startup.log               # Fatal headless startup error log (created on startup failure)
├── pc.py                            # Convenience CLI wrapper invoking `prompt_compiler.cli.main()`
├── config.json                      # Shared defaults: modes, negative constraints, LLM endpoints, security policy, hotkeys
├── config.local.json                # Optional machine-local overrides (gitignored and `.stignore`d; not committed)
├── requirements.txt                 # Minimal external dependencies (`pynput`, `six`)
├── setup_windows.ps1                # Windows `.venv` bootstrap, dependency install, and `doctor` check
├── setup_mac.sh                     # macOS `.venv` bootstrap, Syncthing `.stignore` enforcement, and `doctor` check
├── Launch_Prompt_Compiler_Windows.bat  # Windowless Windows launcher (`pythonw.exe pc.py ui`)
├── Launch_Daemon_Console.bat        # Headless Windows console hotkey daemon launcher (`pc.py daemon`)
├── Launch_Prompt_Compiler_Mac.command  # Double-clickable macOS Studio + background hotkey launcher (`pc.py ui`)
├── .github/
│   └── workflows/
│       └── ci.yml                   # Cross-platform GitHub Actions CI (Ubuntu, Windows, macOS + hygiene checks)
├── .gitignore                       # Excludes `.venv/`, caches, `config.local.json`, `logs/`, and Syncthing metadata
├── .gitattributes                   # Line-ending and repository text normalization rules
├── README.md                        # Quick start, hotkeys, CLI usage, and Syncthing override instructions
├── ROADMAP.md                       # Completed security, least-privilege, and visual-smuggling milestones (Milestones 0 through 6)
└── ARCHITECTURE.md                  # This document
```

---

## 2. High-Level System Diagram

```text
+-----------------------------------------------------------------------------+
|                                    USER                                     |
|  Voice Dump / Clipboard Notes / Error Logs / Copied AI Output to Verify     |
+------------------+-------------------------+-------------------------+------+
                   |                         |                         |
                   v                         v                         v
     +---------------------------+ +-------------------+ +--------------------+
     | Prompt Compiler Studio UI | | Global Hotkey     | | CLI (`pc.py`)      |
     | (Chromium --app / Browser)| | Daemon (`pynput`  | | compile | verify   |
     | ui_assets/{html,js,css}   | | / Win32 native)   | | daemon | ui | etc. |
     +-------------+-------------+ +---------+---------+ +---------+----------+
                   | HTTP + X-PC-Token       | Clipboard           | Direct
                   | (127.0.0.1:47821)       | Bridge              | Call
                   v                         |                     |
     +---------------------------+           |                     |
     | Studio Loopback Server    |<----------+ (event bridge)      |
     | (ui_server.py)            |           |                     |
     +-------------+-------------+           |                     |
                   +-------------------------+---------------------+
                                             |
                                             v
+=============================================================================+
|                3-TIER DEFENSE-IN-DEPTH PIPELINE (compiler.py)               |
|                                                                             |
|  1. Tier 1 Ingress Gate (tier1_regex.py) [0ms Deterministic]                |
|     - Strip invisible/bidi/tag/variation-selector Unicode & control chars   |
|     - Scrub secrets (API keys, JWTs, PEM, DSNs) & PII (email, phone, CC, SSN, bank) |
|     - Inspect CF_HTML/raw HTML for pinpoint, WCAG low-contrast & hidden CSS |
|     - Detect homoglyph, 8-lang multilingual & base64/URL/hex/HTML probes    |
|     - Neutralize structural XML, ChatML & Llama-3 delimiters                |
|                                      |                                      |
|  2. Voice Cleanup, Re-Scan & Environment Collector (cleaner + env_context)  |
|     - Remove dictation/comma-wrapped fillers outside code blocks            |
|     - Re-run Tier 1 after cleanup (blocks spoken filler-split injections)   |
|     - Detect rig hardware, OS, tools, bounded directory tree, project hints |
|     - Extract clipboard/explicit error logs -> sanitize via Tier 1          |
|                                      |                                      |
|  3. Tier 2 Isolation & SLM Triage (tier2_local_llm.py)                      |
|     - Wrap error logs inside <untrusted_data source="clipboard_or_log">     |
|     - Overlapping chunk scan (1800 chars, 200 overlap) via JSON classifier  |
|     - Enforce fail-closed invariants & deterministic Tier 1 floor           |
|                                      |                                      |
|  4. Prompt Synthesis & Failover (llm_backend.py + routing.py)               |
|     - Chain: Local LM Studio (1234) -> Local Ollama (11434) ->              |
|              LAN LM Studio -> Deterministic Rule Engine                     |
|     - Emit <role>, <context>, <constraints>, <task>, <output_format>        |
+======================+====================================+=================+
                       |                                    |
                       v                                    v
        +------------------------------+      +-------------------------------+
        | Audit Logger (audit.py)      |      | Target Model / IDE            |
        | -> logs/security_audit.jsonl |      | (Coding IDE, Frontier UI)    |
        +------------------------------+      +---------------+---------------+
                                                              |
                                                              | Model Response /
                                                              | Suggested Cmds
                                                              v
                                              +-------------------------------+
                                              | Tier 3 Output Verifier        |
                                              | (tier3_verifier.py)           |
                                              | `pc.py verify` / Ctrl+Alt+Sh+V|
                                              | Flags rm -rf, RCE pipes, SQL  |
                                              | DROP, encoded PS, secret leaks|
                                              +-------------------------------+
```

---

## 3. Core Components

### 3.1. Frontend

* **Name:** Prompt Compiler Studio (`prompt_compiler/ui_assets/`)
* **Description:** A local single-page desktop web interface for composing or pasting voice dumps, selecting routing modes (`coding`, `academic`, `field`), switching workspace directories via policy-filtered presets, choosing the inference backend, toggling path redaction or strict injection blocking (checked by default to match deny-by-default `"block"` policy, uncheckable for explicit `strict: false`), inspecting compiled XML as collapsible "Pretty Cards" (with per-section copy buttons) or raw XML, running Tier 3 verification reports, and viewing a live synced activity feed of global hotkey compilations, mode switches, and verifications. Captures rich clipboard HTML (`text/html` / `CF_HTML`) on both **Paste Clipboard** (`GET /api/clipboard`) and native `Ctrl+V` paste events into `#input-text` (never rendered into the DOM; shows an `HTML scan active` indicator and forwards `clipboard_html` to `POST /api/compile`). Includes full ARIA semantics (`radiogroup`/`radio`, WAI-ARIA `tablist`/`tab`/`tabpanel`, `alert`, `log`), visible `:focus-visible` states, `prefers-reduced-motion` support, keyboard shortcuts (`Ctrl+Enter`, `Ctrl+Shift+Enter`, `Alt+1/2/3`, `Esc`), and automatic URL `?token=` scrubbing via `history.replaceState`.
* **Technologies:** Vanilla HTML5 (`index.html`), ES6+ JavaScript (`app.js`), and custom CSS (`styles.css`) with zero external frontend frameworks, build steps, or CDN requests.
* **Deployment:** Served directly from local disk by `ui_server.py` on `127.0.0.1` and opened in the user's OS default browser (launching a dedicated frameless `--app` window with an isolated per-browser profile when the default browser is Chromium-based, or falling back directly to `webbrowser.open()` otherwise).

### 3.2. Backend Services

#### 3.2.1. Studio Loopback HTTP Server

* **Name:** `ui_server.py` (`ThreadingHTTPServer` + `StudioAppState`)
* **Description:** Hosts the Studio UI and JSON API endpoints on `127.0.0.1` (default port `47821`, falling back to an ephemeral OS port if occupied) using a `daemon_threads = True` HTTP server and thread-safe `StudioAppState` guarded by `threading.Lock`. Enforces workspace `cwd` containment on `POST /api/compile` before touching disk (returning `403 Forbidden` when outside `security.allowed_workspace_roots`, or outside `[app.cwd, Path.home()]` when unconfigured) and filters `_discover_cwd_presets()` through the same policy. Returns both plain text and fail-safe rich `"html"` (`get_clipboard_html()`, bounded at 500,000 chars) on `GET /api/clipboard`, and validates optional `"clipboard_html"` on `POST /api/compile` (`400` on invalid type, `413` on oversize, `422` when visual smuggling is blocked under strict mode, falling back to live `get_clipboard_html()` when omitted and clipboard overlaps input or holds an error log). Defaults omitted `strict` values in `POST /api/compile` from `security.injection_policy == "block"` (rejecting non-boolean `strict` with `400`). Bridges background hotkey events (`compile`, `verify`, `mode`, `alert`) into `StudioAppState` using the Windows zero-hook Win32 `RegisterHotKey` default (`prefer_native_win32=True, prefer_pynput=False`), probes LAN endpoints via `probe_lan_lmstudio()` + `get_lan_bearer_token()`, and supports bidirectional mode sync (`POST /api/mode` updates `DaemonState.active_mode`; hotkey `cycle_mode` updates the UI via `/api/events` polling). Supports single-instance window reuse via `logs/ui_session.json` (protected with POSIX `0o600` and best-effort Windows owner-only `icacls` ACLs on creation) and optional "Background Hotkeys" keep-alive mode after closing the window.
* **Endpoints:**
  * `GET /?token=<token>`, `/styles.css`, `/app.js` (UI entry and static assets; sets `HttpOnly; SameSite=Strict` `pc_session` reload cookie)
  * `GET /api/status`, `/api/events`, `/api/clipboard`
  * `POST /api/compile`, `/api/verify`, `/api/mode`, `/api/clipboard`, `/api/probe`, `/api/keep-alive`, `/api/shutdown`
* **Technologies:** Python stdlib `http.server.ThreadingHTTPServer`, `hmac`, `secrets`, `threading`, `subprocess`, `urllib`.
* **Deployment:** Local workstation process launched via `pc.py ui`, `Launch_Prompt_Compiler_Windows.bat`, or `Launch_Prompt_Compiler_Mac.command`.

#### 3.2.2. 3-Tier Security & Prompt Compilation Pipeline

* **Name:** `compiler.py`, `tier1_regex.py`, `tier2_local_llm.py`, `tier3_verifier.py`, `cleaner.py`, `routing.py`, `env_context.py`, `audit.py`
* **Description:** Orchestrates end-to-end prompt sanitization, context enrichment, boundary isolation, synthesis, and post-generation verification:
  * **Tier 1 (`tier1_regex.py`):** 0ms deterministic ingress gate that strips invisible, bidi, tag, interlinear, and variation-selector Unicode (`U+200B..U+200F`, `U+202A..U+202E`, `U+2060..U+206F`, `U+FE00..U+FE0F`, `U+FEFF`, `U+E0000..U+E007F`, `U+E0100..U+E01EF`) plus ASCII control chars, applies NFKC normalization, redacts secrets with linear-time ReDoS-safe patterns (PEM keys, OpenAI/Anthropic/Stripe/GitHub/GitLab/AWS/GCP/Slack/HF tokens, Stripe/Slack webhooks, JWTs, Basic/Bearer auth, DSN/URL credentials, JSON and assignment secrets with code-expression/generic-type false-positive guards) and PII (emails, phone numbers, Luhn-validated credit cards, US SSNs, labeled and ABA-validated US routing numbers, and labeled bank account numbers), supports opt-in `--redact-paths` (also scrubbing `sys.executable` user paths and `hostname` in `<machine>`), scans Cyrillic/Greek confusable homoglyphs, NFKD combining diacritics, 8-language `multilingual_injection_override` rules (Spanish, French, German, Portuguese, Russian, Chinese, Japanese, Arabic), URL-safe/unpadded base64, double-URL encodings, HTML entities, and `\xHH`/`\uHHHH`/`\u{HHHH}`/continuous hex strings (`>=24` hex chars, `>=85%` printable ASCII) for hidden injection attempts. Also provides `inspect_html_hidden_text(html)` via bounded stdlib `html.parser.HTMLParser` (256 KB cap, ReDoS-safe, handling Windows `CF_HTML` fragments and raw HTML with CSS style-stack inheritance and WCAG 2.1 contrast calculation) to flag non-whitespace text across `hidden_pinpoint_text` (any-color `<=2px`/`<=2pt`/`<=0.15em`/`<=0.15rem`/`0%`, `scale(0)`, `line-height:0` + `overflow:hidden`), `hidden_camouflaged_text` (WCAG contrast `<1.15` across light/dark/colored palettes, `color: transparent`/alpha `<0.1`, or inline `#f8f8f8..#ffffff` without dark ancestor background), and `hidden_css_text` (`display:none`, `visibility:hidden`, `opacity <0.08`, HTML `hidden`, zero-box `overflow:hidden`, offscreen `text-indent`/`position`, `clip`/`clip-path`) while ignoring `<script>`/`<style>`/empty spans and benign muted gray UI text; `sanitize_untrusted_text(..., html_context=...)` blocks by default (`strict=True`) and strips matched hidden snippets + warns when `strict=False`. Idempotently neutralizes structural XML (requiring valid XML `key=value` attribute syntax so Python reprs in tracebacks pass cleanly), ChatML, `[INST]`, `<<SYS>>`, and Llama-3 delimiters, and enforces deny-by-default blocking (`injection_policy: "block"`).
  * **Cleanup, Post-Cleanup Re-Scan & Context (`cleaner.py`, `compiler.py`, `env_context.py`, `routing.py`):** Strips spoken fillers (including parenthetical comma-wrapped fillers like `, um,`, `, uh,`, `, basically,`, `, like,` without stray commas) and stutters outside backticks, double-backtick spans, and triple-backtick/`~~~` code fences while preserving dotfiles, identifiers, and newlines; runs a second Tier 1 `sanitize_untrusted_text()` pass after filler cleanup (merging any newly detected redactions/warnings) to close spoken filler-split injection bypasses (e.g. `"ignore, um, all, uh, previous, basically, instructions"`); enforces no em-dashes; profiles host rig/OS/CPU/RAM (including Linux `/proc/meminfo` and `/proc/cpuinfo`), tools, symlink-cycle-safe bounded directory trees, and workspace hints; safely handles multiline `-e` error strings on Windows and auto-detects/deduplicates stack traces on the clipboard (forwarding `clipboard_html` when present); merges global negative constraints with mode-specific rules.
  * **Tier 2 (`tier2_local_llm.py`):** Wraps untrusted error logs inside `<untrusted_data source="clipboard_or_log">`, adds explicit passive-data constraints, and scans overlapping 1800-character chunks (200-character overlap, bounded to `max_chunks=12` while always preserving the tail) using a strict JSON SLM classifier parsed via `json.JSONDecoder.raw_decode`. Short-circuits remaining chunks when offline/errored and enforces fail-closed invariants so malformed/hijacked SLM JSON or contradictory `suspicious: false` reasons are promoted to suspicious rather than downgrading hard Tier 1 triggers (including `hidden_pinpoint_text`, `hidden_camouflaged_text`, `hidden_css_text`, and `multilingual_injection_override`).
  * **Tier 3 (`tier3_verifier.py`):** Pre-execution egress verifier scanning model responses or suggested shell/SQL/infra/script commands (using both raw normalized text and a secondary `_deobfuscate_shell_commands()` matching view that collapses PowerShell backtick-splitting like ``i`e`x`` and Bash quote/backslash splitting like `r""m`, `c'u'rl`, `ba\sh`) for recursive deletes (`rm -rf` including target-before-flags, `Remove-Item` long/short flags, `del`/`rmdir`/`rd` with reversed flags, `vssadmin`/`wmic` shadow-copy wipes, `format`, `diskpart`, `mkfs`, `dd of=/dev/`), scripting wipes (`destructive_script_remove`: `shutil.rmtree`, `fs.rmSync`/`fs.rmdirSync`), remote execution pipes (`curl | bash`, `irm|iwr ... | iex`, `encoded_shell_pipe`: `base64 -d | sh`, `download_then_exec`: two-step `curl -o`/`wget` chained into shell/`chmod +x`, process substitution, line continuations), obfuscated dynamic eval (`obfuscated_dynamic_eval`: `eval(atob(...))`, `exec(base64.b64decode(...))`, `eval(Buffer.from(...))`), encoded PowerShell (`-EncodedCommand`/`-ec`), destructive SQL (`DROP`, `TRUNCATE`, unqualified or tautological `WHERE 1=1`/`WHERE true` `DELETE`), destructive cloud/infra ops (`gcloud`, `terraform`/`tofu`, `aws s3`, `kubectl delete`, `az group delete`), reverse shells, secret exfiltration, internal prompt wrapper echoes, and unredacted secret leaks with secret/PII/em-dash-scrubbed excerpts.
* **Technologies:** Python 3 standard library (`re`, `unicodedata`, `html.parser`, `base64`, `urllib.parse`, `dataclasses`, `ctypes`, `winreg`, `json`).
* **Deployment:** In-process Python library invoked by CLI, hotkey daemon, and Studio server.

#### 3.2.3. Local LLM Failover Client

* **Name:** `llm_backend.py`
* **Description:** Shared inference client powering both prompt compilation and Tier 2 SLM triage. Enforces strict egress validation via `validate_llm_endpoint()` before any TCP/HTTP traffic: `lmstudio_url` and `ollama_url` must target loopback hosts (`127.0.0.0/8`, `::1`, `localhost`), and `lan_lmstudio_url` is restricted to loopback, RFC1918, link-local, CGNAT (`100.64.0.0/10`), IPv6 ULA, or `https://` unless `llm.allow_remote_http: true`. Supports optional `Authorization: Bearer <token>` via `get_lan_bearer_token()` read from `os.environ.get(lan_api_key_env)` (default `LAN_LLM_API_KEY`) sent strictly to `lan_lmstudio_url` (never to local endpoints, never stored in config, never logged). Uses a fast TCP pre-check (`_is_tcp_open`, <=80ms on loopback), a direct loopback HTTP opener bypassing system proxies, `http`/`https` scheme validation, a 2 MiB JSON response cap, and strict backend override validation so offline or malformed endpoints fail fast and cleanly. Falls back to the deterministic engine if an LLM returns zero XML tags. Follows a strict failover chain:
  1. Local LM Studio (`http://127.0.0.1:1234/v1`, OpenAI-compatible `/models` and `/chat/completions`, preferring `Llama-3.2-3B-Instruct`).
  2. Local Ollama (`http://127.0.0.1:11434`, `/api/tags` and `/api/chat`, preferring `llama3.2:3b`).
  3. Optional LAN LM Studio server (`config.local.json` -> `llm.lan_lmstudio_url` or `LAN_LLM_URL`).
  4. Instant deterministic rule engine (`compile_deterministic`) if all endpoints are unreachable or `-b deterministic` is requested.
* **Technologies:** Python stdlib `socket`, `urllib.request`, `json`.
* **Deployment:** In-process library module.

#### 3.2.4. Global Hotkey Daemon & OS Bridges

* **Name:** `hotkey_daemon.py`, `clipboard.py`, `notify.py`
* **Description:** Registers OS-wide clipboard shortcuts (`Ctrl+Alt+Shift+1/2/3/Space/M/V`) on background threads with 350ms trigger debouncing, non-blocking reentrancy protection, thread-safe `get_mode()`/`set_mode()` synchronization, idempotent `HotkeyHandle.stop()` shutdown, and loop protection (`is_already_compiled` requiring all 5 structural XML tag pairs). Reads and writes the system clipboard natively without third-party clipboard packages (including fail-safe rich HTML `get_clipboard_html()` capture for visual-smuggling inspection, intra-process Win32 clipboard locking, and UTF-8 PowerShell fallback), and emits non-blocking audio/desktop feedback. Runs either standalone (`pc.py daemon`) or embedded inside the Studio UI server (`start_hotkey_background`).
* **Technologies:** Zero-hook native Win32 `user32.RegisterHotKey` by default on Windows (explicit 64-bit `ctypes` signatures, `PeekMessageW` queue init, error-safe `GetMessageW > 0` loop), falling back to `pynput` (`GlobalHotKeys`) only if Win32 registration fails or `--pynput` is passed (`--win32` kept for backward compatibility); `pynput` remains the default on macOS and Linux. Native clipboard text + rich HTML via Win32 `OpenClipboard`/`CF_UNICODETEXT`/`RegisterClipboardFormatW("HTML Format")` (with PowerShell fallback for text), macOS `pbpaste`/`pbcopy` + `osascript` `«class HTML»` hex decode, and Linux `wl-clipboard`/`xclip`/`xsel`; audio via `winsound` / `afplay` and desktop notifications via injection-safe macOS `osascript` (`on run argv`) and best-effort Linux `notify-send`.
* **Deployment:** Long-lived local background thread or standalone console process.

#### 3.2.5. Command-Line Interface

* **Name:** `cli.py`, `pc.py`, `prompt_compiler/__main__.py`
* **Description:** Provides scriptable terminal access via `-V`/`--version`, `compile` (default subcommand if omitted; supports `--strict` and mutually exclusive `--allow-warn`), `verify` (returns exit code `0` for safe, `2` for flagged risk), `daemon` (`--pynput` / `--win32`), `ui` (`--pynput` / `--win32`), `doctor` (version, `PROMPT_COMPILER_CONFIG`, `config.local.json` status, security policy, audit log path, active hotkey engine, hardware, clipboard, `pynput`, and LLM endpoint diagnostics), and `modes`. Supports positional args, piped `stdin`, `--clip` / `--write-clip` clipboard workflows, best-effort Windows UTF-8 stdio reconfiguration, and clean validation error exit codes.
* **Technologies:** Python stdlib `argparse`.
* **Deployment:** Local CLI (`python pc.py <command>` or `python -m prompt_compiler <command>`).

---

## 4. Data Stores

### 4.1. Configuration & Routing Rules

* **Name:** Primary & Machine-Local JSON Configuration
* **Type:** Flat JSON files (`config.json` and optional gitignored `config.local.json`)
* **Purpose:** Stores default routing mode, preferred model names, LLM server URLs/timeouts/generation parameters (`allow_remote_http: false`, `lan_api_key_env: "LAN_LLM_API_KEY"`), directory tree limits and ignore lists, security gate toggles (`injection_policy: "block"`, `allowed_workspace_roots: []`), global negative constraints, target mode definitions (`coding`, `academic`, `field`), and per-OS hotkey mappings. `config.py` deep-merges `config.local.json` (warning to stderr and falling back cleanly if malformed or non-dict), normalizes invalid backend/policy/numeric/list settings, applies `LAN_LLM_URL` / `PROMPT_COMPILER_CONFIG` overrides at load time, and exposes `inspect_config_sources()` for diagnostics.
* **Key Schemas/Sections:** `llm`, `context`, `security`, `negative_constraints`, `modes.{coding,academic,field}`, `hotkeys.{windows,darwin}`.

### 4.2. Security Audit Telemetry Log

* **Name:** Local Security Audit Log (`logs/security_audit.jsonl`)
* **Type:** Thread-safe rotating JSON Lines (JSONL) flat file (gitignored and Syncthing-ignored, owner-only ACLs via POSIX `0o600` and best-effort Windows `icacls /inheritance:r /grant:r <principal>:(F)` with `CREATE_NO_WINDOW` applied on file creation and rotation only, default 5 MiB size cap with 3 rotated backups via atomic `os.replace`)
* **Purpose:** Records non-blocking security and operational telemetry for `compile` and `verify` events using recursive payload sanitization that strips forbidden raw-content keys (`raw_text`, `prompt`, `clipboard_text`, `api_key`, etc.) and scrubs string values so raw prompts or secrets are never persisted.
* **Key Fields:** `timestamp_utc`, `event` (`compile` | `verify`), `mode`, `backend`, `model`, `had_error_log`, `redact_paths`, `strict`, `redaction_counts`, `warnings`, `triage_risk`, `triage_backend`, `safe`, `risk_level`, `finding_rules`, `elapsed_ms`.

### 4.3. Runtime Session & UI State

* **Name:** Studio Session State (`logs/ui_session.json` + in-memory `StudioAppState`)
* **Type:** Ephemeral local JSON file and thread-safe in-memory ring buffer (`collections.deque(maxlen=40)`)
* **Purpose:** `ui_session.json` stores `{port, token, pid}` so relaunching Studio reuses the active local instance instead of spawning duplicate hotkey listeners. `StudioAppState` holds recent UI/hotkey activity events, cached LLM probe status, and the latest hotkey-compiled prompt payload in memory only.

---

## 5. External Integrations / APIs

* **LM Studio Local Server (Optional):**
  * **Purpose:** Primary local SLM inference for prompt refinement and Tier 2 indirect-injection triage (prefers `Llama-3.2-3B-Instruct`).
  * **Integration Method:** OpenAI-compatible REST API (`GET /v1/models`, `POST /v1/chat/completions`) over localhost HTTP (`127.0.0.1:1234/v1`) using stdlib `urllib.request`.
* **Ollama Local Server (Optional):**
  * **Purpose:** Secondary local SLM fallback if LM Studio is offline (prefers `llama3.2:3b`).
  * **Integration Method:** Ollama REST API (`GET /api/tags`, `POST /api/chat`) over localhost HTTP (`127.0.0.1:11434`).
* **LAN LM Studio Server (Optional):**
  * **Purpose:** Allows a secondary laptop or workstation to offload local SLM inference over the private LAN to a desktop workstation.
  * **Integration Method:** OpenAI-compatible HTTP endpoint configured in `config.local.json` (`llm.lan_lmstudio_url`) or `LAN_LLM_URL`.
* **Native OS Subsystems:**
  * **Purpose:** System clipboard access, global hotkey hooks, hardware/RAM profiling, audio cues, desktop alerts, and Chromium `--app` window launching.
  * **Integration Method:** Python `ctypes`/`winreg`/`winsound` (Windows), `pbpaste`/`pbcopy`/`sysctl`/`sw_vers`/`afplay`/`osascript` (macOS), `wl-clipboard`/`xclip`/`xsel` (Linux), and `subprocess.Popen` for local Chromium binaries.
* **Syncthing (File Sync Layer):**
  * **Purpose:** Synchronizes shared source code, modes, and `config.json` across Windows and macOS machines while excluding OS-specific `.venv/`, `logs/`, and `config.local.json` via `.stignore`.
  * **Integration Method:** Filesystem-level folder sync (no runtime API coupling).

---

## 6. Deployment & Infrastructure

* **Runtime / Hosting Model:** 100% local workstation execution (zero cloud services, zero outbound external API calls, zero telemetry egress). Runs on Windows 10/11 (x86_64) and macOS (Apple Silicon / Intel), with Linux CLI/clipboard support.
* **Environment Isolation:** Per-machine Python virtual environments (`.venv/`) created by `setup_windows.ps1` and `setup_mac.sh`. Chromium `--app` profiles are stored in OS-local cache/AppData paths outside Syncthing (`%LOCALAPPDATA%\PromptCompiler\AppProfile-<browser>` on Windows, `~/Library/Caches/PromptCompiler/AppProfile-<browser>` on macOS).
* **Entrypoint Launchers:**
  * Windows Studio + Hotkeys (windowless): `Launch_Prompt_Compiler_Windows.bat` (`pythonw.exe pc.py ui`)
  * Windows Headless Hotkeys: `Launch_Daemon_Console.bat` (`python.exe pc.py daemon`)
  * macOS Studio + Hotkeys: `Launch_Prompt_Compiler_Mac.command` (`python pc.py ui`)
* **CI/CD Pipeline:** GitHub Actions workflow (`.github/workflows/ci.yml`) runs syntax compilation, shell/PowerShell script validation, public repository hygiene checks (UTF-8 encoding, no hardcoded user paths, no tracked secrets/logs, zero em-dashes in docs/UI), and the full `unittest` suite plus CLI smoke tests across `ubuntu-latest`, `windows-latest`, and `macos-latest` on Python 3.10, 3.12, and 3.13.
* **Monitoring & Logging:** Structured security events in `logs/security_audit.jsonl`, headless UI startup failures in `logs/ui_startup.log`, live UI status pills/activity feed, and CLI diagnostics via `python pc.py doctor`.

---

## 7. Security Considerations

### Authentication & Local Server Hardening (`ui_server.py`)
* **Loopback-Only Binding:** Binds strictly to `127.0.0.1` (never `0.0.0.0`).
* **DNS Rebinding Protection:** Validates the HTTP `Host` header against an exact allowlist (`127.0.0.1:<port>`, `localhost:<port>`); invalid hosts receive `403 Forbidden`.
* **Per-Session Token / CSRF Defense:** Generates a 24-byte CSPRNG session token (`secrets.token_urlsafe(24)`) per launch and protects `logs/ui_session.json` with owner-only file permissions (POSIX `0o600` + best-effort Windows `icacls` with `CREATE_NO_WINDOW` on creation). Initial `GET /?token=<token>` injects the token into `<meta name="pc-token">` and sets an `HttpOnly; SameSite=Strict` `pc_session` cookie for safe browser reloads after URL token scrubbing. Every `/api/*` `GET`/`POST` validates `Origin` and `Sec-Fetch-Site` headers and requires a matching `X-PC-Token` header verified with constant-time `hmac.compare_digest` (cookies alone never authorize `/api/*`).
* **Workspace `cwd` Containment:** `POST /api/compile` validates `cwd` before touching disk. When `security.allowed_workspace_roots` is non-empty, `cwd` must resolve inside a configured root (`is_relative_to`); otherwise `cwd` is restricted to inside the active `app.cwd` or `Path.home()`. Disallowed paths return `403 Forbidden`, and `_discover_cwd_presets()` filters presets through the same policy.
* **Response & Request Hardening:** Sets `Content-Security-Policy`, `X-Frame-Options: DENY`, `Permissions-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on responses; rejects negative/non-numeric `Content-Length`, unsupported `Transfer-Encoding`, and malformed/non-object JSON with `400`, disallowed HTTP methods with `405`, and payloads exceeding 2 MB with `413`; handles broken client pipes cleanly.

### Authorization & Execution Boundaries
* **Policy Modes:** `security.injection_policy` defaults to `"block"` (deny-by-default: raises `SecurityGateError` and aborts compilation on Tier 1 findings or Tier 2 high-risk verdicts). Users can explicitly opt into `"warn"` mode per invocation via `--allow-warn` on CLI, unchecking Strict Mode (`strict: false`) in Studio, or setting `security.injection_policy: "warn"` in `config.local.json`.
* **Least-Privileged Hotkeys:** On Windows, zero-hook Win32 `RegisterHotKey` is the default hotkey engine (avoiding global keyboard hooks unless `--pynput` is explicitly requested or Win32 registration fails).
* **Mode-Aware Redaction:** Secrets, credentials, and personal PII are always redacted by default. Workspace paths and private RFC 1918 IPs remain intact for local IDE/field workflows unless `--redact-paths` or `security.redact_paths_and_ips: true` is enabled for external sharing.
* **Human-in-the-Loop Execution:** `prompt_compiler` never executes generated commands; Tier 3 verification acts as an explicit pre-execution safety gate (`pc.py verify` or `Ctrl+Alt+Shift+V`).

### Data Privacy & Encryption
* **Zero Cloud Processing & Egress Guard:** All cleaning, redaction, context capture, triage, and compilation occur locally or across an explicitly configured private LAN / HTTPS endpoint. `validate_llm_endpoint()` restricts `lmstudio_url` and `ollama_url` to loopback hosts and restricts `lan_lmstudio_url` to loopback, RFC1918, link-local, CGNAT (`100.64.0.0/10`), IPv6 ULA, or `https://` unless `llm.allow_remote_http: true`.
* **Zero-Secret Audit Logs & Owner-Only ACLs:** `audit.py` logs redaction category counts and rule IDs only, never raw secret values or prompt bodies, and restricts `logs/security_audit.jsonl` (plus rotated backups) to owner-only permissions on POSIX (`0o600`) and Windows (`icacls`). Tier 3 finding excerpts pass through `redact_secrets()` before display.
* **LAN Transport & Auth:** Optional `Authorization: Bearer <token>` headers for `lan_lmstudio_url` are read exclusively from the environment variable named by `llm.lan_api_key_env` (default `LAN_LLM_API_KEY`), never stored in config or logs, and never sent to local loopback endpoints. For untrusted networks, use `https://` or tunnel over SSH/WireGuard.

### OWASP LLM Top 10 Threat Model & Known Limitations

| Risk | Defense Layer | Scope & Known Limitations |
| :--- | :--- | :--- |
| **LLM01: Prompt Injection (Direct & Indirect)** | Tier 1 Unicode/confusable/multilingual/hex+encoded-probe heuristics + `CF_HTML`/raw HTML visual-smuggling detection + post-filler-cleanup re-scan + XML/ChatML/Llama-3 neutralization + Tier 2 `<untrusted_data>` isolation & chunked SLM triage with fail-closed invariants | Structural boundaries, HTML/WCAG visual-smuggling inspection, filler-split re-scanning, obfuscation decoding, and Tier 2 triage sharply reduce instruction hijacking from poisoned web pages, voice dumps, and logs, though no prompt delimiter guarantees 100% immunity against novel semantic jailbreaks. |
| **LLM02: Sensitive Info Disclosure** | Tier 1 deterministic regex secret & PII scrubbing + opt-in `--redact-paths` + zero-secret audit logging | Catches standard key prefixes (OpenAI/Anthropic/Stripe/GitHub/AWS/GCP/Slack/HF), JWTs, Bearer tokens, PEM blocks, DSN passwords, secret assignments, emails, phones, credit cards, US SSNs, US ABA routing numbers, and bank account numbers before inference; unstructured custom tokens without recognizable formats still require manual review. |
| **LLM05: Excessive Agency & Insecure Output** | Tier 3 deterministic command, script, SQL, infra, de-obfuscation, echo, and credential-leak verifier | Flags destructive filesystem/disk/script/SQL/cloud operations, RCE/base64/two-step download-exec pipes, obfuscated dynamic eval, PowerShell backtick & Bash quote-split evasions, encoded PowerShell, wrapper echoes, and unredacted secrets before execution; depends on invoking `pc.py verify`, Studio Verify, or `Ctrl+Alt+Shift+V` prior to running untrusted snippets. |

---

## 8. Development & Testing Environment

* **Local Setup Instructions:**
  * **Windows:** Run `.\setup_windows.ps1`, then launch Studio via `.\.venv\Scripts\python.exe pc.py ui` (or double-click `Launch_Prompt_Compiler_Windows.bat`).
  * **macOS:** Run `chmod +x setup_mac.sh && ./setup_mac.sh`, grant **Accessibility** and **Input Monitoring** permissions to Terminal/Python in System Settings, then launch via `./Launch_Prompt_Compiler_Mac.command`.
  * **Diagnostics:** Run `python pc.py doctor` to verify rig detection, clipboard access, `pynput` availability, and LM Studio / Ollama / LAN reachability.
* **Testing Framework:** Python stdlib `unittest`. Run the full suite (83 tests across `tests/test_compiler.py`, `tests/test_security.py`, and `tests/test_ui_server.py`) with:
  ```bash
  python -m unittest discover -s tests -v
  ```
* **Dependencies & Code Quality:**
  * Minimal runtime dependency footprint (`requirements.txt`: `pynput==1.8.2`, `six==1.17.0`); all core security, HTTP, clipboard, and LLM client modules use the Python standard library.
  * Type annotations (`from __future__ import annotations`) and dataclasses are used throughout the package.
  * Public repository hygiene enforces zero hardcoded personal usernames, private paths, or secrets in tracked files.

---

## 9. Future Considerations / Roadmap

Milestones 0 through 6 in [ROADMAP.md](ROADMAP.md) (Git baseline & public hygiene, Tier 1 deterministic gate, Tier 2 `<untrusted_data>` isolation & SLM triage, Tier 3 verifier + JSONL audit log, production hardening + Studio UI security + cross-platform CI, strict least-privilege hardening, and visual smuggling + voice filler-split + multilingual + Tier 3 de-obfuscation hardening) are complete. Planned or candidate next evolutions include:

* **Public Repository Release & Branch Protection:** Configure a Git remote and enable required status checks on the `.github/workflows/ci.yml` matrix for `main`.
* **Studio Configuration & Audit Viewer:** Expose read/edit controls for `config.local.json` overrides and a filterable viewer for `logs/security_audit.jsonl` inside the Studio UI.
* **Packaged Installers / Native Wrappers:** Package signed Windows/macOS app bundles or system tray icons to simplify startup without relying on batch/command scripts.

---

## 10. Project Identification

* **Project Name:** `prompt_compiler` (Context-Aware Prompt Compiler & AI Security Gateway, v1.0.0)
* **Repository URL:** Local Git repository (no remote configured yet)
* **Primary Contact / Team:** Prompt Compiler Maintainers (see repository contributors)
* **Date of Last Update:** `2026-12-24`

---

## 11. Glossary / Acronyms

* **SLM (Small Language Model):** A lightweight local model (such as `Llama-3.2-3B-Instruct` / `llama3.2:3b`) executed on workstation hardware via LM Studio or Ollama for fast prompt synthesis and indirect-injection triage.
* **Fail-Closed:** A security design principle where failures, missing inference servers, malformed JSON verdicts, or contradictory model outputs default to conservative, deterministic enforcement rather than silently allowing untrusted payloads.
* **PII (Personally Identifiable Information):** Personal contact and financial data such as email addresses, phone numbers, credit card numbers, US SSNs, US ABA routing numbers, and bank account numbers scrubbed by Tier 1 before inference.
* **DSN (Data Source Name):** Database or broker connection URI (e.g., `postgresql://user:pass@host/db`) whose embedded password segment is redacted by Tier 1.
* **NFKC (Normalization Form Compatibility Composition):** Unicode normalization applied during Tier 1 scanning to collapse compatibility-equivalent characters prior to regex inspection.
* **Bidi / Unicode Tag Smuggling:** Hiding or reordering prompt-injection instructions using zero-width characters, bidirectional override codepoints (`U+202A..U+202E`), or Unicode Tag characters (`U+E0000..U+E007F`).
* **CSRF (Cross-Site Request Forgery):** Attack where an external webpage attempts unauthorized requests to a local server; mitigated in `ui_server.py` via loopback-only binding, `Host` allowlisting, and per-session `X-PC-Token` verification.
* **CSPRNG (Cryptographically Secure Pseudorandom Number Generator):** Source of randomness (`secrets.token_urlsafe`) used for Studio session tokens.
* **JSONL (JSON Lines):** Newline-delimited JSON format used for append-only telemetry in `logs/security_audit.jsonl`.
* **Target Routing Modes:** Preconfigured persona, objective, output schema, and constraint profiles in `config.json`:
  * `coding`: Software engineering specification mode with strict repository verification rules.
  * `academic`: Academic coursework and research mode enforcing rubric alignment and APA 7th Edition formatting invariants.
  * `field`: Bench and client-machine troubleshooting mode prioritizing read-only triage and backup gates before destructive actions.
* **Syncthing:** Peer-to-peer file synchronization tool used to keep `prompt_compiler` rules and source aligned across Windows and macOS workstations while ignoring machine-local state via `.stignore`.
