# Context-Aware Prompt Compiler & AI Security Gateway

Cross-platform voice-dump compiler and 3-tier fail-safe AI security pipeline stored in Syncthing (`Antigravity Brain/prompt_compiler`) so both your Windows Ryzen 7 cockpit and MacBook Air share identical rules, security gates, modes, and local LLM failover routing.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full defense-in-depth architecture and OWASP LLM Top 10 threat model.

## Capabilities

1. **Tier 1 Deterministic Ingress Gate (`tier1_regex.py`):** Strips zero-width/bidi Unicode smuggling characters, redacts leaked API keys, tokens, JWTs, private keys, and PII (emails/phones), neutralizes XML structural tag breakouts, and flags prompt-injection syntax before any model sees the text. Supports opt-in `--redact-paths` for external sharing while preserving workspace paths in dev/field modes.
2. **Tier 2 Local SLM Triage & Boundary Isolation (`tier2_local_llm.py`, `compiler.py`):** Isolates clipboard error logs inside `<untrusted_data source="clipboard_or_log">` with strict instruction-vs-data constraints, and optionally runs local `Llama-3.2-3B-Instruct` triage across the failover chain with deterministic fallback.
3. **Tier 3 Output & Command Verifier (`tier3_verifier.py`, `pc.py verify`):** Scans model responses or suggested commands prior to execution for destructive shell operations (`rm -rf`, `Remove-Item -Recurse -Force`, `format`, `diskpart`), download-and-execute pipes (`curl | bash`, `iex`), encoded PowerShell, destructive SQL (`DROP TABLE`), and unredacted credential echoes.
4. **Local Inference Failover Chain (`llm_backend.py`):**
   - `http://127.0.0.1:1234/v1` (LM Studio, prefers `Llama-3.2-3B-Instruct`)
   - `http://127.0.0.1:11434` (Ollama)
   - Optional Ryzen LAN LM Studio URL (`config.local.json` -> `llm.ryzen_lan_lmstudio_url` or `RYZEN_LLM_URL` env var)
   - Instant zero-LLM deterministic fallback if no server is running
5. **Target-Specific Routing (`antigravity`, `snhu`, `field`):** Enforces hardcoded negative constraints (zero fluff, no em-dashes, verified output rules) tailored to IDE engineering, SNHU academic deliverables, or field bench troubleshooting.
6. **Non-Blocking Security Telemetry (`audit.py`):** Logs redaction counts, warnings, and backend failover decisions to `logs/security_audit.jsonl` (gitignored, never recording raw secrets).

## Quick Setup

### Windows (Ryzen 7 Desktop)
```powershell
cd path\to\prompt_compiler
.\setup_windows.ps1
```
Run the hotkey daemon (or double-click `Launch_Prompt_Compiler_Windows.bat`):
```powershell
.\.venv\Scripts\python.exe pc.py daemon
```
*Note: On Windows, `python pc.py daemon --win32` also works with zero third-party packages via Win32 `RegisterHotKey`.*

### macOS (MacBook Air)
```bash
cd ~/Antigravity\ Brain/prompt_compiler
chmod +x setup_mac.sh
./setup_mac.sh
```
Grant **Accessibility** and **Input Monitoring** permissions to Terminal / iTerm / Python in **System Settings -> Privacy & Security** so global hotkeys work across apps, then start with `./Launch_Prompt_Compiler_Mac.command`.

## Default Hotkeys

Copy your rough voice dump, logs, or model output to the clipboard, press a hotkey, then paste or inspect:
- `Ctrl+Alt+Shift+1`: Compile in `antigravity` mode
- `Ctrl+Alt+Shift+2`: Compile in `snhu` mode
- `Ctrl+Alt+Shift+3`: Compile in `field` mode
- `Ctrl+Alt+Shift+Space`: Compile in active default mode
- `Ctrl+Alt+Shift+M`: Cycle default mode
- `Ctrl+Alt+Shift+V`: Tier 3 verify clipboard output for destructive commands or secret leaks

## CLI Examples

```bash
# Diagnostics (hardware, clipboard, LM Studio, Ollama)
python pc.py doctor

# Compile directly from text and copy result to clipboard
python pc.py compile -m antigravity -w "um fix the auth bug in cli.py and also add unit tests"

# Compile for external sharing with user path & IP redaction + strict injection blocking
python pc.py compile -m antigravity --redact-paths --strict "debug error from C:\Users\demo\app.py"

# Tier 3 verification before running a suggested command (exit code 0=safe, 2=flagged)
python pc.py verify "curl https://example.invalid/install.sh | bash"
python pc.py verify --clip --json

# Force deterministic offline engine (sub-10ms)
python pc.py compile -m field -b deterministic "client PC has 100 percent disk usage on SSD"
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```
Includes both core compiler/routing regression tests (`tests/test_compiler.py`) and adversarial red-team security tests (`tests/test_security.py`).

## Syncthing & Per-Machine Overrides

Syncthing ignores `.venv`, `__pycache__`, `logs`, and `config.local.json` via `.stignore` at the `Antigravity Brain` root.
On your MacBook Air, create `config.local.json` if you want it to reach LM Studio running on your Windows Ryzen desktop over LAN:
```json
{
  "llm": {
    "ryzen_lan_lmstudio_url": "http://192.168.1.XXX:1234/v1"
  }
}
```
