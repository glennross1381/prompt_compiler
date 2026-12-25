# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

Please do **not** open a public GitHub issue with exploit details, real credentials, or private prompt data.

Use GitHub's private vulnerability reporting form instead:
- https://github.com/glennross1381/prompt_compiler/security/advisories/new

If private reporting is not available on your view, open a minimal issue asking for a private channel without including sensitive details.

### What to Include

- Affected component or tier (for example: `tier1_regex.py`, `tier2_local_llm.py`, `tier3_verifier.py`, `ui_server.py`, or `llm_backend.py`)
- OS, Python version, and commit SHA or release tag
- Minimal reproduction steps using synthetic/dummy data only (never real API keys, tokens, or personal data)
- Expected behavior versus observed behavior

### Response Expectations

This is a solo-maintained open-source project. Reports are reviewed on a best-effort basis, and confirmed issues affecting `1.0.x` will be fixed with regression tests added to `tests/`.

## Security Boundaries & Known Limitations

For the full defense-in-depth architecture and OWASP LLM Top 10 threat model, see [ARCHITECTURE.md](ARCHITECTURE.md).

Key design guarantees and out-of-scope caveats:

- **Deny-by-default ingress policy:** `security.injection_policy` defaults to `"block"`. Passing `--allow-warn` on the CLI or unchecking strict mode in Studio intentionally relaxes blocking to warnings for that invocation.
- **Loopback-only Studio UI:** `ui_server.py` binds strictly to `127.0.0.1` with exact `Host` validation, `Origin` / `Sec-Fetch-Site` checks, and a per-session CSPRNG `X-PC-Token` verified in constant time. Local processes running under the same OS user account are outside the Studio threat boundary.
- **LLM egress guards:** Local LM Studio and Ollama URLs are restricted to loopback addresses. Optional LAN inference (`llm.lan_lmstudio_url` / `LAN_LLM_URL`) is restricted to loopback, private LAN ranges, or `https://` unless `llm.allow_remote_http` is explicitly set to `true`.
- **Owner-only local logs:** `logs/security_audit.jsonl` records category counts and rule IDs only (never raw prompts or secret values) and applies owner-only permissions on POSIX (`0o600`) and best-effort Windows `icacls`.
- **Heuristic limits:** Deterministic rules, HTML visual-smuggling inspection, and optional local SLM triage reduce prompt-injection and credential-leak risk, but no prompt delimiter guarantees 100% immunity against novel semantic jailbreaks or unrecognized custom secret formats.
- **Human-in-the-loop execution:** `prompt_compiler` never executes generated commands. Tier 3 verification (`pc.py verify`, Studio Verify, or `Ctrl+Alt+Shift+V`) only helps you inspect output before running it yourself.
