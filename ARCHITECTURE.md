# Architecture: Resilient Local AI Security Gateway (`prompt_compiler`)

## 1. Design Philosophy

**Deterministic Fail-Closed Safety, LLM-Enhanced Intelligence.**

Every pipeline layer operates deterministically offline with zero external runtime dependencies. Local small language models (SLMs) and LAN inference servers upgrade semantic triage and prompt synthesis when reachable, never as a single point of failure.

---

## 2. Implemented 3-Tier Defense-in-Depth Pipeline

`prompt_compiler` exposes a cross-platform CLI (`pc.py`), global hotkey daemon (`prompt_compiler/hotkey_daemon.py`), and 3-tier local failover security architecture:

```text
Untrusted Input / Clipboard Logs
        |
        v
[Tier 1: tier1_regex.py (0ms Deterministic Ingress Gate)]
  - Strip invisible/bidi Unicode & ASCII control chars
  - Scrub leaked API keys, tokens, JWTs, private keys, and PII
  - Opt-in path/IP redaction (--redact-paths) for external sharing
  - Flag injection patterns & neutralize structural XML tags
        |
        v
[env_context.py]       Detect host rig, tools, directory tree, hints, error logs
        |
        v
[Tier 2: tier2_local_llm.py + llm_backend.py]
  - Isolate clipboard/error logs inside <untrusted_data source="clipboard_or_log">
  - Run optional Llama-3.2-3B-Instruct indirect-injection triage (JSON verdict)
  - Failover chain:
      1. Local LM Studio (127.0.0.1:1234/v1, Llama-3.2-3B-Instruct)
      2. Local Ollama (127.0.0.1:11434)
      3. Ryzen LAN LM Studio (config.local.json / RYZEN_LLM_URL)
      4. Deterministic Rule Engine (compile_deterministic / Tier 1 floor)
        |
        v
[compiler.py + audit.py]
  - Emit <role>, <context>, <constraints>, <task>, <output_format>
  - Append non-blocking JSONL telemetry (counts/verdicts only) to logs/security_audit.jsonl
        |
        v
   Target Model (Antigravity IDE / Frontier UI / API)
        |
        v
[Tier 3: tier3_verifier.py (pc.py verify / Ctrl+Alt+Shift+V)]
  - Scan model output or suggested commands before manual execution
  - Flag destructive shell ops, download-execute pipes, encoded PowerShell,
    destructive SQL, wrapper echoes, and unredacted secret leaks
```

### Resilience & Compatibility Mechanisms
* **Inference Failover:** Fast TCP pre-check (`_is_tcp_open`) avoids blocking on closed local ports before falling through the backend chain.
* **Hotkey Failover:** Uses `pynput` cross-platform and falls back to zero-dependency Win32 `RegisterHotKey` on Windows.
* **Mode-Aware Redaction:** Secrets, tokens, private keys, and personal PII are always redacted; workspace paths and RFC 1918 IPs stay intact by default so `antigravity` and `field` modes work normally unless `--redact-paths` is specified.
* **Cross-Machine Sync:** Shared config and rules via Syncthing with machine-local overrides in `config.local.json` (gitignored and `.stignore`d).

---

## 3. Threat Model & Known Limitations (OWASP LLM Top 10)

| Risk | Defense Layer | Scope & Known Limitations |
| :--- | :--- | :--- |
| **LLM01: Prompt Injection (Direct & Indirect)** | Tier 1 heuristics + Unicode stripping + Tier 2 `<untrusted_data>` isolation + SLM triage | Structural XML boundaries and Tier 2 triage reduce instruction hijacking from copied logs, though no prompt delimiter guarantees 100% immunity against novel semantic jailbreaks. |
| **LLM02: Sensitive Info Disclosure** | Tier 1 regex secret & PII scrubbing | Catches standard key prefixes, JWTs, PEM blocks, secret assignments, emails, and phones before inference; unstructured custom tokens without recognizable formats require manual review. |
| **LLM05: Excessive Agency & Insecure Output** | Tier 3 deterministic command & echo verifier | Flags known destructive commands, RCE pipes, and credential echoes before execution; requires running `pc.py verify` (or `Ctrl+Alt+Shift+V`) prior to running untrusted snippets. |

---

## 4. Module Map

* `prompt_compiler/tier1_regex.py`: Tier 1 deterministic Unicode cleaner, secret/PII scrubber, XML breakout neutralizer, and injection detector.
* `prompt_compiler/tier2_local_llm.py`: Tier 2 local SLM triage classifier with fail-closed deterministic fallback.
* `prompt_compiler/tier3_verifier.py`: Tier 3 pre-execution output/command scanner.
* `prompt_compiler/audit.py`: Non-blocking JSONL security audit telemetry (`logs/security_audit.jsonl`).
* `prompt_compiler/cleaner.py`: Voice-filler removal, em-dash elimination, and XML tag extraction.
* `prompt_compiler/llm_backend.py`: Shared LM Studio -> Ollama -> Ryzen LAN -> deterministic failover client.
* `prompt_compiler/compiler.py`: Top-level orchestrator tying Tier 1, environment collection, Tier 2 isolation/triage, compilation, and audit logging together.
* `prompt_compiler/cli.py` & `prompt_compiler/hotkey_daemon.py`: CLI (`compile`, `verify`, `daemon`, `doctor`, `modes`) and global hotkey triggers.
