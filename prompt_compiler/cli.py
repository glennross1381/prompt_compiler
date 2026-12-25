"""Command-line interface for compiling prompts, security verification, diagnostics, and daemon control."""

from __future__ import annotations

import argparse
import inspect
import json
import platform
import sys
from pathlib import Path

from . import __version__
from .audit import record_security_event, resolve_audit_log_path
from .clipboard import get_clipboard, get_clipboard_html, set_clipboard
from .compiler import compile_prompt
from .config import inspect_config_sources, load_config
from .env_context import detect_installed_tools, detect_machine_profile, looks_like_error_log
from .hotkey_daemon import run_hotkey_daemon
from .llm_backend import (
    get_lan_bearer_token,
    probe_lan_lmstudio,
    probe_lmstudio,
    probe_ollama,
)
from .routing import available_modes
from .tier1_regex import SecurityGateError
from .tier3_verifier import verify_model_output
from .ui_server import DEFAULT_UI_PORT, launch_ui_app


def _configure_console_utf8() -> None:
    """Best-effort UTF-8 stdout/stderr configuration for Windows legacy consoles."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        encoding = getattr(stream, "encoding", None)
        if callable(reconfigure) and encoding and encoding.lower().replace("-", "") != "utf8":
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="prompt-compiler",
        description="Local Context-Aware Prompt Compiler (3-tier security pipeline + XML spec + failover).",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    sub = parser.add_subparsers(dest="command")

    p_comp = sub.add_parser("compile", help="Compile text, stdin, or clipboard into an XML prompt.")
    p_comp.add_argument("text", nargs="*", help="Voice dump or rough prompt text.")
    p_comp.add_argument("-m", "--mode", help="Target routing mode (antigravity, snhu, field).")
    p_comp.add_argument("-c", "--clip", action="store_true", help="Read input from clipboard.")
    p_comp.add_argument("-w", "--write-clip", action="store_true", help="Copy compiled XML to clipboard.")
    p_comp.add_argument("--cwd", type=Path, default=None, help="Override workspace directory for tree/hints.")
    p_comp.add_argument("-e", "--error", default=None, help="Error log file path or raw error string.")
    p_comp.add_argument("-b", "--backend", default=None, help="auto | lmstudio | ollama | lan | deterministic")
    p_comp.add_argument("--no-tree", action="store_true", help="Omit directory tree injection.")
    p_comp.add_argument("--redact-paths", action="store_true", help="Scrub user home paths and non-loopback IPv4s.")
    sec_group = p_comp.add_mutually_exclusive_group()
    sec_group.add_argument("--strict", action="store_true", help="Block compilation if prompt-injection heuristics trigger (default).")
    sec_group.add_argument("--allow-warn", action="store_true", help="Allow warning-only mode instead of blocking on injection triggers.")
    p_comp.add_argument("--quiet", action="store_true", help="Print only compiled XML without status footer.")

    p_verify = sub.add_parser(
        "verify",
        help="Tier 3 verification: inspect LLM output or commands for destructive actions and credential leaks.",
    )
    p_verify.add_argument("text", nargs="*", help="Model response or command text to inspect.")
    p_verify.add_argument("-c", "--clip", action="store_true", help="Read text to verify from clipboard.")
    p_verify.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    p_verify.add_argument("--quiet", action="store_true", help="Suppress output when safe; exit code reflects status.")

    p_daemon = sub.add_parser("daemon", help="Start the global clipboard hotkey daemon.")
    p_daemon.add_argument("-m", "--mode", default=None, help="Initial default mode.")
    p_daemon.add_argument("--cwd", type=Path, default=None, help="Workspace root for context injection.")
    p_daemon.add_argument("-b", "--backend", default=None, help="Force backend (auto, lmstudio, ollama, deterministic).")
    p_daemon.add_argument("--no-notify", action="store_true", help="Disable desktop notifications.")
    p_daemon.add_argument("--win32", action="store_true", help="Use zero-hook Win32 RegisterHotKey on Windows (default on Windows).")
    p_daemon.add_argument("--pynput", action="store_true", help="Use pynput global keyboard hook instead of Win32 RegisterHotKey on Windows.")

    p_ui = sub.add_parser("ui", help="Launch the visual Prompt Compiler Studio window with background hotkeys.")
    p_ui.add_argument("--cwd", type=Path, default=None, help="Initial workspace folder.")
    p_ui.add_argument("--port", type=int, default=DEFAULT_UI_PORT, help="Preferred local loopback port.")
    p_ui.add_argument("--no-browser", action="store_true", help="Start server and print URL without opening a window.")
    p_ui.add_argument("--keep-alive", action="store_true", help="Keep hotkeys running after closing the window.")
    p_ui.add_argument("--win32", action="store_true", help="Use zero-hook Win32 RegisterHotKey on Windows (default on Windows).")
    p_ui.add_argument("--pynput", action="store_true", help="Use pynput global keyboard hook instead of Win32 RegisterHotKey on Windows.")

    sub.add_parser("doctor", help="Inspect rig detection, clipboard, security policy, and local LLM servers.")
    sub.add_parser("modes", help="List configured routing modes and negative constraints.")
    return parser


def _resolve_text_input(text_parts: list[str], from_clip: bool) -> tuple[str, str]:
    """Resolve input from clipboard, positional args, or piped stdin."""
    try:
        clip_text = get_clipboard()
    except Exception:
        clip_text = ""

    raw_text = " ".join(text_parts).strip()
    if from_clip:
        raw_text = clip_text
    elif not raw_text and not sys.stdin.isatty():
        raw_text = sys.stdin.read()
    elif not raw_text:
        raw_text = clip_text
    return raw_text, clip_text


def _cmd_compile(args: argparse.Namespace) -> int:
    if args.cwd is not None:
        try:
            valid_cwd = args.cwd.exists() and args.cwd.is_dir()
        except OSError:
            valid_cwd = False
        if not valid_cwd:
            print(f"Error: Workspace directory does not exist: {args.cwd}", file=sys.stderr)
            return 1

    cfg = load_config()
    raw_text, clip_text = _resolve_text_input(args.text, args.clip)

    if not raw_text or not raw_text.strip():
        print("Error: No input text provided (pass text, pipe stdin, or copy text to clipboard).", file=sys.stderr)
        return 1

    text_from_args = bool(" ".join(args.text).strip())
    used_clipboard_prompt = bool(args.clip or (not text_from_args and sys.stdin.isatty()))
    uses_clipboard_error = bool(
        not args.error and clip_text and clip_text.strip() and looks_like_error_log(clip_text)
    )
    clip_html = get_clipboard_html() if (used_clipboard_prompt or uses_clipboard_error) else ""

    if args.strict:
        strict_override: bool | None = True
    elif args.allow_warn:
        strict_override = False
    else:
        strict_override = None

    try:
        result = compile_prompt(
            raw_text=raw_text,
            mode=args.mode,
            cwd=args.cwd,
            clipboard_text=clip_text,
            explicit_error=args.error,
            backend=args.backend,
            include_tree=False if args.no_tree else None,
            cfg=cfg,
            redact_paths=True if args.redact_paths else None,
            strict=strict_override,
            clipboard_html=clip_html or None,
        )
    except SecurityGateError as exc:
        print(f"Blocked by security gate: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    copied = False
    if args.write_clip or args.clip:
        try:
            set_clipboard(result.xml)
            copied = True
        except Exception as exc:
            print(f"Warning: Clipboard write failed: {exc}", file=sys.stderr)

    print(result.xml)
    if not args.quiet:
        err_tag = " | +untrusted_data" if result.had_error_log else ""
        redacted_total = sum(result.redaction_counts.values())
        sec_tag = f" | redacted={redacted_total}" if redacted_total else ""
        warn_tag = f" | warnings={','.join(result.security_warnings)}" if result.security_warnings else ""
        clip_tag = " | copied_to_clipboard" if copied else ""
        print(
            f"\n<!-- compiled: mode={result.mode} | backend={result.backend}:{result.model} | "
            f"{result.elapsed_ms}ms{err_tag}{sec_tag}{warn_tag}{clip_tag} -->",
            file=sys.stderr,
        )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    cfg = load_config()
    raw_text, _ = _resolve_text_input(args.text, args.clip)
    if not raw_text or not raw_text.strip():
        print("Error: No text provided to verify (pass text, pipe stdin, or use --clip).", file=sys.stderr)
        return 1

    res = verify_model_output(raw_text)
    record_security_event(
        "verify",
        {
            "safe": res.safe,
            "risk_level": res.risk_level,
            "finding_rules": [f.rule_id for f in res.findings],
            "elapsed_ms": res.elapsed_ms,
        },
        cfg,
    )

    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
    elif res.safe:
        if not args.quiet:
            print(f"SAFE (0 findings | {res.elapsed_ms}ms)")
    else:
        print(f"RISK [{res.risk_level.upper()}] ({len(res.findings)} finding(s) | {res.elapsed_ms}ms):")
        for item in res.findings:
            print(f"  - [{item.severity.upper()}] {item.rule_id}: {item.description} | match: {item.excerpt}")

    return 0 if res.safe else 2


def _cmd_doctor() -> int:
    sources = inspect_config_sources()
    cfg = load_config()
    llm_cfg = cfg.get("llm", {})
    sec_cfg = cfg.get("security", {})
    preferred = str(cfg.get("preferred_model", "Llama-3.2-3B-Instruct"))
    timeout = float(llm_cfg.get("probe_timeout_sec", 0.45))

    machine = detect_machine_profile()
    tools = detect_installed_tools()
    lms_url = str(llm_cfg.get("lmstudio_url", "http://127.0.0.1:1234/v1"))
    ol_url = str(llm_cfg.get("ollama_url", "http://127.0.0.1:11434"))
    lan_url = str(llm_cfg.get("ryzen_lan_lmstudio_url", "")).strip()

    lms_model = probe_lmstudio(lms_url, preferred, timeout=timeout)
    ol_model = probe_ollama(ol_url, str(llm_cfg.get("ollama_model", "llama3.2:3b")), timeout=timeout)
    lan_token = get_lan_bearer_token(cfg)
    lan_model = (
        probe_lan_lmstudio(
            lan_url,
            preferred,
            timeout=timeout,
            allow_remote_http=bool(llm_cfg.get("allow_remote_http", False)),
            bearer_token=lan_token,
        )
        if lan_url
        else None
    )

    is_windows = platform.system() == "Windows"
    try:
        import pynput  # noqa: F401
        pynput_status = (
            "installed (fallback; native Win32 RegisterHotKey is default on Windows)"
            if is_windows
            else "installed"
        )
    except ImportError:
        pynput_status = (
            "missing (optional; native Win32 RegisterHotKey is default on Windows)"
            if is_windows
            else "missing (install pynput for global hotkeys)"
        )

    try:
        _ = get_clipboard()
        clip_status = "ok"
    except Exception as exc:
        clip_status = f"error: {exc}"

    cfg_note = " (env: PROMPT_COMPILER_CONFIG)" if sources["env_override"] else ""
    if sources["local_override_loaded"]:
        local_status = f"{sources['local_override_path']} (loaded)"
    elif sources["local_override_exists"]:
        local_status = f"{sources['local_override_path']} (INVALID, ignored: {sources['local_override_error']})"
    else:
        local_status = f"{sources['local_override_path']} (not present)"

    sec_summary = (
        f"injection_policy={sec_cfg.get('injection_policy', 'block')} | "
        f"redact_secrets={'on' if sec_cfg.get('redact_secrets', True) else 'off'} | "
        f"redact_pii={'on' if sec_cfg.get('redact_pii', True) else 'off'} | "
        f"redact_paths={'on' if sec_cfg.get('redact_paths_and_ips', False) else 'off'} | "
        f"tier2_triage={'on' if sec_cfg.get('enable_tier2_triage', True) else 'off'}"
    )
    audit_path = resolve_audit_log_path(cfg)
    audit_state = "enabled" if sec_cfg.get("audit_log_enabled", True) else "disabled"

    print(f"Version:     {__version__}")
    print(f"Config:      {sources['config_path']}{cfg_note}")
    print(f"Local cfg:   {local_status}")
    print(f"Security:    {sec_summary}")
    print(f"Audit log:   {audit_path} ({audit_state})")
    print(f"Rig:         {machine['rig']} ({machine['hostname']})")
    print(f"OS / CPU:    {machine['os']} | {machine['cpu']} | {machine['ram']}")
    print(f"Tools:       {', '.join(tools) if tools else 'none'}")
    print(f"Clipboard:   {clip_status}")
    print(f"Hotkeys:     {'Win32 RegisterHotKey (default)' if is_windows else 'pynput'} | pynput: {pynput_status}")
    print(f"Backend cfg: {llm_cfg.get('backend', 'auto')} (preferred: {preferred})")
    print(f"LM Studio:   {lms_url} -> {lms_model or 'OFFLINE (start LM Studio local server on port 1234)'}")
    print(f"Ollama:      {ol_url} -> {ol_model or 'OFFLINE'}")
    if lan_url:
        lan_note = " (env: RYZEN_LLM_URL)" if sources["ryzen_lan_env"] else ""
        auth_note = " | bearer=set" if lan_token else " | bearer=unset"
        print(f"Ryzen LAN:   {lan_url}{lan_note}{auth_note} -> {lan_model or 'OFFLINE'}")
    print("Fallback:    deterministic rule-engine READY")
    return 0


def _cmd_modes() -> int:
    cfg = load_config()
    print("Target Modes:")
    for name in available_modes(cfg):
        m = cfg["modes"][name]
        print(f"  - {name}: {m.get('label', name)}: {m.get('objective', '')}")
    print("\nHardcoded Negative Constraints:")
    for item in cfg.get("negative_constraints", []):
        print(f"  - {item}")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    _configure_console_utf8()
    raw_args = list(sys.argv[1:] if argv is None else argv)
    known_cmds = {
        "compile",
        "verify",
        "daemon",
        "ui",
        "doctor",
        "modes",
        "-h",
        "--help",
        "-V",
        "--version",
    }
    if raw_args and raw_args[0] not in known_cmds:
        raw_args = ["compile", *raw_args]
    elif not raw_args:
        raw_args = ["compile", "--clip"]

    parser = _build_parser()
    args = parser.parse_args(raw_args)

    try:
        if args.command == "compile":
            return _cmd_compile(args)
        if args.command == "verify":
            return _cmd_verify(args)
        if args.command == "daemon":
            return run_hotkey_daemon(
                mode=args.mode,
                cwd=args.cwd,
                backend=args.backend,
                notify_enabled=False if args.no_notify else None,
                prefer_native_win32=True if args.win32 else None,
                prefer_pynput=bool(args.pynput),
            )
        if args.command == "ui":
            if not (0 <= args.port <= 65535):
                print(f"Error: Invalid port {args.port}. Must be between 0 and 65535.", file=sys.stderr)
                return 1
            ui_kwargs: dict[str, object] = {
                "cwd": args.cwd,
                "port": args.port,
                "no_browser": bool(args.no_browser),
                "keep_alive": bool(args.keep_alive),
                "prefer_native_win32": True if args.win32 else (not bool(args.pynput)),
            }
            if "prefer_pynput" in inspect.signature(launch_ui_app).parameters:
                ui_kwargs["prefer_pynput"] = bool(args.pynput)
            return launch_ui_app(**ui_kwargs)
        if args.command == "doctor":
            return _cmd_doctor()
        if args.command == "modes":
            return _cmd_modes()
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    parser.print_help()
    return 0
