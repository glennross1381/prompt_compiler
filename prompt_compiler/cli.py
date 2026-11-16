"""Command-line interface for compiling prompts, security verification, diagnostics, and daemon control."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .audit import record_security_event
from .clipboard import get_clipboard, set_clipboard
from .compiler import compile_prompt
from .config import DEFAULT_CONFIG_PATH, load_config
from .env_context import detect_installed_tools, detect_machine_profile
from .hotkey_daemon import run_hotkey_daemon
from .llm_backend import probe_lmstudio, probe_ollama
from .routing import available_modes
from .tier1_regex import SecurityGateError
from .tier3_verifier import verify_model_output


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="prompt-compiler",
        description="Local Context-Aware Prompt Compiler (3-tier security pipeline + XML spec + failover).",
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
    p_comp.add_argument("--strict", action="store_true", help="Block compilation if prompt-injection heuristics trigger.")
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
    p_daemon.add_argument("--win32", action="store_true", help="Use zero-dependency Win32 RegisterHotKey on Windows.")

    sub.add_parser("doctor", help="Inspect rig detection, clipboard, and local LLM servers.")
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
    cfg = load_config()
    raw_text, clip_text = _resolve_text_input(args.text, args.clip)

    if not raw_text or not raw_text.strip():
        print("Error: No input text provided (pass text, pipe stdin, or copy text to clipboard).", file=sys.stderr)
        return 1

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
            strict=True if args.strict else None,
        )
    except SecurityGateError as exc:
        print(f"Blocked by security gate: {exc}", file=sys.stderr)
        return 2

    if args.write_clip or args.clip:
        set_clipboard(result.xml)

    print(result.xml)
    if not args.quiet:
        err_tag = " | +untrusted_data" if result.had_error_log else ""
        redacted_total = sum(result.redaction_counts.values())
        sec_tag = f" | redacted={redacted_total}" if redacted_total else ""
        warn_tag = f" | warnings={','.join(result.security_warnings)}" if result.security_warnings else ""
        clip_tag = " | copied_to_clipboard" if (args.write_clip or args.clip) else ""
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
    cfg = load_config()
    llm_cfg = cfg.get("llm", {})
    preferred = str(cfg.get("preferred_model", "Llama-3.2-3B-Instruct"))
    timeout = float(llm_cfg.get("probe_timeout_sec", 0.45))

    machine = detect_machine_profile()
    tools = detect_installed_tools()
    lms_url = str(llm_cfg.get("lmstudio_url", "http://127.0.0.1:1234/v1"))
    ol_url = str(llm_cfg.get("ollama_url", "http://127.0.0.1:11434"))
    lan_url = str(llm_cfg.get("ryzen_lan_lmstudio_url", "")).strip()

    lms_model = probe_lmstudio(lms_url, preferred, timeout=timeout)
    ol_model = probe_ollama(ol_url, str(llm_cfg.get("ollama_model", "llama3.2:3b")), timeout=timeout)
    lan_model = probe_lmstudio(lan_url, preferred, timeout=timeout) if lan_url else None

    try:
        import pynput  # noqa: F401
        pynput_status = "installed"
    except ImportError:
        pynput_status = "missing (Win32 native RegisterHotKey still works on Windows)"

    try:
        _ = get_clipboard()
        clip_status = "ok"
    except Exception as exc:
        clip_status = f"error: {exc}"

    print(f"Config:      {DEFAULT_CONFIG_PATH}")
    print(f"Rig:         {machine['rig']} ({machine['hostname']})")
    print(f"OS / CPU:    {machine['os']} | {machine['cpu']} | {machine['ram']}")
    print(f"Tools:       {', '.join(tools) if tools else 'none'}")
    print(f"Clipboard:   {clip_status}")
    print(f"pynput:      {pynput_status}")
    print(f"LM Studio:   {lms_url} -> {lms_model or 'OFFLINE (start LM Studio local server on port 1234)'}")
    print(f"Ollama:      {ol_url} -> {ol_model or 'OFFLINE'}")
    if lan_url:
        print(f"Ryzen LAN:   {lan_url} -> {lan_model or 'OFFLINE'}")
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
    raw_args = list(sys.argv[1:] if argv is None else argv)
    known_cmds = {"compile", "verify", "daemon", "doctor", "modes", "-h", "--help"}
    if raw_args and raw_args[0] not in known_cmds:
        raw_args = ["compile", *raw_args]
    elif not raw_args:
        raw_args = ["compile", "--clip"]

    parser = _build_parser()
    args = parser.parse_args(raw_args)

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
            prefer_native_win32=bool(args.win32),
        )
    if args.command == "doctor":
        return _cmd_doctor()
    if args.command == "modes":
        return _cmd_modes()
    parser.print_help()
    return 0
