"""Cross-platform global hotkey daemon with pynput and zero-dep Win32 fallback."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import platform
import threading
import time
from pathlib import Path
from typing import Any

from .audit import record_security_event
from .clipboard import get_clipboard, set_clipboard
from .compiler import compile_prompt, is_already_compiled
from .config import load_config
from .notify import beep_feedback, notify_desktop
from .routing import available_modes
from .tier1_regex import SecurityGateError
from .tier3_verifier import verify_model_output

_WIN_MODIFIERS = {
    "<ctrl>": 0x0002,
    "<alt>": 0x0001,
    "<shift>": 0x0004,
    "<cmd>": 0x0008,
    "<win>": 0x0008,
}
_WIN_SPECIAL_VK = {
    "space": 0x20,
    "enter": 0x0D,
    "return": 0x0D,
    "tab": 0x09,
}


def _parse_win_hotkey(combo: str) -> tuple[int, int]:
    """Convert '<ctrl>+<alt>+<shift>+1' or '<space>' to Win32 (modifiers, vk) pair."""
    mods = 0x4000  # MOD_NOREPEAT prevents duplicate triggers on held keys.
    vk = 0
    for part in combo.lower().split("+"):
        token = part.strip()
        bare = token.strip("<>")
        if token in _WIN_MODIFIERS:
            mods |= _WIN_MODIFIERS[token]
        elif bare in _WIN_SPECIAL_VK:
            vk = _WIN_SPECIAL_VK[bare]
        elif len(token) == 1 and token.isalnum():
            vk = ord(token.upper())
        elif bare.startswith("f") and bare[1:].isdigit():
            f_num = int(bare[1:])
            if 1 <= f_num <= 24:
                vk = 0x70 + (f_num - 1)
        else:
            raise ValueError(f"Unsupported hotkey token '{token}' in '{combo}'")
    if vk == 0:
        raise ValueError(f"No virtual key found in hotkey '{combo}'")
    return mods, vk


class DaemonState:
    """Thread-safe controller handling hotkey actions and mode cycling."""

    def __init__(
        self,
        cfg: dict[str, Any],
        default_mode: str | None = None,
        cwd: Path | None = None,
        backend: str | None = None,
        notify_enabled: bool | None = None,
    ) -> None:
        self.cfg = cfg
        self.modes = available_modes(cfg)
        self.active_mode = (default_mode or cfg.get("default_mode") or "antigravity").lower()
        if self.active_mode not in self.modes and self.modes:
            self.active_mode = self.modes[0]
        self.cwd = cwd or Path.cwd()
        self.backend = backend
        hk_cfg = cfg.get("hotkeys", {})
        self.notify_enabled = hk_cfg.get("notify", True) if notify_enabled is None else notify_enabled
        self.beep_enabled = bool(hk_cfg.get("beep", True))
        self._lock = threading.Lock()
        self._last_trigger = 0.0

    def cycle_mode(self) -> None:
        """Advance active default mode to the next configured mode."""
        with self._lock:
            if not self.modes:
                return
            idx = self.modes.index(self.active_mode) if self.active_mode in self.modes else -1
            self.active_mode = self.modes[(idx + 1) % len(self.modes)]
            mode_now = self.active_mode
        print(f"[mode] Active default mode switched to: {mode_now}", flush=True)
        if self.beep_enabled:
            beep_feedback(True)
        notify_desktop("Prompt Compiler", f"Active mode: {mode_now}", self.notify_enabled)

    def trigger_compile(self, mode: str | None = None) -> None:
        """Read clipboard, compile to XML for the selected mode, and write back to clipboard."""
        now = time.monotonic()
        with self._lock:
            if now - self._last_trigger < 0.35:
                return
            self._last_trigger = now
            target_mode = mode or self.active_mode

        try:
            raw = get_clipboard()
        except Exception as exc:
            print(f"[error] Clipboard read failed: {exc}", flush=True)
            if self.beep_enabled:
                beep_feedback(False)
            return

        if not raw or not raw.strip():
            print("[skip] Clipboard is empty.", flush=True)
            if self.beep_enabled:
                beep_feedback(False)
            return

        if is_already_compiled(raw):
            print("[skip] Clipboard already holds a compiled prompt.", flush=True)
            if self.beep_enabled:
                beep_feedback(True)
            return

        try:
            result = compile_prompt(
                raw_text=raw,
                mode=target_mode,
                cwd=self.cwd,
                clipboard_text=raw,
                backend=self.backend,
                cfg=self.cfg,
            )
            set_clipboard(result.xml)
            redacted_total = sum(result.redaction_counts.values())
            sec_note = f" | redacted={redacted_total}" if redacted_total else ""
            warn_note = f" | warnings={len(result.security_warnings)}" if result.security_warnings else ""
            summary = f"[{result.mode} | {result.backend}:{result.model} | {result.elapsed_ms}ms{sec_note}{warn_note}]"
            print(f"[compiled] {summary} -> clipboard updated", flush=True)
            if self.beep_enabled:
                beep_feedback(True)
            notify_desktop("Prompt Compiled", summary, self.notify_enabled)
        except SecurityGateError as exc:
            print(f"[blocked] {exc}", flush=True)
            if self.beep_enabled:
                beep_feedback(False)
            notify_desktop("Prompt Blocked", str(exc), self.notify_enabled)
        except Exception as exc:
            print(f"[error] Compilation failed: {exc}", flush=True)
            if self.beep_enabled:
                beep_feedback(False)

    def trigger_verify(self) -> None:
        """Scan clipboard text with Tier 3 verifier without mutating clipboard contents."""
        now = time.monotonic()
        with self._lock:
            if now - self._last_trigger < 0.35:
                return
            self._last_trigger = now

        try:
            raw = get_clipboard()
        except Exception as exc:
            print(f"[error] Clipboard read failed: {exc}", flush=True)
            if self.beep_enabled:
                beep_feedback(False)
            return

        if not raw or not raw.strip():
            print("[skip] Clipboard is empty.", flush=True)
            if self.beep_enabled:
                beep_feedback(False)
            return

        res = verify_model_output(raw)
        record_security_event(
            "verify",
            {
                "safe": res.safe,
                "risk_level": res.risk_level,
                "finding_rules": [f.rule_id for f in res.findings],
                "elapsed_ms": res.elapsed_ms,
                "source": "hotkey",
            },
            self.cfg,
        )
        if res.safe:
            msg = f"SAFE (0 findings | {res.elapsed_ms}ms)"
            print(f"[verify] {msg}", flush=True)
            if self.beep_enabled:
                beep_feedback(True)
            notify_desktop("Output Verified", msg, self.notify_enabled)
            return

        rules = ", ".join(item.rule_id for item in res.findings)
        msg = f"RISK [{res.risk_level.upper()}] ({len(res.findings)} finding(s): {rules})"
        print(f"[verify] {msg}", flush=True)
        for item in res.findings:
            print(f"  - [{item.severity.upper()}] {item.rule_id}: {item.excerpt}", flush=True)
        if self.beep_enabled:
            beep_feedback(False)
        notify_desktop("Output Risk Flagged", msg, self.notify_enabled)


def _get_os_hotkeys(cfg: dict[str, Any]) -> dict[str, str]:
    sys_key = "darwin" if platform.system() == "Darwin" else "windows"
    return dict(cfg.get("hotkeys", {}).get(sys_key, {}))


def _print_banner(state: DaemonState, bindings: dict[str, str], engine: str) -> None:
    print(f"Prompt Compiler Hotkey Daemon ({engine})", flush=True)
    print(f"Workspace CWD: {state.cwd}", flush=True)
    print(f"Active default mode: {state.active_mode}", flush=True)
    for action, combo in bindings.items():
        print(f"  {combo:<28} -> {action}", flush=True)
    print("Copy rough voice dump or notes, press a hotkey, then paste. Press Ctrl+C to stop.", flush=True)


def _dispatch_action(state: DaemonState, action: str) -> None:
    """Execute a hotkey action on a non-blocking daemon thread."""
    if action == "cycle_mode":
        threading.Thread(target=state.cycle_mode, daemon=True).start()
    elif action == "compile_default":
        threading.Thread(target=state.trigger_compile, args=(None,), daemon=True).start()
    elif action == "verify_clipboard":
        threading.Thread(target=state.trigger_verify, daemon=True).start()
    elif action:
        threading.Thread(target=state.trigger_compile, args=(action,), daemon=True).start()


def _run_pynput_daemon(state: DaemonState, bindings: dict[str, str]) -> None:
    from pynput import keyboard

    hotkey_map: dict[str, Any] = {
        combo: (lambda act=action: _dispatch_action(state, act))
        for action, combo in bindings.items()
    }

    _print_banner(state, bindings, "pynput")
    with keyboard.GlobalHotKeys(hotkey_map) as listener:
        listener.join()


def _run_win32_daemon(state: DaemonState, bindings: dict[str, str]) -> None:
    """Zero-dependency Windows global hotkey loop via user32.RegisterHotKey."""
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    WM_HOTKEY = 0x0312
    registered: dict[int, str] = {}

    next_id = 1
    try:
        for action, combo in bindings.items():
            mods, vk = _parse_win_hotkey(combo)
            if not user32.RegisterHotKey(None, next_id, mods, vk):
                raise RuntimeError(f"RegisterHotKey failed for {combo} (already in use?)")
            registered[next_id] = action
            next_id += 1

        _print_banner(state, bindings, "win32-native")
        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) != 0:
            if msg.message == WM_HOTKEY:
                action = registered.get(int(msg.wParam))
                if action:
                    _dispatch_action(state, action)
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
    finally:
        for hk_id in registered:
            user32.UnregisterHotKey(None, hk_id)


def run_hotkey_daemon(
    mode: str | None = None,
    cwd: Path | None = None,
    backend: str | None = None,
    notify_enabled: bool | None = None,
    prefer_native_win32: bool = False,
) -> int:
    """Start the blocking cross-platform global hotkey daemon."""
    cfg = load_config()
    state = DaemonState(
        cfg=cfg,
        default_mode=mode,
        cwd=cwd,
        backend=backend,
        notify_enabled=notify_enabled,
    )
    bindings = _get_os_hotkeys(cfg)

    try:
        if platform.system() == "Windows" and prefer_native_win32:
            _run_win32_daemon(state, bindings)
            return 0
        try:
            import pynput  # noqa: F401
        except ImportError:
            if platform.system() == "Windows":
                _run_win32_daemon(state, bindings)
                return 0
            print(
                "Missing 'pynput'. Run ./setup_mac.sh to create .venv and install dependencies.",
                flush=True,
            )
            return 1
        _run_pynput_daemon(state, bindings)
        return 0
    except KeyboardInterrupt:
        print("\nPrompt Compiler Hotkey Daemon stopped.", flush=True)
        return 0
