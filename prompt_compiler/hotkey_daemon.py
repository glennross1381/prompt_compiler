"""Cross-platform global hotkey daemon with pynput and zero-dep Win32 fallback."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import platform
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .audit import record_security_event
from .clipboard import get_clipboard, get_clipboard_html, set_clipboard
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
    "esc": 0x1B,
    "escape": 0x1B,
}
_WM_HOTKEY = 0x0312
_WM_QUIT = 0x0012
_PM_NOREMOVE = 0x0000


def _parse_win_hotkey(combo: str) -> tuple[int, int]:
    """Convert '<ctrl>+<alt>+<shift>+1' or '<space>' to Win32 (modifiers, vk) pair."""
    if not isinstance(combo, str) or not combo.strip():
        raise ValueError("Hotkey combo must be a non-empty string.")

    mods = 0x4000  # MOD_NOREPEAT prevents duplicate triggers on held keys.
    vk = 0
    for part in combo.lower().split("+"):
        token = part.strip()
        if not token:
            raise ValueError(f"Empty hotkey token in '{combo}'")
        bare = token.strip("<>")
        if token in _WIN_MODIFIERS:
            mods |= _WIN_MODIFIERS[token]
            continue

        new_vk = 0
        if bare in _WIN_SPECIAL_VK:
            new_vk = _WIN_SPECIAL_VK[bare]
        elif len(token) == 1 and token.isalnum():
            new_vk = ord(token.upper())
        elif bare.startswith("f") and bare[1:].isdigit():
            f_num = int(bare[1:])
            if 1 <= f_num <= 24:
                new_vk = 0x70 + (f_num - 1)
            else:
                raise ValueError(f"Unsupported function key '{token}' in '{combo}'")
        else:
            raise ValueError(f"Unsupported hotkey token '{token}' in '{combo}'")

        if vk != 0:
            raise ValueError(f"Multiple virtual keys found in hotkey '{combo}'")
        vk = new_vk

    if vk == 0:
        raise ValueError(f"No virtual key found in hotkey '{combo}'")
    return mods, vk


def _configure_win32_api(user32: Any, kernel32: Any) -> None:
    """Attach explicit argtypes/restype signatures for safe 64-bit Win32 calls."""
    user32.RegisterHotKey.argtypes = [wintypes.HWND, ctypes.c_int, wintypes.UINT, wintypes.UINT]
    user32.RegisterHotKey.restype = wintypes.BOOL
    user32.UnregisterHotKey.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.UnregisterHotKey.restype = wintypes.BOOL
    user32.GetMessageW.argtypes = [
        ctypes.POINTER(wintypes.MSG),
        wintypes.HWND,
        wintypes.UINT,
        wintypes.UINT,
    ]
    user32.GetMessageW.restype = ctypes.c_int
    user32.PeekMessageW.argtypes = [
        ctypes.POINTER(wintypes.MSG),
        wintypes.HWND,
        wintypes.UINT,
        wintypes.UINT,
        wintypes.UINT,
    ]
    user32.PeekMessageW.restype = wintypes.BOOL
    user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.TranslateMessage.restype = wintypes.BOOL
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.DispatchMessageW.restype = ctypes.c_ssize_t
    user32.PostThreadMessageW.argtypes = [
        wintypes.DWORD,
        wintypes.UINT,
        wintypes.WPARAM,
        wintypes.LPARAM,
    ]
    user32.PostThreadMessageW.restype = wintypes.BOOL
    kernel32.GetCurrentThreadId.argtypes = []
    kernel32.GetCurrentThreadId.restype = wintypes.DWORD


class DaemonState:
    """Thread-safe controller handling hotkey actions and mode cycling."""

    def __init__(
        self,
        cfg: dict[str, Any],
        default_mode: str | None = None,
        cwd: Path | None = None,
        backend: str | None = None,
        notify_enabled: bool | None = None,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.cfg = cfg
        self.modes = available_modes(cfg)
        self.active_mode = (default_mode or cfg.get("default_mode") or "antigravity").lower()
        if self.active_mode not in self.modes and self.modes:
            self.active_mode = self.modes[0]
        self.cwd = cwd or Path.cwd()
        self.backend = backend
        hk_cfg = cfg.get("hotkeys") if isinstance(cfg.get("hotkeys"), dict) else {}
        self.notify_enabled = bool(hk_cfg.get("notify", True)) if notify_enabled is None else bool(notify_enabled)
        self.beep_enabled = bool(hk_cfg.get("beep", True))
        self.on_event = on_event
        self._lock = threading.Lock()
        self._action_lock = threading.Lock()
        self._last_trigger = 0.0

    def _emit(self, payload: dict[str, Any]) -> None:
        cb = self.on_event
        if cb is not None:
            try:
                cb(payload)
            except Exception:
                pass

    def get_mode(self) -> str:
        """Return the currently active default routing mode safely."""
        with self._lock:
            return self.active_mode

    def set_mode(self, mode: str) -> str:
        """Set active default routing mode safely."""
        cleaned = str(mode).strip().lower()
        with self._lock:
            if self.modes and cleaned not in self.modes:
                raise ValueError(f"Unknown mode '{cleaned}'. Available modes: {', '.join(self.modes)}")
            self.active_mode = cleaned
            return self.active_mode

    def cycle_mode(self) -> None:
        """Advance active default mode to the next configured mode."""
        with self._lock:
            if not self.modes:
                return
            idx = self.modes.index(self.active_mode) if self.active_mode in self.modes else -1
            self.active_mode = self.modes[(idx + 1) % len(self.modes)]
            mode_now = self.active_mode
            beep_on = self.beep_enabled
            notify_on = self.notify_enabled
        print(f"[mode] Active default mode switched to: {mode_now}", flush=True)
        self._emit({"kind": "mode", "mode": mode_now, "status": "ok", "message": f"Active mode: {mode_now}"})
        if beep_on:
            beep_feedback(True)
        notify_desktop("Prompt Compiler", f"Active mode: {mode_now}", notify_on)

    def trigger_compile(self, mode: str | None = None) -> None:
        """Read clipboard, compile to XML for the selected mode, and write back to clipboard."""
        now = time.monotonic()
        with self._lock:
            if now - self._last_trigger < 0.35:
                return
            self._last_trigger = now
            target_mode = mode or self.active_mode
            cwd_now = self.cwd
            backend_now = self.backend
            beep_on = self.beep_enabled
            notify_on = self.notify_enabled

        if not self._action_lock.acquire(blocking=False):
            print("[skip] Another hotkey action is already running.", flush=True)
            return

        try:
            try:
                raw = get_clipboard()
            except Exception as exc:
                print(f"[error] Clipboard read failed: {exc}", flush=True)
                self._emit({"kind": "compile", "source": "hotkey", "mode": target_mode, "status": "error", "message": f"Clipboard read failed: {exc}"})
                if beep_on:
                    beep_feedback(False)
                return

            if not raw or not raw.strip():
                print("[skip] Clipboard is empty.", flush=True)
                if beep_on:
                    beep_feedback(False)
                return

            if is_already_compiled(raw):
                print("[skip] Clipboard already holds a compiled prompt.", flush=True)
                if beep_on:
                    beep_feedback(True)
                return

            clip_html = get_clipboard_html()

            try:
                result = compile_prompt(
                    raw_text=raw,
                    mode=target_mode,
                    cwd=cwd_now,
                    clipboard_text=raw,
                    backend=backend_now,
                    cfg=self.cfg,
                    clipboard_html=clip_html or None,
                )
                set_clipboard(result.xml)
                redacted_total = sum(result.redaction_counts.values())
                sec_note = f" | redacted={redacted_total}" if redacted_total else ""
                warn_note = f" | warnings={len(result.security_warnings)}" if result.security_warnings else ""
                summary = f"[{result.mode} | {result.backend}:{result.model} | {result.elapsed_ms}ms{sec_note}{warn_note}]"
                print(f"[compiled] {summary} -> clipboard updated", flush=True)
                self._emit(
                    {
                        "kind": "compile",
                        "source": "hotkey",
                        "mode": result.mode,
                        "backend": result.backend,
                        "model": result.model,
                        "elapsed_ms": result.elapsed_ms,
                        "redaction_counts": result.redaction_counts,
                        "security_warnings": result.security_warnings,
                        "triage_risk": result.triage_risk,
                        "xml": result.xml,
                        "status": "ok",
                        "message": summary,
                    }
                )
                if beep_on:
                    beep_feedback(True)
                notify_desktop("Prompt Compiled", summary, notify_on)
            except SecurityGateError as exc:
                print(f"[blocked] {exc}", flush=True)
                self._emit({"kind": "compile", "source": "hotkey", "mode": target_mode, "status": "blocked", "message": str(exc)})
                if beep_on:
                    beep_feedback(False)
                notify_desktop("Prompt Blocked", str(exc), notify_on)
            except Exception as exc:
                print(f"[error] Compilation failed: {exc}", flush=True)
                self._emit({"kind": "compile", "source": "hotkey", "mode": target_mode, "status": "error", "message": str(exc)})
                if beep_on:
                    beep_feedback(False)
        finally:
            self._action_lock.release()

    def trigger_verify(self) -> None:
        """Scan clipboard text with Tier 3 verifier without mutating clipboard contents."""
        now = time.monotonic()
        with self._lock:
            if now - self._last_trigger < 0.35:
                return
            self._last_trigger = now
            beep_on = self.beep_enabled
            notify_on = self.notify_enabled

        if not self._action_lock.acquire(blocking=False):
            print("[skip] Another hotkey action is already running.", flush=True)
            return

        try:
            try:
                raw = get_clipboard()
            except Exception as exc:
                print(f"[error] Clipboard read failed: {exc}", flush=True)
                self._emit({"kind": "verify", "source": "hotkey", "status": "error", "message": f"Clipboard read failed: {exc}"})
                if beep_on:
                    beep_feedback(False)
                return

            if not raw or not raw.strip():
                print("[skip] Clipboard is empty.", flush=True)
                if beep_on:
                    beep_feedback(False)
                return

            try:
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
            except Exception as exc:
                print(f"[error] Verification failed: {exc}", flush=True)
                self._emit({"kind": "verify", "source": "hotkey", "status": "error", "message": str(exc)})
                if beep_on:
                    beep_feedback(False)
                return

            if res.safe:
                msg = f"SAFE (0 findings | {res.elapsed_ms}ms)"
                print(f"[verify] {msg}", flush=True)
                self._emit(
                    {
                        "kind": "verify",
                        "source": "hotkey",
                        "safe": True,
                        "risk_level": "none",
                        "findings": [],
                        "elapsed_ms": res.elapsed_ms,
                        "status": "ok",
                        "message": msg,
                    }
                )
                if beep_on:
                    beep_feedback(True)
                notify_desktop("Output Verified", msg, notify_on)
                return

            rules = ", ".join(item.rule_id for item in res.findings)
            msg = f"RISK [{res.risk_level.upper()}] ({len(res.findings)} finding(s): {rules})"
            print(f"[verify] {msg}", flush=True)
            for item in res.findings:
                print(f"  - [{item.severity.upper()}] {item.rule_id}: {item.excerpt}", flush=True)
            self._emit(
                {
                    "kind": "verify",
                    "source": "hotkey",
                    "safe": False,
                    "risk_level": res.risk_level,
                    "findings": res.to_dict()["findings"],
                    "elapsed_ms": res.elapsed_ms,
                    "status": "risk",
                    "message": msg,
                }
            )
            if beep_on:
                beep_feedback(False)
            notify_desktop("Output Risk Flagged", msg, notify_on)
        finally:
            self._action_lock.release()


def _get_os_hotkeys(cfg: dict[str, Any]) -> dict[str, str]:
    sys_key = "darwin" if platform.system() == "Darwin" else "windows"
    hotkeys = cfg.get("hotkeys")
    if not isinstance(hotkeys, dict):
        return {}
    platform_bindings = hotkeys.get(sys_key)
    return dict(platform_bindings) if isinstance(platform_bindings, dict) else {}


def _print_banner(state: DaemonState, bindings: dict[str, str], engine: str) -> None:
    print(f"Prompt Compiler Hotkey Daemon ({engine})", flush=True)
    print(f"Workspace CWD: {state.cwd}", flush=True)
    print(f"Active default mode: {state.get_mode()}", flush=True)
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
    listener = keyboard.GlobalHotKeys(hotkey_map)
    listener.daemon = True
    listener.start()
    try:
        while listener.is_alive():
            listener.join(timeout=0.25)
    finally:
        listener.stop()
        listener.join(timeout=1.5)


def _run_win32_daemon(
    state: DaemonState,
    bindings: dict[str, str],
    ready_cb: Callable[[int | None, str | None], None] | None = None,
) -> None:
    """Zero-dependency Windows global hotkey loop via user32.RegisterHotKey."""
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _configure_win32_api(user32, kernel32)
    registered: dict[int, str] = {}

    next_id = 1
    try:
        for action, combo in bindings.items():
            mods, vk = _parse_win_hotkey(combo)
            if not user32.RegisterHotKey(None, next_id, mods, vk):
                raise RuntimeError(f"RegisterHotKey failed for {combo} (already in use?)")
            registered[next_id] = action
            next_id += 1

        # Force message queue creation before signaling readiness so immediate WM_QUIT never races.
        msg = wintypes.MSG()
        user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, _PM_NOREMOVE)

        if ready_cb:
            ready_cb(int(kernel32.GetCurrentThreadId()), None)
        _print_banner(state, bindings, "win32-native")
        while True:
            ret = user32.GetMessageW(ctypes.byref(msg), None, 0, 0)
            if ret <= 0:
                break
            if msg.message == _WM_HOTKEY:
                action = registered.get(int(msg.wParam))
                if action:
                    _dispatch_action(state, action)
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
    except Exception as exc:
        if ready_cb:
            ready_cb(None, str(exc))
        else:
            raise
    finally:
        for hk_id in registered:
            try:
                user32.UnregisterHotKey(None, hk_id)
            except Exception:
                pass


class HotkeyHandle:
    """Thread-safe handle for a running background global hotkey listener."""

    def __init__(
        self,
        *,
        active: bool,
        engine: str,
        bindings: dict[str, str],
        error: str | None = None,
        stop_fn: Callable[[], None] | None = None,
    ) -> None:
        self.active = active
        self.engine = engine
        self.bindings = bindings
        self.error = error
        self._stop_fn = stop_fn
        self._stop_lock = threading.Lock()
        self._stopped = not active

    def stop(self) -> None:
        """Stop the background hotkey listener cleanly (idempotent)."""
        with self._stop_lock:
            if self._stopped:
                return
            self._stopped = True
            self.active = False
            stop_fn = self._stop_fn
        if stop_fn is not None:
            try:
                stop_fn()
            except Exception:
                pass


def _start_pynput_background(
    state: DaemonState,
    bindings: dict[str, str],
) -> HotkeyHandle:
    """Start pynput GlobalHotKeys on a background thread."""
    try:
        from pynput import keyboard

        hotkey_map: dict[str, Any] = {
            combo: (lambda act=action: _dispatch_action(state, act))
            for action, combo in bindings.items()
        }
        listener = keyboard.GlobalHotKeys(hotkey_map)
        listener.daemon = True
        listener.start()

        def _stop_pynput() -> None:
            listener.stop()
            if threading.current_thread() is not listener:
                listener.join(timeout=1.5)

        return HotkeyHandle(
            active=True,
            engine="pynput",
            bindings=bindings,
            stop_fn=_stop_pynput,
        )
    except Exception as exc:
        return HotkeyHandle(
            active=False,
            engine="unavailable",
            bindings=bindings,
            error=str(exc),
        )


def _start_win32_background(
    state: DaemonState,
    bindings: dict[str, str],
) -> HotkeyHandle:
    """Start zero-hook Win32 RegisterHotKey listener on a background thread."""
    ready_ev = threading.Event()
    win32_info: dict[str, Any] = {"tid": None, "err": None}

    def _ready(tid: int | None, err: str | None) -> None:
        win32_info["tid"] = tid
        win32_info["err"] = err
        ready_ev.set()

    thread = threading.Thread(
        target=_run_win32_daemon,
        args=(state, bindings, _ready),
        daemon=True,
    )
    thread.start()
    ready_ev.wait(timeout=1.5)
    if win32_info["err"] or not win32_info["tid"]:
        return HotkeyHandle(
            active=False,
            engine="win32-native",
            bindings=bindings,
            error=str(win32_info["err"] or "Win32 hotkey registration timed out."),
        )

    tid = int(win32_info["tid"])

    def _stop_win32() -> None:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        _configure_win32_api(user32, kernel32)
        user32.PostThreadMessageW(tid, _WM_QUIT, 0, 0)
        if threading.current_thread() is not thread:
            thread.join(timeout=1.5)

    return HotkeyHandle(
        active=True,
        engine="win32-native",
        bindings=bindings,
        stop_fn=_stop_win32,
    )


def start_hotkey_background(
    state: DaemonState,
    prefer_native_win32: bool | None = None,
    *,
    prefer_pynput: bool = False,
) -> HotkeyHandle:
    """Start global hotkeys on a background thread (Win32 RegisterHotKey default on Windows)."""
    bindings = _get_os_hotkeys(state.cfg)
    if platform.system() == "Windows":
        use_pynput = bool(prefer_pynput) or (prefer_native_win32 is False)
        if use_pynput:
            pynput_handle = _start_pynput_background(state, bindings)
            if pynput_handle.active:
                return pynput_handle
            win_handle = _start_win32_background(state, bindings)
            if win_handle.active:
                return win_handle
            return HotkeyHandle(
                active=False,
                engine="unavailable",
                bindings=bindings,
                error=f"pynput failed ({pynput_handle.error}); Win32 fallback failed ({win_handle.error})",
            )

        # Least-privilege default on Windows: zero-hook Win32 RegisterHotKey first, pynput fallback.
        win_handle = _start_win32_background(state, bindings)
        if win_handle.active:
            return win_handle
        pynput_handle = _start_pynput_background(state, bindings)
        if pynput_handle.active:
            return pynput_handle
        return HotkeyHandle(
            active=False,
            engine="win32-native",
            bindings=bindings,
            error=f"Win32 failed ({win_handle.error}); pynput fallback failed ({pynput_handle.error})",
        )

    return _start_pynput_background(state, bindings)


def run_hotkey_daemon(
    mode: str | None = None,
    cwd: Path | None = None,
    backend: str | None = None,
    notify_enabled: bool | None = None,
    prefer_native_win32: bool | None = None,
    prefer_pynput: bool = False,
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
        if platform.system() == "Windows":
            if prefer_pynput:
                try:
                    import pynput  # noqa: F401
                except ImportError:
                    print(
                        "Missing 'pynput'; falling back to native Win32 RegisterHotKey.",
                        flush=True,
                    )
                else:
                    _run_pynput_daemon(state, bindings)
                    return 0

            handle = start_hotkey_background(
                state,
                prefer_native_win32=prefer_native_win32,
                prefer_pynput=False,
            )
            if not handle.active:
                print(f"Error: {handle.error or 'Windows hotkey startup failed.'}", flush=True)
                return 1
            if handle.engine == "pynput":
                _print_banner(state, bindings, "pynput (fallback)")
            try:
                while handle.active:
                    time.sleep(0.25)
            finally:
                handle.stop()
            return 0

        try:
            import pynput  # noqa: F401
        except ImportError:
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
