"""Cross-platform clipboard read/write using native OS APIs and tools."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import os
import platform
import shutil
import subprocess
import threading
import time

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002
_WIN_CLIP_LOCK = threading.Lock()

if platform.system() == "Windows":
    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _user32.OpenClipboard.argtypes = [wintypes.HWND]
    _user32.OpenClipboard.restype = wintypes.BOOL
    _user32.CloseClipboard.argtypes = []
    _user32.CloseClipboard.restype = wintypes.BOOL
    _user32.EmptyClipboard.argtypes = []
    _user32.EmptyClipboard.restype = wintypes.BOOL
    _user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
    _user32.IsClipboardFormatAvailable.restype = wintypes.BOOL
    _user32.GetClipboardData.argtypes = [wintypes.UINT]
    _user32.GetClipboardData.restype = ctypes.c_void_p
    _user32.SetClipboardData.argtypes = [wintypes.UINT, ctypes.c_void_p]
    _user32.SetClipboardData.restype = ctypes.c_void_p

    _kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    _kernel32.GlobalAlloc.restype = ctypes.c_void_p
    _kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    _kernel32.GlobalLock.restype = ctypes.c_void_p
    _kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    _kernel32.GlobalUnlock.restype = wintypes.BOOL
    _kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
    _kernel32.GlobalFree.restype = ctypes.c_void_p


def _win_open_clipboard_retry(retries: int = 5) -> bool:
    """Open the Win32 clipboard with brief retries in case another app holds it."""
    for _ in range(retries):
        if _user32.OpenClipboard(None):
            return True
        time.sleep(0.02)
    return False


def _win_get_clipboard() -> str:
    with _WIN_CLIP_LOCK:
        if not _user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
            return ""
        if not _win_open_clipboard_retry():
            raise RuntimeError("Could not open Windows clipboard for reading.")
        try:
            handle = _user32.GetClipboardData(CF_UNICODETEXT)
            if not handle:
                return ""
            ptr = _kernel32.GlobalLock(handle)
            if not ptr:
                return ""
            try:
                return ctypes.wstring_at(ptr)
            finally:
                _kernel32.GlobalUnlock(handle)
        finally:
            _user32.CloseClipboard()


def _win_set_clipboard(text: str) -> None:
    safe_text = text.replace("\x00", "")
    encoded = safe_text.encode("utf-16-le") + b"\x00\x00"
    with _WIN_CLIP_LOCK:
        if not _win_open_clipboard_retry():
            raise RuntimeError("Could not open Windows clipboard for writing.")
        handle = None
        try:
            if not _user32.EmptyClipboard():
                raise ctypes.WinError(ctypes.get_last_error())
            handle = _kernel32.GlobalAlloc(GMEM_MOVEABLE, len(encoded))
            if not handle:
                raise MemoryError("GlobalAlloc failed for clipboard buffer.")
            ptr = _kernel32.GlobalLock(handle)
            if not ptr:
                raise RuntimeError("GlobalLock failed for clipboard buffer.")
            try:
                ctypes.memmove(ptr, encoded, len(encoded))
            finally:
                _kernel32.GlobalUnlock(handle)

            if not _user32.SetClipboardData(CF_UNICODETEXT, handle):
                raise ctypes.WinError(ctypes.get_last_error())
            handle = None  # Clipboard now owns the handle.
        finally:
            if handle:
                _kernel32.GlobalFree(handle)
            _user32.CloseClipboard()


def _run_clip_cmd(
    cmd: list[str],
    input_text: str | None = None,
    *,
    allow_empty_error: bool = False,
) -> str:
    env = os.environ.copy()
    env.setdefault("LANG", "en_US.UTF-8")
    proc = subprocess.run(
        cmd,
        input=input_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=3.0,
        check=False,
    )
    if proc.returncode != 0:
        err_lower = (proc.stderr or "").lower()
        if allow_empty_error and any(
            cue in err_lower for cue in ("nothing is copied", "no selection", "target string not available")
        ):
            return ""
        raise subprocess.CalledProcessError(
            proc.returncode, cmd, output=proc.stdout, stderr=proc.stderr
        )
    return proc.stdout


def get_clipboard() -> str:
    """Read UTF-8 text from the system clipboard."""
    sys_name = platform.system()
    if sys_name == "Windows":
        try:
            return _win_get_clipboard()
        except Exception:
            return _run_clip_cmd(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Get-Clipboard -Raw",
                ]
            )
    if sys_name == "Darwin":
        return _run_clip_cmd(["pbpaste"])
    if shutil.which("wl-paste"):
        return _run_clip_cmd(["wl-paste", "--no-newline"], allow_empty_error=True)
    if shutil.which("xclip"):
        return _run_clip_cmd(["xclip", "-selection", "clipboard", "-o"], allow_empty_error=True)
    if shutil.which("xsel"):
        return _run_clip_cmd(["xsel", "--clipboard", "--output"], allow_empty_error=True)
    raise RuntimeError(f"Unsupported clipboard environment on {sys_name}.")


def set_clipboard(text: str) -> None:
    """Write UTF-8 text to the system clipboard."""
    sys_name = platform.system()
    if sys_name == "Windows":
        try:
            _win_set_clipboard(text)
            return
        except Exception:
            _run_clip_cmd(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; "
                    "Set-Clipboard -Value ([Console]::In.ReadToEnd())",
                ],
                input_text=text,
            )
            return
    if sys_name == "Darwin":
        _run_clip_cmd(["pbcopy"], input_text=text)
        return
    if shutil.which("wl-copy"):
        _run_clip_cmd(["wl-copy"], input_text=text)
        return
    if shutil.which("xclip"):
        _run_clip_cmd(["xclip", "-selection", "clipboard"], input_text=text)
        return
    if shutil.which("xsel"):
        _run_clip_cmd(["xsel", "--clipboard", "--input"], input_text=text)
        return
    raise RuntimeError(f"Unsupported clipboard environment on {sys_name}.")
