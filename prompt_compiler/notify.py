"""Lightweight cross-platform completion notifications and audio cues."""

from __future__ import annotations

import platform
import shutil
import subprocess

_APPLESCRIPT_NOTIFY = (
    "on run argv\n"
    "  display notification (item 1 of argv) with title (item 2 of argv)\n"
    "end run"
)


def _clean_notify_text(text: str, max_len: int = 200) -> str:
    """Collapse control characters and newlines into safe single-line text."""
    single_line = " ".join(str(text).replace("\x00", "").split())
    return single_line[:max_len]


def beep_feedback(success: bool = True) -> None:
    """Play a subtle non-blocking system sound on Windows or macOS."""
    sys_name = platform.system()
    try:
        if sys_name == "Windows":
            import winsound

            winsound.MessageBeep(winsound.MB_OK if success else winsound.MB_ICONHAND)
        elif sys_name == "Darwin":
            sound = "/System/Library/Sounds/Pop.aiff" if success else "/System/Library/Sounds/Basso.aiff"
            subprocess.Popen(
                ["afplay", sound],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
    except Exception:
        pass


def notify_desktop(title: str, message: str, enabled: bool = True) -> None:
    """Send a best-effort desktop notification on macOS, Linux, or Windows."""
    if not enabled:
        return
    clean_title = _clean_notify_text(title, max_len=80)
    clean_msg = _clean_notify_text(message, max_len=240)
    sys_name = platform.system()
    try:
        if sys_name == "Darwin":
            subprocess.Popen(
                ["osascript", "-e", _APPLESCRIPT_NOTIFY, clean_msg, clean_title],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        elif sys_name == "Linux" and shutil.which("notify-send"):
            subprocess.Popen(
                ["notify-send", "--", clean_title, clean_msg],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        elif sys_name == "Windows":
            # Keep Windows feedback instant via console + MessageBeep; avoid slow PowerShell toast spawns.
            pass
    except Exception:
        pass
