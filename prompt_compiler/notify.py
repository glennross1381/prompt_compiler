"""Lightweight cross-platform completion notifications and audio cues."""

from __future__ import annotations

import platform
import subprocess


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
    """Send a best-effort desktop notification on macOS or Windows."""
    if not enabled:
        return
    sys_name = platform.system()
    try:
        if sys_name == "Darwin":
            safe_title = title.replace('"', '\\"')
            safe_msg = message.replace('"', '\\"')
            subprocess.Popen(
                ["osascript", "-e", f'display notification "{safe_msg}" with title "{safe_title}"'],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        elif sys_name == "Windows":
            # Keep Windows feedback instant via console + MessageBeep; avoid slow PowerShell toast spawns.
            pass
    except Exception:
        pass
