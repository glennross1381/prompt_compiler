"""Automatic hardware, OS, tool stack, directory tree, and error-log detection."""

from __future__ import annotations

import ctypes
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

_ERROR_PATTERNS = (
    re.compile(r"Traceback \(most recent call last\):", re.IGNORECASE),
    re.compile(r"\b(?:SyntaxError|TypeError|ValueError|KeyError|AttributeError|ImportError|ModuleNotFoundError|RuntimeError|OSError|FileNotFoundError)\b"),
    re.compile(r"(?:^|\n)\s*(?:ERROR|FATAL|CRITICAL|Exception|npm ERR!|fatal:|panic:)\b", re.IGNORECASE),
    re.compile(r"\bAt line:\d+\s+char:\d+\b"),
    re.compile(r"\bexited with code [1-9]\d*\b", re.IGNORECASE),
    re.compile(r"\b(?:HTTP\s+(?:4\d\d|5\d\d)|status\s*(?:code)?[:=]\s*(?:4\d\d|5\d\d))\b", re.IGNORECASE),
    re.compile(r"\b(?:PermissionError|Access is denied|EACCES|ENOENT|ECONNREFUSED|SEGFAULT)\b"),
)


def _get_windows_ram_gb() -> float | None:
    """Read physical RAM in GB on Windows via GlobalMemoryStatusEx without spawning PowerShell."""
    try:
        class _MemoryStatusEx(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        stat = _MemoryStatusEx()
        stat.dwLength = ctypes.sizeof(_MemoryStatusEx)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
            return round(stat.ullTotalPhys / (1024**3), 1)
    except Exception:
        return None
    return None


def _get_windows_cpu_name() -> str:
    """Read processor name from Windows registry quickly."""
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        ) as key:
            value, _ = winreg.QueryValueEx(key, "ProcessorNameString")
            return str(value).strip()
    except Exception:
        return platform.processor() or "x86_64"


def _run_quick(cmd: list[str]) -> str:
    """Run a fast local inspection command, returning stripped stdout or empty string."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=1.5,
            check=False,
        )
        return proc.stdout.strip()
    except Exception:
        return ""


def detect_machine_profile() -> dict[str, str]:
    """Detect current hardware, OS, hostname, shell, and rig profile."""
    sys_name = platform.system()
    hostname = socket.gethostname()
    arch = platform.machine()
    py_ver = platform.python_version()

    if sys_name == "Windows":
        cpu = _get_windows_cpu_name()
        ram_gb = _get_windows_ram_gb()
        os_desc = f"Windows {platform.release()} ({platform.version()})"
        shell = "PowerShell" if os.environ.get("PSModulePath") else "cmd.exe"
        rig_label = (
            "Ryzen 7 Desktop/AIO Cockpit"
            if "ryzen" in cpu.lower()
            else f"Windows Workstation ({hostname})"
        )
    elif sys_name == "Darwin":
        cpu = _run_quick(["sysctl", "-n", "machdep.cpu.brand_string"]) or f"Apple Silicon ({arch})"
        mem_bytes = _run_quick(["sysctl", "-n", "hw.memsize"])
        ram_gb = round(int(mem_bytes) / (1024**3), 1) if mem_bytes.isdigit() else None
        mac_ver = platform.mac_ver()[0] or _run_quick(["sw_vers", "-productVersion"])
        os_desc = f"macOS {mac_ver} ({arch})"
        shell = Path(os.environ.get("SHELL", "/bin/zsh")).name
        rig_label = (
            "MacBook Air (Apple Silicon)"
            if "macbook" in hostname.lower() or arch == "arm64"
            else f"macOS Workstation ({hostname})"
        )
    else:
        cpu = platform.processor() or arch
        ram_gb = None
        os_desc = f"{sys_name} {platform.release()} ({arch})"
        shell = Path(os.environ.get("SHELL", "/bin/sh")).name
        rig_label = f"{sys_name} Host ({hostname})"

    ram_text = f"{ram_gb} GB" if ram_gb is not None else "Unknown RAM"
    return {
        "rig": rig_label,
        "hostname": hostname,
        "os": os_desc,
        "cpu": cpu,
        "ram": ram_text,
        "shell": shell,
        "python": f"{py_ver} ({sys.executable})",
    }


def detect_installed_tools() -> list[str]:
    """Check key developer, AI, and field tools present on PATH or standard user bins."""
    candidates = [
        "git",
        "python",
        "python3",
        "node",
        "npm",
        "ollama",
        "lms",
        "syncthing",
        "adb",
        "rg",
        "pwsh",
        "brew",
        "docker",
    ]
    found: list[str] = []
    for name in candidates:
        if shutil.which(name):
            found.append(name)

    if "lms" not in found:
        lms_path = Path.home() / ".lmstudio" / "bin" / ("lms.exe" if os.name == "nt" else "lms")
        if lms_path.exists():
            found.append("lms")
    return found


def capture_directory_tree(
    root: Path,
    max_depth: int = 2,
    max_entries: int = 45,
    ignore: set[str] | None = None,
) -> str:
    """Return a compact, bounded directory tree string for the active workspace."""
    if not root.exists() or not root.is_dir():
        return "(directory unavailable)"

    ignored = ignore or {
        ".git",
        ".stfolder",
        ".venv",
        ".venv-win",
        ".venv-mac",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
    }
    lines: list[str] = [f"{root.name}/"]
    count = 0
    truncated = False

    def _walk(current: Path, prefix: str, depth: int) -> None:
        nonlocal count, truncated
        if depth > max_depth or truncated:
            return
        try:
            entries = sorted(
                (p for p in current.iterdir() if p.name not in ignored),
                key=lambda p: (not p.is_dir(), p.name.lower()),
            )
        except OSError:
            return

        for idx, entry in enumerate(entries):
            if count >= max_entries:
                truncated = True
                return
            is_last = idx == len(entries) - 1
            branch = "`-- " if is_last else "|-- "
            suffix = "/" if entry.is_dir() else ""
            lines.append(f"{prefix}{branch}{entry.name}{suffix}")
            count += 1
            if entry.is_dir() and depth < max_depth:
                ext = "    " if is_last else "|   "
                _walk(entry, prefix + ext, depth + 1)

    _walk(root, "", 1)
    if truncated:
        lines.append(f"... (truncated at {max_entries} entries)")
    return "\n".join(lines)


def looks_like_error_log(text: str) -> bool:
    """Heuristically detect stack traces, shell errors, or failure logs."""
    if not text or len(text.strip()) < 12:
        return False
    hits = sum(1 for pat in _ERROR_PATTERNS if pat.search(text))
    if hits >= 1 and ("\n" in text or len(text) >= 40):
        return True
    return hits >= 2


def extract_error_context(
    clipboard_text: str | None,
    explicit_error: str | None,
    raw_prompt: str,
    detect_clipboard: bool = True,
    max_chars: int = 2200,
) -> str | None:
    """Resolve an explicit error file/text or a clipboard error log."""
    candidate = ""
    if explicit_error:
        maybe_path = Path(explicit_error)
        if maybe_path.exists() and maybe_path.is_file():
            try:
                candidate = maybe_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                candidate = explicit_error
        else:
            candidate = explicit_error
    elif detect_clipboard and clipboard_text:
        clip_clean = clipboard_text.strip()
        if clip_clean and clip_clean != raw_prompt.strip() and looks_like_error_log(clip_clean):
            candidate = clip_clean

    candidate = candidate.strip()
    if not candidate:
        return None
    if len(candidate) > max_chars:
        return "... [truncated]\n" + candidate[-max_chars:]
    return candidate


def detect_project_hints(
    cwd: Path,
    custom_hints: dict[str, str] | None = None,
) -> list[str]:
    """Identify workspace context from repository markers and optional config hints."""
    hints: list[str] = []
    cwd_lower = str(cwd).lower()
    for keyword, message in (custom_hints or {}).items():
        if keyword and keyword.lower() in cwd_lower:
            hints.append(str(message))
    if (cwd / "AGENTS.md").exists():
        hints.append(f"Workspace rules file present: {cwd / 'AGENTS.md'}")
    if (cwd / "pyproject.toml").exists() or (cwd / "requirements.txt").exists():
        hints.append("Python project markers detected.")
    if (cwd / "package.json").exists():
        hints.append("Node.js project markers detected.")
    return hints


def collect_environment_context(
    cwd: Path,
    cfg: dict[str, Any],
    clipboard_text: str | None = None,
    explicit_error: str | None = None,
    raw_prompt: str = "",
    include_tree: bool | None = None,
) -> dict[str, Any]:
    """Gather machine, tool, directory tree, project hints, and error log context."""
    ctx_cfg = cfg.get("context", {})
    want_tree = (
        ctx_cfg.get("include_directory_tree", True)
        if include_tree is None
        else include_tree
    )
    tree = ""
    if want_tree:
        tree = capture_directory_tree(
            cwd,
            max_depth=int(ctx_cfg.get("tree_max_depth", 2)),
            max_entries=int(ctx_cfg.get("tree_max_entries", 45)),
            ignore=set(ctx_cfg.get("tree_ignore", [])),
        )

    error_log = extract_error_context(
        clipboard_text=clipboard_text,
        explicit_error=explicit_error,
        raw_prompt=raw_prompt,
        detect_clipboard=bool(ctx_cfg.get("detect_clipboard_errors", True)),
        max_chars=int(ctx_cfg.get("max_error_chars", 2200)),
    )

    custom_hints = ctx_cfg.get("workspace_hints")
    return {
        "machine": detect_machine_profile(),
        "cwd": str(cwd),
        "tools": detect_installed_tools(),
        "directory_tree": tree,
        "project_hints": detect_project_hints(
            cwd,
            custom_hints if isinstance(custom_hints, dict) else None,
        ),
        "error_log": error_log,
    }
