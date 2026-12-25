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

_DEFAULT_TREE_IGNORE = frozenset(
    {
        ".git",
        ".stfolder",
        ".venv",
        ".venv-win",
        ".venv-mac",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
    }
)

_ERROR_PATTERNS = (
    re.compile(r"Traceback \(most recent call last\):", re.IGNORECASE),
    re.compile(
        r"\b(?:SyntaxError|TypeError|ValueError|KeyError|AttributeError|ImportError|"
        r"ModuleNotFoundError|RuntimeError|OSError|FileNotFoundError)\b"
    ),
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


def _get_linux_ram_gb() -> float | None:
    """Read physical RAM in GB from /proc/meminfo on Linux."""
    try:
        meminfo = Path("/proc/meminfo")
        if not meminfo.exists():
            return None
        for line in meminfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("MemTotal:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    return round(int(parts[1]) / (1024**2), 1)
                break
    except OSError:
        return None
    return None


def _get_linux_cpu_name() -> str:
    """Read CPU model name from /proc/cpuinfo on Linux when platform.processor() is empty."""
    proc = platform.processor()
    if proc:
        return proc
    try:
        cpuinfo = Path("/proc/cpuinfo")
        if cpuinfo.exists():
            for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.lower().startswith("model name") and ":" in line:
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.machine() or "x86_64"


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
        cpu_lower = cpu.lower()
        if "ryzen 7" in cpu_lower:
            rig_label = "Ryzen 7 Desktop/AIO Cockpit"
        elif "ryzen" in cpu_lower:
            rig_label = f"Ryzen Workstation ({hostname})"
        else:
            rig_label = f"Windows Workstation ({hostname})"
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
        cpu = _get_linux_cpu_name() if sys_name == "Linux" else (platform.processor() or arch)
        ram_gb = _get_linux_ram_gb() if sys_name == "Linux" else None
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
        try:
            if lms_path.exists():
                found.append("lms")
        except OSError:
            pass
    return found


def _safe_is_symlink(path: Path) -> bool:
    try:
        return path.is_symlink()
    except OSError:
        return False


def _safe_is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def capture_directory_tree(
    root: Path,
    max_depth: int = 2,
    max_entries: int = 45,
    ignore: set[str] | frozenset[str] | None = None,
) -> str:
    """Return a compact, bounded directory tree string for the active workspace."""
    try:
        if not root.exists() or not root.is_dir():
            return "(directory unavailable)"
    except OSError:
        return "(directory unavailable)"

    ignored = _DEFAULT_TREE_IGNORE if ignore is None else ignore
    root_label = root.name or str(root)
    lines: list[str] = [f"{root_label.rstrip('/\\')}/"]
    if max_depth <= 0 or max_entries <= 0:
        return "\n".join(lines)

    count = 0
    truncated = False
    seen_dirs: set[Path] = set()
    try:
        seen_dirs.add(root.resolve())
    except OSError:
        pass

    def _walk(current: Path, prefix: str, depth: int) -> None:
        nonlocal count, truncated
        if depth > max_depth or truncated:
            return
        try:
            raw_entries = [p for p in current.iterdir() if p.name not in ignored]
        except OSError:
            return

        tagged: list[tuple[Path, bool, bool]] = [
            (p, _safe_is_dir(p), _safe_is_symlink(p)) for p in raw_entries
        ]
        tagged.sort(key=lambda item: (not item[1], item[0].name.lower()))

        for idx, (entry, is_dir, is_link) in enumerate(tagged):
            if count >= max_entries:
                truncated = True
                return
            is_last = idx == len(tagged) - 1
            branch = "`-- " if is_last else "|-- "
            if is_link:
                suffix = "/ [symlink]" if is_dir else " [symlink]"
            else:
                suffix = "/" if is_dir else ""
            lines.append(f"{prefix}{branch}{entry.name}{suffix}")
            count += 1
            if is_dir and not is_link and depth < max_depth:
                try:
                    resolved = entry.resolve()
                    if resolved in seen_dirs:
                        continue
                    seen_dirs.add(resolved)
                except OSError:
                    continue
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


def _read_tail_text(path: Path, max_chars: int) -> tuple[str, bool]:
    """Read at most the tail window of a potentially large text file safely."""
    max_bytes = max(max_chars * 4, 8192)
    size = path.stat().st_size
    truncated = size > max_bytes
    with path.open("rb") as handle:
        if truncated:
            handle.seek(size - max_bytes)
        raw = handle.read(max_bytes)
    text = raw.decode("utf-8", errors="replace")
    if truncated and "\n" in text:
        # Drop any partial first line left from mid-file byte seek.
        text = text.split("\n", 1)[1]
    return text, truncated


def _is_compiled_xml_blob(text: str) -> bool:
    """Return True if text appears to be an already-compiled prompt XML block."""
    stripped = text.strip()
    return (
        stripped.startswith("<role>")
        and "</context>" in stripped
        and "</constraints>" in stripped
        and "</task>" in stripped
        and stripped.endswith("</output_format>")
    )


def _normalize_for_dedup(text: str) -> str:
    """Collapse whitespace and line endings for duplicate error-log detection."""
    return " ".join(text.replace("\r\n", "\n").replace("\r", "\n").split())


def extract_error_context(
    clipboard_text: str | None,
    explicit_error: str | None,
    raw_prompt: str,
    detect_clipboard: bool = True,
    max_chars: int = 2200,
) -> str | None:
    """Resolve an explicit error file/text or a clipboard error log."""
    candidate = ""
    file_truncated = False

    if explicit_error:
        is_candidate_path = (
            "\n" not in explicit_error
            and "\r" not in explicit_error
            and "\x00" not in explicit_error
            and len(explicit_error) < 4096
        )
        loaded_from_file = False
        if is_candidate_path:
            maybe_path = Path(explicit_error)
            try:
                if maybe_path.exists() and maybe_path.is_file():
                    candidate, file_truncated = _read_tail_text(maybe_path, max_chars)
                    loaded_from_file = True
            except OSError:
                loaded_from_file = False
        if not loaded_from_file:
            candidate = explicit_error
    elif detect_clipboard and clipboard_text:
        clip_clean = clipboard_text.strip()
        if clip_clean and not _is_compiled_xml_blob(clip_clean):
            clip_norm = _normalize_for_dedup(clip_clean)
            raw_norm = _normalize_for_dedup(raw_prompt)
            already_in_prompt = clip_norm == raw_norm or (
                len(clip_norm) >= 24 and clip_norm in raw_norm
            )
            if not already_in_prompt and looks_like_error_log(clip_clean):
                candidate = clip_clean

    candidate = candidate.strip()
    if not candidate:
        return None
    if len(candidate) > max_chars:
        return "... [truncated]\n" + candidate[-max_chars:]
    if file_truncated:
        return "... [truncated]\n" + candidate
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
    try:
        if (cwd / "AGENTS.md").exists():
            hints.append(f"Workspace rules file present: {cwd / 'AGENTS.md'}")
        if (cwd / "pyproject.toml").exists() or (cwd / "requirements.txt").exists():
            hints.append("Python project markers detected.")
        if (cwd / "package.json").exists():
            hints.append("Node.js project markers detected.")
    except OSError:
        pass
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
    ctx_cfg = cfg.get("context") if isinstance(cfg.get("context"), dict) else {}
    want_tree = (
        bool(ctx_cfg.get("include_directory_tree", True))
        if include_tree is None
        else bool(include_tree)
    )
    tree = ""
    if want_tree:
        raw_ignore = ctx_cfg.get("tree_ignore")
        ignore_set = (
            {str(item) for item in raw_ignore}
            if isinstance(raw_ignore, list)
            else None
        )
        tree = capture_directory_tree(
            cwd,
            max_depth=int(ctx_cfg.get("tree_max_depth", 2)),
            max_entries=int(ctx_cfg.get("tree_max_entries", 45)),
            ignore=ignore_set,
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
