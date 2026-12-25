"""Local loopback web studio UI server and app-window launcher."""

from __future__ import annotations

import hmac
import html as html_lib
import json
import os
import platform
import plistlib
import secrets
import shutil
import subprocess
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .audit import record_security_event
from .cleaner import extract_xml_tag
from .clipboard import get_clipboard, get_clipboard_html, set_clipboard
from .compiler import compile_prompt
from .config import PROJECT_ROOT, load_config
from .env_context import detect_installed_tools, detect_machine_profile, looks_like_error_log
from .hotkey_daemon import DaemonState, HotkeyHandle, start_hotkey_background
from .llm_backend import (
    get_lan_bearer_token,
    probe_lan_lmstudio,
    probe_lmstudio,
    probe_ollama,
)
from .routing import available_modes
from .tier1_regex import SecurityGateError
from .tier3_verifier import verify_model_output

ASSETS_DIR = Path(__file__).resolve().parent / "ui_assets"
SESSION_FILE = PROJECT_ROOT / "logs" / "ui_session.json"
DEFAULT_UI_PORT = 47821
MAX_JSON_BODY_BYTES = 2_000_000
MAX_CLIPBOARD_HTML_CHARS = 500_000
SESSION_COOKIE_NAME = "pc_session"
VALID_BACKENDS = frozenset({"auto", "lmstudio", "ollama", "lan", "deterministic"})

CONTENT_SECURITY_POLICY = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)
PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"


class _RequestError(Exception):
    """Typed HTTP request validation error with explicit status code."""

    def __init__(self, status: HTTPStatus, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class _StudioHTTPServer(ThreadingHTTPServer):
    """Loopback HTTP server with daemon worker threads for clean shutdown."""

    daemon_threads = True
    allow_reuse_address = True


def _now_hhmmss() -> str:
    return datetime.now().strftime("%H:%M:%S")


def _resolve_allowed_workspace_roots(cfg: dict[str, Any], active_cwd: Path) -> list[Path]:
    """Return resolved workspace roots permitted for Studio compile cwd overrides."""
    sec = cfg.get("security", {})
    raw_roots = sec.get("allowed_workspace_roots") if isinstance(sec, dict) else None
    configured: list[Path] = []
    if isinstance(raw_roots, list):
        for item in raw_roots:
            if isinstance(item, str) and item.strip():
                try:
                    resolved = Path(item).expanduser().resolve()
                except OSError:
                    continue
                if resolved not in configured:
                    configured.append(resolved)
    if configured:
        return configured

    defaults: list[Path] = []
    for candidate in (active_cwd, Path.home()):
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved not in defaults:
            defaults.append(resolved)
    return defaults


def _is_within_allowed_roots(target: Path, roots: list[Path]) -> bool:
    """Return True if target resolves inside at least one permitted root directory."""
    try:
        resolved_target = Path(os.path.normcase(str(target.resolve())))
    except OSError:
        return False
    for root in roots:
        try:
            resolved_root = Path(os.path.normcase(str(root.resolve())))
            if resolved_target.is_relative_to(resolved_root):
                return True
        except (OSError, ValueError):
            continue
    return False


def _discover_cwd_presets(active_cwd: Path, cfg: dict[str, Any] | None = None) -> list[dict[str, str]]:
    """Build existing workspace preset options permitted by the active workspace root policy."""
    active_cfg = cfg or {}
    allowed_roots = _resolve_allowed_workspace_roots(active_cfg, active_cwd)
    home = Path.home()
    candidates: list[tuple[str, Path]] = [
        ("Current Folder", active_cwd),
        ("Project Root", PROJECT_ROOT),
        ("Projects", home / "Projects"),
        ("Documents", home / "Documents"),
        ("Desktop", home / "Desktop"),
        ("Home", home),
    ]
    sec = active_cfg.get("security", {})
    if isinstance(sec, dict) and sec.get("allowed_workspace_roots"):
        for root in allowed_roots:
            candidates.insert(1, (root.name or str(root), root))

    presets: list[dict[str, str]] = []
    seen: set[str] = set()
    for label, path in candidates:
        try:
            resolved = path.resolve()
        except OSError:
            continue
        resolved_key = os.path.normcase(str(resolved))
        if (
            resolved.exists()
            and resolved.is_dir()
            and resolved_key not in seen
            and _is_within_allowed_roots(resolved, allowed_roots)
        ):
            seen.add(resolved_key)
            presets.append({"label": label, "path": str(resolved)})
    return presets


def _parse_xml_sections(xml: str) -> dict[str, str]:
    """Extract structured prompt tags cleanly for card-based rendering."""
    return {
        tag: (extract_xml_tag(xml, tag) or "")
        for tag in ("role", "context", "constraints", "task", "output_format")
    }


def _probe_llm_status(cfg: dict[str, Any]) -> dict[str, str | None]:
    """Probe configured local and LAN LLM endpoints."""
    llm_cfg = cfg.get("llm", {})
    preferred = str(cfg.get("preferred_model", "Llama-3.2-3B-Instruct"))
    timeout = float(llm_cfg.get("probe_timeout_sec", 0.45))

    lms_url = str(llm_cfg.get("lmstudio_url", "http://127.0.0.1:1234/v1"))
    ol_url = str(llm_cfg.get("ollama_url", "http://127.0.0.1:11434"))
    lan_url = str(llm_cfg.get("lan_lmstudio_url", "")).strip()
    allow_remote_http = bool(llm_cfg.get("allow_remote_http", False))

    lan_model: str | None = None
    if lan_url:
        lan_model = probe_lan_lmstudio(
            lan_url,
            preferred,
            timeout=timeout,
            allow_remote_http=allow_remote_http,
            bearer_token=get_lan_bearer_token(cfg),
        )

    return {
        "lmstudio_url": lms_url,
        "lmstudio_model": probe_lmstudio(lms_url, preferred, timeout=timeout),
        "ollama_url": ol_url,
        "ollama_model": probe_ollama(
            ol_url, str(llm_cfg.get("ollama_model", "llama3.2:3b")), timeout=timeout
        ),
        "lan_url": lan_url or None,
        "lan_model": lan_model,
    }


@dataclass
class StudioAppState:
    """Thread-safe shared state for the local Prompt Compiler UI server."""

    cfg: dict[str, Any]
    cwd: Path
    token: str
    keep_alive: bool = False
    machine: dict[str, str] = field(default_factory=detect_machine_profile)
    tools: list[str] = field(default_factory=detect_installed_tools)
    llm_status: dict[str, str | None] = field(default_factory=dict)
    hotkeys_handle: HotkeyHandle | None = None
    daemon_state: DaemonState | None = None
    shutdown_cb: Any = None
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _events: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=40))
    _seq: int = 0
    _active_mode: str = ""
    _mode_seq: int = 0
    _latest_hotkey_compile: dict[str, Any] | None = None
    _latest_hotkey_verify: dict[str, Any] | None = None
    _latest_hotkey_alert: dict[str, Any] | None = None
    _shutdown_initiated: bool = False

    def __post_init__(self) -> None:
        modes = available_modes(self.cfg)
        default_mode = str(self.cfg.get("default_mode", "coding")).lower()
        if modes and default_mode not in modes:
            default_mode = modes[0]
        self._active_mode = default_mode

    def get_keep_alive(self) -> bool:
        with self._lock:
            return bool(self.keep_alive)

    def set_keep_alive(self, enabled: bool) -> bool:
        with self._lock:
            self.keep_alive = bool(enabled)
            return self.keep_alive

    def get_active_mode(self) -> str:
        with self._lock:
            return self._active_mode

    def set_active_mode(self, mode: str, *, source: str = "ui") -> str:
        """Validate and update active default mode, syncing background daemon state."""
        normalized = mode.strip().lower()
        modes = available_modes(self.cfg)
        if normalized not in modes:
            raise ValueError(f"Unknown mode '{mode}'. Valid modes: {', '.join(modes)}")

        with self._lock:
            changed = normalized != self._active_mode
            self._active_mode = normalized
            if changed:
                self._seq += 1
                self._mode_seq = self._seq
                if source != "ui":
                    self._events.appendleft(
                        {
                            "seq": self._seq,
                            "time": _now_hhmmss(),
                            "kind": "mode",
                            "source": source,
                            "mode": normalized,
                            "status": "ok",
                            "message": f"Active mode: {normalized}",
                        }
                    )

        if self.daemon_state is not None:
            set_mode_fn = getattr(self.daemon_state, "set_mode", None)
            if callable(set_mode_fn):
                set_mode_fn(normalized)
            else:
                daemon_lock = getattr(self.daemon_state, "_lock", None)
                if daemon_lock is not None:
                    with daemon_lock:
                        self.daemon_state.active_mode = normalized
                else:
                    self.daemon_state.active_mode = normalized

        return normalized

    def push_event(self, payload: dict[str, Any]) -> None:
        """Record a UI or hotkey event safely for live feed polling."""
        with self._lock:
            self._seq += 1
            entry = {
                "seq": self._seq,
                "time": _now_hhmmss(),
                **payload,
            }
            self._events.appendleft(entry)

            kind = payload.get("kind")
            source = payload.get("source")
            status = payload.get("status")

            if kind == "mode" and payload.get("mode"):
                mode_val = str(payload["mode"]).strip().lower()
                if mode_val in available_modes(self.cfg):
                    self._active_mode = mode_val
                    self._mode_seq = self._seq

            if source == "hotkey" and kind == "compile":
                if status == "ok":
                    xml = str(payload.get("xml", ""))
                    self._latest_hotkey_compile = {
                        "seq": self._seq,
                        "mode": payload.get("mode"),
                        "backend": payload.get("backend"),
                        "model": payload.get("model"),
                        "elapsed_ms": payload.get("elapsed_ms"),
                        "redaction_counts": dict(payload.get("redaction_counts") or {}),
                        "security_warnings": list(payload.get("security_warnings") or []),
                        "triage_risk": payload.get("triage_risk", "none"),
                        "had_error_log": "<untrusted_data" in xml,
                        "xml": xml,
                        "sections": _parse_xml_sections(xml),
                    }
                elif status in ("blocked", "error"):
                    self._latest_hotkey_alert = {
                        "seq": self._seq,
                        "status": str(status),
                        "mode": payload.get("mode"),
                        "message": str(payload.get("message", "Hotkey compilation failed.")),
                    }
            elif source == "hotkey" and kind == "verify":
                self._latest_hotkey_verify = {
                    "seq": self._seq,
                    "safe": bool(payload.get("safe", False)),
                    "risk_level": str(payload.get("risk_level", "none")),
                    "findings": list(payload.get("findings") or []),
                    "elapsed_ms": int(payload.get("elapsed_ms", 0)),
                    "message": str(payload.get("message", "")),
                }

    def snapshot_events(self) -> dict[str, Any]:
        with self._lock:
            return {
                "latest_seq": self._seq,
                "active_mode": self._active_mode,
                "mode_seq": self._mode_seq,
                "events": list(self._events),
                "latest_hotkey_compile": self._latest_hotkey_compile,
                "latest_hotkey_verify": self._latest_hotkey_verify,
                "latest_hotkey_alert": self._latest_hotkey_alert,
            }

    def refresh_llm(self) -> dict[str, str | None]:
        status = _probe_llm_status(self.cfg)
        with self._lock:
            self.llm_status = dict(status)
            return dict(self.llm_status)

    def trigger_shutdown(self) -> bool:
        """Initiate server and hotkey shutdown at most once."""
        with self._lock:
            self.keep_alive = False
            if self._shutdown_initiated:
                return False
            self._shutdown_initiated = True
            cb = self.shutdown_cb
            hk = self.hotkeys_handle

        def _do_shutdown() -> None:
            if hk is not None:
                try:
                    hk.stop()
                except Exception:
                    pass
            if cb is not None:
                try:
                    cb()
                except Exception:
                    pass

        threading.Thread(target=_do_shutdown, daemon=True).start()
        return True

    def status_payload(self) -> dict[str, Any]:
        sys_key = "darwin" if platform.system() == "Darwin" else "windows"
        hotkeys = dict(self.cfg.get("hotkeys", {}).get(sys_key, {}))
        modes = [
            {
                "id": key,
                "label": str(self.cfg["modes"][key].get("label", key)),
                "objective": str(self.cfg["modes"][key].get("objective", "")),
            }
            for key in available_modes(self.cfg)
        ]
        hk = self.hotkeys_handle
        with self._lock:
            active_mode = self._active_mode
            mode_seq = self._mode_seq
            latest_seq = self._seq
            llm_snapshot = dict(self.llm_status)
            keep_alive = bool(self.keep_alive)
            events_list = list(self._events)
            cwd_snapshot = self.cwd

        return {
            "default_mode": str(self.cfg.get("default_mode", "coding")),
            "active_mode": active_mode,
            "mode_seq": mode_seq,
            "latest_seq": latest_seq,
            "modes": modes,
            "hotkeys": hotkeys,
            "hotkeys_status": {
                "active": bool(hk and hk.active),
                "engine": hk.engine if hk else "disabled",
                "error": hk.error if hk else None,
            },
            "machine": dict(self.machine),
            "tools": list(self.tools),
            "llm": llm_snapshot,
            "cwd": str(cwd_snapshot),
            "cwd_presets": _discover_cwd_presets(cwd_snapshot, self.cfg),
            "security": dict(self.cfg.get("security", {})),
            "keep_alive": keep_alive,
            "events": events_list,
        }


def _make_handler(app: StudioAppState, server_port: int) -> type[BaseHTTPRequestHandler]:
    """Bind handler class to app state and loopback port."""
    allowed_hosts = frozenset({f"127.0.0.1:{server_port}", f"localhost:{server_port}"})
    allowed_origins = frozenset({f"http://127.0.0.1:{server_port}", f"http://localhost:{server_port}"})

    class _StudioHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 15.0

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _is_loopback_host(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            return host in allowed_hosts

        def _is_allowed_origin(self) -> bool:
            origin = (self.headers.get("Origin") or "").strip().lower()
            if origin and origin not in allowed_origins:
                return False
            fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
            if fetch_site and fetch_site not in ("same-origin", "none"):
                return False
            return True

        def _extract_cookie_token(self) -> str:
            raw_cookie = self.headers.get("Cookie") or ""
            if not raw_cookie:
                return ""
            jar: SimpleCookie[str] = SimpleCookie()
            try:
                jar.load(raw_cookie)
            except Exception:
                return ""
            morsel = jar.get(SESSION_COOKIE_NAME)
            return morsel.value if morsel is not None else ""

        def _has_valid_token(self, query_token: str | None = None) -> bool:
            supplied = query_token if query_token is not None else (self.headers.get("X-PC-Token") or "")
            return bool(supplied) and hmac.compare_digest(supplied, app.token)

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            content_type: str,
            *,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Content-Security-Policy", CONTENT_SECURITY_POLICY)
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Permissions-Policy", PERMISSIONS_POLICY)
                self.send_header("Cache-Control", "no-store")
                if extra_headers:
                    for key, value in extra_headers.items():
                        self.send_header(key, value)
                self.end_headers()
                if body:
                    self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, OSError):
                self.close_connection = True

        def _send_json(
            self,
            status: int,
            payload: dict[str, Any],
            *,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send_bytes(
                status,
                raw,
                "application/json; charset=utf-8",
                extra_headers=extra_headers,
            )

        def _send_method_not_allowed(self) -> None:
            if not self._is_loopback_host():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid Host header."})
                return
            self._send_json(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"error": "Method not allowed."},
                extra_headers={"Allow": "GET, POST"},
            )

        def _read_json_body(self) -> dict[str, Any]:
            transfer_encoding = (self.headers.get("Transfer-Encoding") or "").strip().lower()
            if transfer_encoding and transfer_encoding != "identity":
                raise _RequestError(HTTPStatus.BAD_REQUEST, "Unsupported Transfer-Encoding.")

            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                return {}

            stripped_length = raw_length.strip()
            if not stripped_length or not stripped_length.isdigit():
                raise _RequestError(HTTPStatus.BAD_REQUEST, "Invalid Content-Length header.")

            length = int(stripped_length)
            if length == 0:
                return {}
            if length > MAX_JSON_BODY_BYTES:
                raise _RequestError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Payload too large.")

            try:
                raw_bytes = self.rfile.read(length)
            except (TimeoutError, OSError) as exc:
                raise _RequestError(HTTPStatus.BAD_REQUEST, "Incomplete request body.") from exc

            raw = raw_bytes.decode("utf-8", errors="replace")
            if not raw.strip():
                return {}
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise _RequestError(HTTPStatus.BAD_REQUEST, "Malformed JSON body.") from exc

            if not isinstance(data, dict):
                raise _RequestError(HTTPStatus.BAD_REQUEST, "Expected JSON object.")
            return data

        def do_PUT(self) -> None:  # noqa: N802
            self._send_method_not_allowed()

        def do_DELETE(self) -> None:  # noqa: N802
            self._send_method_not_allowed()

        def do_PATCH(self) -> None:  # noqa: N802
            self._send_method_not_allowed()

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._send_method_not_allowed()

        def do_GET(self) -> None:  # noqa: N802
            if not self._is_loopback_host():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid Host header."})
                return

            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if path == "/":
                qs = urllib.parse.parse_qs(parsed.query)
                token_vals = qs.get("token") or [""]
                query_ok = self._has_valid_token(token_vals[0])
                cookie_ok = (not query_ok) and self._has_valid_token(self._extract_cookie_token())
                if not query_ok and not cookie_ok:
                    self._send_bytes(
                        HTTPStatus.FORBIDDEN,
                        b"Forbidden: missing or invalid session token.",
                        "text/plain; charset=utf-8",
                    )
                    return

                html = (ASSETS_DIR / "index.html").read_text(encoding="utf-8")
                html = html.replace("__PC_SESSION_TOKEN__", html_lib.escape(app.token, quote=True))
                extra: dict[str, str] | None = None
                if query_ok:
                    extra = {
                        "Set-Cookie": f"{SESSION_COOKIE_NAME}={app.token}; HttpOnly; SameSite=Strict; Path=/"
                    }
                self._send_bytes(
                    HTTPStatus.OK,
                    html.encode("utf-8"),
                    "text/html; charset=utf-8",
                    extra_headers=extra,
                )
                return

            if path == "/styles.css":
                css = (ASSETS_DIR / "styles.css").read_bytes()
                self._send_bytes(HTTPStatus.OK, css, "text/css; charset=utf-8")
                return

            if path == "/app.js":
                js = (ASSETS_DIR / "app.js").read_bytes()
                self._send_bytes(HTTPStatus.OK, js, "application/javascript; charset=utf-8")
                return

            if not path.startswith("/api/"):
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})
                return

            if not self._is_allowed_origin() or not self._has_valid_token():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid session token."})
                return

            if path == "/api/status":
                self._send_json(HTTPStatus.OK, app.status_payload())
                return

            if path == "/api/events":
                self._send_json(HTTPStatus.OK, app.snapshot_events())
                return

            if path == "/api/clipboard":
                try:
                    text = get_clipboard()
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                    return
                try:
                    html_text = get_clipboard_html() or ""
                except Exception:
                    html_text = ""
                if len(html_text) > MAX_CLIPBOARD_HTML_CHARS:
                    html_text = html_text[:MAX_CLIPBOARD_HTML_CHARS]
                self._send_json(HTTPStatus.OK, {"text": text, "html": html_text})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown API endpoint."})

        def do_POST(self) -> None:  # noqa: N802
            if not self._is_loopback_host() or not self._is_allowed_origin() or not self._has_valid_token():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden."})
                return

            path = urllib.parse.urlparse(self.path).path
            try:
                body = self._read_json_body()
            except _RequestError as exc:
                self._send_json(exc.status, {"error": exc.message})
                return

            if path == "/api/probe":
                llm = app.refresh_llm()
                status_data = app.status_payload()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "llm": llm,
                        "machine": status_data["machine"],
                        "hotkeys_status": status_data["hotkeys_status"],
                    },
                )
                return

            if path == "/api/mode":
                raw_mode = body.get("mode")
                if not isinstance(raw_mode, str) or not raw_mode.strip():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'mode' must be a non-empty string."})
                    return
                try:
                    active_mode = app.set_active_mode(raw_mode, source="ui")
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, {"active_mode": active_mode})
                return

            if path == "/api/clipboard":
                raw_text = body.get("text", "")
                if raw_text is None:
                    raw_text = ""
                if not isinstance(raw_text, str):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'text' must be a string."})
                    return
                try:
                    set_clipboard(raw_text)
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True})
                return

            if path == "/api/compile":
                raw_text = body.get("text", "")
                if raw_text is None:
                    raw_text = ""
                if not isinstance(raw_text, str):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'text' must be a string."})
                    return
                if not raw_text.strip():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Input prompt is empty."})
                    return

                cwd_val = body.get("cwd")
                if cwd_val is not None and not isinstance(cwd_val, str):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'cwd' must be a string."})
                    return
                cwd_raw = (cwd_val or "").strip()
                if cwd_raw:
                    try:
                        target_cwd = Path(cwd_raw).expanduser().resolve()
                    except OSError:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid workspace path."})
                        return
                else:
                    target_cwd = app.cwd.resolve()

                allowed_roots = _resolve_allowed_workspace_roots(app.cfg, app.cwd)
                if not _is_within_allowed_roots(target_cwd, allowed_roots):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"error": f"Workspace folder is outside allowed roots: {target_cwd}"},
                    )
                    return

                if not target_cwd.exists() or not target_cwd.is_dir():
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": f"Workspace folder does not exist: {target_cwd}"},
                    )
                    return

                mode_val = body.get("mode")
                if mode_val is not None and not isinstance(mode_val, str):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'mode' must be a string."})
                    return
                target_mode = (mode_val or "").strip() or app.get_active_mode()

                backend_val = body.get("backend")
                if backend_val is not None and not isinstance(backend_val, str):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'backend' must be a string."})
                    return
                target_backend = (backend_val or "auto").strip().lower()
                if target_backend not in VALID_BACKENDS:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": f"Invalid backend '{target_backend}'."},
                    )
                    return

                sec_cfg = app.cfg.get("security", {})
                default_strict = (
                    str(sec_cfg.get("injection_policy", "block") if isinstance(sec_cfg, dict) else "block")
                    .strip()
                    .lower()
                    == "block"
                )
                strict_val = body.get("strict")
                if strict_val is None:
                    strict_flag = default_strict
                elif isinstance(strict_val, bool):
                    strict_flag = strict_val
                else:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'strict' must be a boolean."})
                    return

                clipboard_html_val = body.get("clipboard_html")
                if clipboard_html_val is not None and not isinstance(clipboard_html_val, str):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Field 'clipboard_html' must be a string."},
                    )
                    return
                clipboard_html: str | None = None
                if isinstance(clipboard_html_val, str):
                    if len(clipboard_html_val) > MAX_CLIPBOARD_HTML_CHARS:
                        self._send_json(
                            HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                            {"error": "Field 'clipboard_html' is too large."},
                        )
                        return
                    if clipboard_html_val.strip():
                        clipboard_html = clipboard_html_val

                try:
                    clip_text = get_clipboard()
                except Exception:
                    clip_text = ""

                if clipboard_html is None and clip_text.strip():
                    raw_norm = raw_text.strip()
                    clip_norm = clip_text.strip()
                    if raw_norm == clip_norm or clip_norm in raw_norm or looks_like_error_log(clip_text):
                        try:
                            live_html = get_clipboard_html() or ""
                        except Exception:
                            live_html = ""
                        if live_html.strip():
                            clipboard_html = live_html[:MAX_CLIPBOARD_HTML_CHARS]

                try:
                    result = compile_prompt(
                        raw_text=raw_text,
                        mode=target_mode,
                        cwd=target_cwd,
                        clipboard_text=clip_text,
                        clipboard_html=clipboard_html,
                        backend=target_backend,
                        include_tree=bool(body.get("include_tree", True)),
                        cfg=app.cfg,
                        redact_paths=bool(body.get("redact_paths", False)),
                        strict=strict_flag,
                    )
                except SecurityGateError as exc:
                    app.push_event(
                        {
                            "kind": "compile",
                            "source": "ui",
                            "mode": target_mode,
                            "status": "blocked",
                            "message": f"Blocked: {exc}",
                        }
                    )
                    self._send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(exc)})
                    return
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                except Exception as exc:
                    app.push_event(
                        {
                            "kind": "compile",
                            "source": "ui",
                            "mode": target_mode,
                            "status": "error",
                            "message": f"Compile error: {exc}",
                        }
                    )
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                    return

                copied = False
                if body.get("copy_to_clipboard", True):
                    try:
                        set_clipboard(result.xml)
                        copied = True
                    except Exception:
                        copied = False

                summary = f"[{result.mode} | {result.backend}:{result.model} | {result.elapsed_ms}ms]"
                app.push_event(
                    {
                        "kind": "compile",
                        "source": "ui",
                        "mode": result.mode,
                        "status": "ok",
                        "message": summary,
                    }
                )
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "xml": result.xml,
                        "sections": _parse_xml_sections(result.xml),
                        "mode": result.mode,
                        "backend": result.backend,
                        "model": result.model,
                        "elapsed_ms": result.elapsed_ms,
                        "had_error_log": result.had_error_log,
                        "redaction_counts": result.redaction_counts,
                        "security_warnings": result.security_warnings,
                        "triage_risk": result.triage_risk,
                        "copied": copied,
                    },
                )
                return

            if path == "/api/verify":
                raw_text = body.get("text", "")
                if raw_text is None:
                    raw_text = ""
                if not isinstance(raw_text, str):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'text' must be a string."})
                    return
                if not raw_text.strip():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "No text provided to verify."})
                    return

                res = verify_model_output(raw_text)
                record_security_event(
                    "verify",
                    {
                        "safe": res.safe,
                        "risk_level": res.risk_level,
                        "finding_rules": [f.rule_id for f in res.findings],
                        "elapsed_ms": res.elapsed_ms,
                        "source": "ui",
                    },
                    app.cfg,
                )
                msg = (
                    f"Verify SAFE ({res.elapsed_ms}ms)"
                    if res.safe
                    else f"Verify RISK [{res.risk_level.upper()}] ({len(res.findings)} finding(s))"
                )
                app.push_event(
                    {
                        "kind": "verify",
                        "source": "ui",
                        "status": "ok" if res.safe else "risk",
                        "message": msg,
                    }
                )
                self._send_json(HTTPStatus.OK, res.to_dict())
                return

            if path == "/api/keep-alive":
                keep_alive_val = app.set_keep_alive(bool(body.get("keep_alive", False)))
                self._send_json(HTTPStatus.OK, {"keep_alive": keep_alive_val})
                return

            if path == "/api/shutdown":
                self._send_json(HTTPStatus.OK, {"shutting_down": True})
                app.trigger_shutdown()
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown API endpoint."})

    return _StudioHandler


def create_ui_server(
    *,
    cfg: dict[str, Any] | None = None,
    cwd: Path | None = None,
    port: int = DEFAULT_UI_PORT,
    enable_hotkeys: bool = True,
    keep_alive: bool = False,
    prefer_native_win32: bool = True,
    prefer_pynput: bool = False,
) -> tuple[ThreadingHTTPServer, StudioAppState, int]:
    """Instantiate the loopback HTTP server and optional background hotkey listener."""
    active_cfg = cfg or load_config()
    active_cwd = (cwd or Path.cwd()).resolve()
    token = secrets.token_urlsafe(24)

    app = StudioAppState(
        cfg=active_cfg,
        cwd=active_cwd,
        token=token,
        keep_alive=keep_alive,
        llm_status=_probe_llm_status(active_cfg),
    )

    if enable_hotkeys:
        daemon_state = DaemonState(
            cfg=active_cfg,
            cwd=active_cwd,
            on_event=app.push_event,
        )
        app.daemon_state = daemon_state
        app.hotkeys_handle = start_hotkey_background(
            daemon_state,
            prefer_native_win32=prefer_native_win32,
            prefer_pynput=prefer_pynput,
        )

    try:
        try:
            server = _StudioHTTPServer(("127.0.0.1", port), BaseHTTPRequestHandler)
        except OSError:
            server = _StudioHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    except Exception:
        if app.hotkeys_handle is not None:
            app.hotkeys_handle.stop()
        raise

    actual_port = int(server.server_address[1])
    server.RequestHandlerClass = _make_handler(app, actual_port)
    app.shutdown_cb = server.shutdown
    return server, app, actual_port


_CHROMIUM_APP_BINARIES = frozenset(
    {
        "chrome.exe",
        "chrome",
        "google chrome",
        "google-chrome",
        "chromium.exe",
        "chromium",
        "chromium-browser",
        "msedge.exe",
        "msedge",
        "microsoft edge",
        "microsoft-edge",
        "brave.exe",
        "brave",
        "brave browser",
        "brave-browser",
        "vivaldi.exe",
        "vivaldi",
    }
)

_MAC_CHROMIUM_BUNDLES = {
    "com.google.chrome": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "com.microsoft.edgemac": "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "com.brave.browser": "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    "com.vivaldi.vivaldi": "/Applications/Vivaldi.app/Contents/MacOS/Vivaldi",
    "org.chromium.chromium": "/Applications/Chromium.app/Contents/MacOS/Chromium",
}

_LINUX_CHROMIUM_DESKTOPS = {
    "google-chrome.desktop": ("google-chrome", "chrome"),
    "chromium.desktop": ("chromium", "chromium-browser"),
    "chromium-browser.desktop": ("chromium-browser", "chromium"),
    "microsoft-edge.desktop": ("microsoft-edge",),
    "brave-browser.desktop": ("brave-browser",),
    "vivaldi-stable.desktop": ("vivaldi-stable", "vivaldi"),
}


def _parse_windows_command_exe(command: str) -> str | None:
    """Extract the executable path from a Windows shell\\open\\command string."""
    text = command.strip()
    if not text:
        return None
    if text.startswith('"'):
        end = text.find('"', 1)
        if end <= 1:
            return None
        return text[1:end].strip() or None
    lowered = text.lower()
    exe_idx = lowered.find(".exe")
    if exe_idx != -1:
        end = exe_idx + 4
        if end == len(text) or text[end].isspace():
            return text[:end].strip() or None
    first = text.split(None, 1)[0].strip()
    return first or None


def _get_windows_default_browser_exe() -> str | None:
    """Resolve the user's configured Windows default HTTP(S) browser executable."""
    try:
        import winreg
    except ImportError:
        return None

    prog_id = ""
    for scheme in ("https", "http"):
        key_path = rf"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\{scheme}\UserChoice"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                value, _ = winreg.QueryValueEx(key, "ProgId")
            if isinstance(value, str) and value.strip():
                prog_id = value.strip()
                break
        except OSError:
            continue
    if not prog_id:
        return None

    try:
        with winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, rf"{prog_id}\shell\open\command") as key:
            command, _ = winreg.QueryValueEx(key, "")
    except OSError:
        return None
    if not isinstance(command, str):
        return None
    return _parse_windows_command_exe(command)


def _get_macos_default_browser_exe() -> str | None:
    """Resolve the user's macOS default browser executable if it supports --app mode."""
    plist_path = (
        Path.home()
        / "Library"
        / "Preferences"
        / "com.apple.LaunchServices"
        / "com.apple.launchservices.secure.plist"
    )
    try:
        data = plistlib.loads(plist_path.read_bytes())
    except Exception:
        return None
    handlers = data.get("LSHandlers")
    if not isinstance(handlers, list):
        return None
    by_scheme: dict[str, str] = {}
    for entry in handlers:
        if not isinstance(entry, dict):
            continue
        scheme = str(entry.get("LSHandlerURLScheme") or "").strip().lower()
        role = str(entry.get("LSHandlerRoleAll") or "").strip().lower()
        if scheme in ("https", "http") and role and scheme not in by_scheme:
            by_scheme[scheme] = role
    bundle_id = by_scheme.get("https") or by_scheme.get("http")
    if not bundle_id:
        return None
    candidate = _MAC_CHROMIUM_BUNDLES.get(bundle_id)
    if candidate and Path(candidate).is_file():
        return candidate
    return None


def _get_linux_default_browser_exe() -> str | None:
    """Resolve the user's Linux default browser executable if it supports --app mode."""
    desktop = ""
    for cmd in (
        ["xdg-settings", "get", "default-web-browser"],
        ["xdg-mime", "query", "default", "x-scheme-handler/https"],
    ):
        if not shutil.which(cmd[0]):
            continue
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=1.5,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                desktop = proc.stdout.strip().splitlines()[0].strip().lower()
                break
        except Exception:
            continue
    if not desktop:
        return None
    for binary in _LINUX_CHROMIUM_DESKTOPS.get(desktop, ()):
        found = shutil.which(binary)
        if found:
            return found
    return None


def _find_app_browser() -> str | None:
    """Return the OS default browser executable when it supports Chromium --app mode."""
    sys_name = platform.system()
    if sys_name == "Windows":
        exe = _get_windows_default_browser_exe()
        if exe and Path(exe).name.lower() in _CHROMIUM_APP_BINARIES and Path(exe).is_file():
            return exe
        return None
    if sys_name == "Darwin":
        return _get_macos_default_browser_exe()
    return _get_linux_default_browser_exe()


def _browser_profile_dir(browser_exe: str | None = None) -> Path:
    """Return an OS-local app profile path outside Syncthing, isolated per browser."""
    sys_name = platform.system()
    suffix = ""
    if browser_exe:
        stem = Path(browser_exe).stem.lower().replace(" ", "_")
        safe = "".join(ch for ch in stem if ch.isalnum() or ch in ("_", "-"))
        if safe:
            suffix = f"-{safe}"
    leaf = f"AppProfile{suffix}"
    if sys_name == "Windows":
        base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        return base / "PromptCompiler" / leaf
    if sys_name == "Darwin":
        return Path.home() / "Library" / "Caches" / "PromptCompiler" / leaf
    return Path.home() / ".cache" / "prompt_compiler" / leaf


def _open_app_window(url: str) -> subprocess.Popen[bytes] | None:
    """Open the UI in the user's default browser (dedicated --app window if Chromium)."""
    browser = _find_app_browser()
    if browser:
        profile_dir = _browser_profile_dir(browser)
        profile_dir.mkdir(parents=True, exist_ok=True)
        args = [
            browser,
            f"--app={url}",
            f"--user-data-dir={profile_dir}",
            "--no-first-run",
            "--no-default-browser-check",
            "--window-size=1280,860",
        ]
        try:
            return subprocess.Popen(
                args,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except OSError:
            pass
    webbrowser.open(url)
    return None


def _check_existing_session(session_path: Path | None = None) -> str | None:
    """Return active studio URL if another instance is already running."""
    target = session_path or SESSION_FILE
    if not target.exists():
        return None
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        port = int(data["port"])
        token = str(data["token"])
    except Exception:
        return None

    if not (1 <= port <= 65535) or not token:
        return None

    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/status",
        headers={"X-PC-Token": token},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=0.4) as resp:
            if resp.status == 200:
                return f"http://127.0.0.1:{port}/?token={urllib.parse.quote(token)}"
    except Exception:
        pass
    return None


def _restrict_windows_file_acl(target: Path) -> None:
    """Best-effort owner-only ACL restriction for sensitive files on Windows."""
    if os.name != "nt":
        return
    try:
        icacls = shutil.which("icacls")
        user = (os.environ.get("USERNAME") or "").strip()
        if not icacls or not user:
            return
        kwargs: dict[str, Any] = {
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
            "timeout": 3.0,
            "check": False,
        }
        create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if create_no_window:
            kwargs["creationflags"] = create_no_window
        subprocess.run(
            [icacls, str(target), "/inheritance:r", "/grant:r", f"{user}:(F)"],
            **kwargs,
        )
    except Exception:
        pass


def _write_session_file(port: int, token: str, session_path: Path | None = None) -> None:
    """Persist loopback session info with owner-only permissions (POSIX 0o600 / Windows ACL)."""
    target = session_path or SESSION_FILE
    payload = json.dumps({"port": port, "token": token, "pid": os.getpid()}).encode("utf-8")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(str(target), flags, 0o600)
            try:
                os.write(fd, payload)
            finally:
                os.close(fd)
            os.chmod(target, 0o600)
        else:
            target.write_bytes(payload)
            _restrict_windows_file_acl(target)
    except OSError:
        pass


def _remove_session_file(session_path: Path | None = None) -> None:
    target = session_path or SESSION_FILE
    try:
        if target.exists():
            data = json.loads(target.read_text(encoding="utf-8"))
            if int(data.get("pid", -1)) == os.getpid():
                target.unlink(missing_ok=True)
    except Exception:
        pass


def _show_fatal_alert(message: str) -> None:
    """Log startup errors and surface a native popup when launched headlessly."""
    log_path = PROJECT_ROOT / "logs" / "ui_startup.log"
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(f"[{datetime.now().isoformat(timespec='seconds')}] {message}\n")
    except OSError:
        pass

    if platform.system() == "Windows":
        try:
            import ctypes

            ctypes.windll.user32.MessageBoxW(None, message, "Prompt Compiler Studio Error", 0x10)
        except Exception:
            pass


def launch_ui_app(
    *,
    cwd: Path | None = None,
    port: int = DEFAULT_UI_PORT,
    no_browser: bool = False,
    keep_alive: bool = False,
    prefer_native_win32: bool = True,
    prefer_pynput: bool = False,
) -> int:
    """Start the local studio UI server, enable global hotkeys, and open the desktop window."""
    try:
        existing_url = _check_existing_session()
        if existing_url and not no_browser:
            _open_app_window(existing_url)
            return 0

        server, app, actual_port = create_ui_server(
            cwd=cwd,
            port=port,
            enable_hotkeys=True,
            keep_alive=keep_alive,
            prefer_native_win32=prefer_native_win32,
            prefer_pynput=prefer_pynput,
        )
        _write_session_file(actual_port, app.token)
        url = f"http://127.0.0.1:{actual_port}/?token={urllib.parse.quote(app.token)}"

        serve_thread = threading.Thread(target=server.serve_forever, daemon=True)
        serve_thread.start()

        browser_proc: subprocess.Popen[bytes] | None = None
        if no_browser:
            print(f"Prompt Compiler Studio running at: {url}", flush=True)
        else:
            started_at = time.monotonic()
            browser_proc = _open_app_window(url)
            if browser_proc is not None:
                def _watch_window() -> None:
                    browser_proc.wait()
                    lived = time.monotonic() - started_at
                    # Only auto-exit if the dedicated app window actually stayed open for >=2s
                    # and user has not checked "Background Hotkeys".
                    if lived >= 2.0 and not app.get_keep_alive():
                        app.trigger_shutdown()

                threading.Thread(target=_watch_window, daemon=True).start()

        try:
            while serve_thread.is_alive():
                serve_thread.join(timeout=0.5)
        except KeyboardInterrupt:
            pass
        finally:
            if app.hotkeys_handle is not None:
                try:
                    app.hotkeys_handle.stop()
                except Exception:
                    pass
            try:
                server.shutdown()
            except Exception:
                pass
            serve_thread.join(timeout=2.0)
            try:
                server.server_close()
            except Exception:
                pass
            _remove_session_file()
        return 0
    except Exception as exc:
        _show_fatal_alert(f"Failed to start Prompt Compiler Studio: {exc}")
        return 1
