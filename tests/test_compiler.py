"""Comprehensive unit tests for the Context-Aware Prompt Compiler."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from prompt_compiler.cleaner import (  # noqa: E402
    enforce_no_em_dash,
    strip_llm_chatter,
    strip_voice_fillers,
)
from prompt_compiler.cli import main as cli_main  # noqa: E402
from prompt_compiler.compiler import compile_prompt, is_already_compiled  # noqa: E402
from prompt_compiler.config import load_config  # noqa: E402
from prompt_compiler.env_context import (  # noqa: E402
    capture_directory_tree,
    extract_error_context,
    looks_like_error_log,
)
from prompt_compiler.hotkey_daemon import _parse_win_hotkey  # noqa: E402
from prompt_compiler.routing import resolve_mode  # noqa: E402


class CleanerTests(unittest.TestCase):
    def test_strip_voice_fillers_preserves_code_and_flags(self) -> None:
        raw = (
            "Um, hey AI, can you like, basically fix the the bug in "
            "`C:\\Users\\devuser\\app.py` and run `--mode antigravity` you know"
        )
        cleaned = strip_voice_fillers(raw)
        self.assertNotIn("um", cleaned.lower().split())
        self.assertNotIn("basically", cleaned.lower())
        self.assertNotIn("the the", cleaned.lower())
        self.assertTrue(cleaned.startswith("Fix the bug"))
        self.assertIn("`C:\\Users\\devuser\\app.py`", cleaned)
        self.assertIn("`--mode antigravity`", cleaned)

    def test_enforce_no_em_dash_keeps_cli_flags_intact(self) -> None:
        text = "Run `python pc.py --mode field` \u2014 then verify -- also check `a -- b`."
        out = enforce_no_em_dash(text)
        self.assertNotIn("\u2014", out)
        self.assertIn("`python pc.py --mode field`", out)
        self.assertIn("`a -- b`", out)
        self.assertNotIn(" -- ", out.replace("`a -- b`", ""))

    def test_strip_llm_chatter_unwraps_xml_fences(self) -> None:
        raw = "Sure! Here is your prompt:\n```xml\n<role>Dev</role>\n<task>Fix it</task>\n```"
        cleaned = strip_llm_chatter(raw)
        self.assertTrue(cleaned.startswith("<role>"))
        self.assertTrue(cleaned.endswith("</task>"))


class EnvironmentContextTests(unittest.TestCase):
    def test_capture_directory_tree_respects_ignores_and_limits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".git").mkdir()
            (root / ".git" / "HEAD").write_text("ref", encoding="utf-8")
            (root / "src").mkdir()
            (root / "src" / "main.py").write_text("print(1)", encoding="utf-8")
            (root / "README.md").write_text("hi", encoding="utf-8")

            tree = capture_directory_tree(root, max_depth=2, max_entries=20)
            self.assertIn("src/", tree)
            self.assertIn("main.py", tree)
            self.assertIn("README.md", tree)
            self.assertNotIn(".git", tree)

    def test_error_log_detection_and_deduplication(self) -> None:
        trace = (
            "Traceback (most recent call last):\n"
            '  File "pc.py", line 10, in <module>\n'
            "ValueError: invalid mode"
        )
        self.assertTrue(looks_like_error_log(trace))
        self.assertFalse(looks_like_error_log("Fix my printer driver"))

        # Clipboard identical to prompt should not inject duplicate error_log.
        self.assertIsNone(
            extract_error_context(
                clipboard_text=trace,
                explicit_error=None,
                raw_prompt=trace,
            )
        )
        # Clipboard error log distinct from spoken prompt should be injected.
        extracted = extract_error_context(
            clipboard_text=trace,
            explicit_error=None,
            raw_prompt="Why is pc.py crashing?",
        )
        self.assertIsNotNone(extracted)
        self.assertIn("ValueError: invalid mode", extracted or "")


class CompilerAndBackendTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = load_config()

    def test_all_three_routing_modes_compile_deterministically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            for mode in ("antigravity", "snhu", "field"):
                res = compile_prompt(
                    raw_text="um check the config and also run tests",
                    mode=mode,
                    cwd=cwd,
                    backend="deterministic",
                    cfg=self.cfg,
                )
                self.assertEqual(res.mode, mode)
                self.assertEqual(res.backend, "deterministic")
                self.assertTrue(is_already_compiled(res.xml))
                self.assertNotIn("\u2014", res.xml)
                self.assertIn("<role>", res.xml)
                self.assertIn("<context>", res.xml)
                self.assertIn("<constraints>", res.xml)
                self.assertIn("<task>", res.xml)
                self.assertIn("<output_format>", res.xml)
                self.assertIn("Never use em-dashes", res.xml)

    def test_snhu_mode_includes_apa_and_gateway_invariants(self) -> None:
        res = compile_prompt(
            raw_text="summarize IT 200 network topology scenario 2",
            mode="snhu",
            backend="deterministic",
            include_tree=False,
            cfg=self.cfg,
        )
        self.assertIn("APA 7th Edition", res.xml)
        self.assertIn("Bridge/AP mode", res.xml)

    def test_lmstudio_backend_then_ollama_fallback_via_mock_http(self) -> None:
        def fake_http_json(url: str, payload=None, timeout: float = 1.0):
            if url.endswith("/v1/models"):
                return {"data": [{"id": "Llama-3.2-3B-Instruct-GGUF"}]}
            if url.endswith("/v1/chat/completions"):
                return {
                    "choices": [
                        {
                            "message": {
                                "content": (
                                    "<role>Systems Engineer \u2014 Strict</role>\n"
                                    "<task>1. Inspect `pc.py`.</task>\n"
                                    "<output_format>Exact diff and test output.</output_format>"
                                )
                            }
                        }
                    ]
                }
            raise ConnectionRefusedError("offline")

        with (
            mock.patch("prompt_compiler.llm_backend._is_tcp_open", return_value=True),
            mock.patch("prompt_compiler.llm_backend._http_json", side_effect=fake_http_json),
        ):
            res = compile_prompt(
                raw_text="um inspect pc.py",
                mode="antigravity",
                backend="auto",
                include_tree=False,
                cfg=self.cfg,
            )
        self.assertEqual(res.backend, "lmstudio")
        self.assertEqual(res.model, "Llama-3.2-3B-Instruct-GGUF")
        self.assertNotIn("\u2014", res.xml)
        self.assertIn("1. Inspect `pc.py`.", res.xml)

        # Simulate LM Studio offline and Ollama online.
        def fake_ollama_only(url: str, payload=None, timeout: float = 1.0):
            if "/api/tags" in url:
                return {"models": [{"name": "llama3.1:8b"}]}
            if "/api/chat" in url:
                return {
                    "message": {
                        "content": (
                            "<role>Field Tech</role>\n"
                            "<task>Check SMART health.</task>\n"
                            "<output_format>Runbook steps.</output_format>"
                        )
                    }
                }
            raise ConnectionRefusedError("lmstudio offline")

        with (
            mock.patch("prompt_compiler.llm_backend._is_tcp_open", return_value=True),
            mock.patch("prompt_compiler.llm_backend._http_json", side_effect=fake_ollama_only),
        ):
            res2 = compile_prompt(
                raw_text="check disk health",
                mode="field",
                backend="auto",
                include_tree=False,
                cfg=self.cfg,
            )
        self.assertEqual(res2.backend, "ollama")
        self.assertEqual(res2.model, "llama3.1:8b")

    def test_unknown_mode_raises(self) -> None:
        with self.assertRaises(ValueError):
            resolve_mode(self.cfg, "nonexistent_mode")

    def test_win32_hotkey_parser_and_config_bindings(self) -> None:
        mods, vk = _parse_win_hotkey("<ctrl>+<alt>+<shift>+1")
        self.assertEqual(mods, 0x4000 | 0x0002 | 0x0001 | 0x0004)
        self.assertEqual(vk, ord("1"))

        mods2, vk2 = _parse_win_hotkey("<ctrl>+<alt>+<shift>+<space>")
        self.assertEqual(vk2, 0x20)
        self.assertEqual(mods2, mods)

        for os_key in ("windows", "darwin"):
            for combo in self.cfg["hotkeys"][os_key].values():
                if os_key == "windows":
                    _parse_win_hotkey(combo)
                try:
                    from pynput import keyboard

                    parsed = keyboard.HotKey.parse(combo)
                    self.assertTrue(len(parsed) >= 2)
                except ImportError:
                    pass

    def test_cli_compile_and_modes(self) -> None:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli_main(
                ["compile", "-m", "field", "-b", "deterministic", "--no-tree", "fix wifi"]
            )
        self.assertEqual(code, 0)
        self.assertIn("<target_mode>field", out.getvalue())

        out_modes = io.StringIO()
        with redirect_stdout(out_modes):
            code2 = cli_main(["modes"])
        self.assertEqual(code2, 0)
        self.assertIn("antigravity", out_modes.getvalue())
        self.assertIn("snhu", out_modes.getvalue())
        self.assertIn("field", out_modes.getvalue())


if __name__ == "__main__":
    unittest.main()
