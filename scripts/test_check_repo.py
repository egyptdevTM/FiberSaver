"""Unit tests for scripts/check_repo.py prose/release-note hygiene guards."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_repo  # noqa: E402


class ValidateProseHygieneTests(unittest.TestCase):
    def test_clean_release_note_passes(self) -> None:
        errors: list[str] = []
        note = (
            "### Developer & Security Fixes\n"
            "- Safe allowlist (`important`, `all`, `third-party`, `3p`, `document`, `doc`).\n"
            "- Added `tier2`, `runtime.KeepAlive`, `busy` checkpoint, CSP `frame-ancestors 'none'`.\n"
            "- Opt-in dev build `bin\\FiberSaver-dev.exe`, `verify.ps1`, `amd64`/`arm64`.\n"
            "```powershell\n"
            "go test ./internal/...\n"
            "```\n"
        )
        check_repo.validate_prose_hygiene("release:v0.15.4", note, errors)
        self.assertEqual(errors, [])

    def test_detects_escape_mangled_control_chars_like_v0154(self) -> None:
        cases = [
            ("bell \\a", "`\x07ll`"),
            ("backspace \\b", "`\x08usy`"),
            ("vertical tab \\v", "`\x0berify.ps1`"),
            ("formfeed \\f", "`\x0crame-ancestors`"),
            ("bare \\r", "`\runtime.KeepAlive`"),
            ("tab before word \\t", "`\third-party`"),
            ("stray upward arrow", "CSP \u2b06rame-ancestors 'none'"),
            ("replacement char", "bad \ufffd char"),
            ("em-dash", "one \u2014 two"),
        ]
        for label, sample in cases:
            with self.subTest(label=label):
                errors: list[str] = []
                check_repo.validate_prose_hygiene("release:test", sample, errors)
                self.assertTrue(errors, f"expected error for {label}: {sample!r}")

    def test_detects_known_mangled_fragments_even_without_control_chars(self) -> None:
        for frag in (
            "hird-party",
            "untime.KeepAlive",
            "rame-ancestors",
            "erify.ps1",
            "ier2",
            "usy checkpoint",
        ):
            with self.subTest(frag=frag):
                errors: list[str] = []
                check_repo.validate_prose_hygiene("release:test", f"Fixed {frag} issue.", errors)
                self.assertTrue(errors, f"expected error for fragment {frag!r}")

    def test_detects_odd_inline_backticks_and_unbalanced_fences(self) -> None:
        e1: list[str] = []
        check_repo.validate_prose_hygiene("release:test", "broken `code", e1)
        self.assertTrue(any("odd inline backtick" in e for e in e1))

        e2: list[str] = []
        check_repo.validate_prose_hygiene("release:test", "```sh\necho hi\n", e2)
        self.assertTrue(any("unbalanced fenced code block" in e for e in e2))

    def test_strip_swift_raw_strings(self) -> None:
        src = 'let s = #"hello { ( [ "world""#\nlet x = 1\n'
        stripped = check_repo.strip_swift_strings_and_comments(src)
        self.assertNotIn("{", stripped)
        self.assertIn("let x = 1", stripped)

    def test_keyframes_regex_ignores_hyphenated_border_top(self) -> None:
        import re
        pat = re.compile(r"(?<![-\w])(width|height|top|left|right|bottom|margin|padding)\s*:")
        self.assertIsNone(pat.search("border-top: 1px solid red;"))
        self.assertIsNotNone(pat.search("top: 10px;"))
        self.assertIsNotNone(pat.search("width: 50%;"))

    def test_check_swift_core_runs_clean(self) -> None:
        errors: list[str] = []
        check_repo.check_swift_core(Path(__file__).resolve().parents[1], errors)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
