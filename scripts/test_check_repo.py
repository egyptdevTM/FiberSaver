"""Unit tests for scripts/check_repo.py integrity and hygiene guards."""

from __future__ import annotations

import subprocess
import sys
import tempfile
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
            "\tgo test ./internal/...\n"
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

    def test_strip_swift_raw_strings_and_nested_comments(self) -> None:
        src = (
            'let s = #"hello { ( [ "world""#\n'
            '/* outer /* nested { */ still comment } */\n'
            'let x = 1\n'
        )
        stripped = check_repo.strip_swift_strings_and_comments(src)
        self.assertNotIn("{", stripped)
        self.assertNotIn("}", stripped)
        self.assertIn("let x = 1", stripped)

    def test_keyframes_regex_ignores_hyphenated_border_top(self) -> None:
        pat = check_repo.KEYFRAMES_LAYOUT_PROP_RE
        self.assertIsNone(pat.search("border-top: 1px solid red;"))
        self.assertIsNotNone(pat.search("top: 10px;"))
        self.assertIsNotNone(pat.search("width: 50%;"))

    def test_forbidden_paths_and_secrets(self) -> None:
        for path in ("bin/app", "sub/bin/tool", "nested/dist/bundle", ".env.local", "a/b.apk"):
            with self.subTest(path=path):
                self.assertIsNotNone(check_repo.FORBIDDEN_STAGED_RE.search(path))
        for secret in (
            "+tok = '" + "ghp_" + "1" * 24 + "'",
            "+tok = '" + "gho_" + "1" * 24 + "'",
            "+tok = '" + "ghs_" + "1" * 24 + "'",
            "+k = '-----" + "BEGIN RSA PRIVATE KEY-----'",
            "+u = 'https://api.codemagic.io/" + "hooks/" + "a" * 16 + "'",
        ):
            with self.subTest(secret=secret[:18]):
                self.assertIsNotNone(check_repo.SECRET_RE.search(secret))

    def test_staged_checks_git_index_not_working_tree(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
            doc = root / "notes.md"
            doc.write_text("bad \u2014 dash\n", encoding="utf-8")
            subprocess.run(["git", "add", "notes.md"], cwd=root, check=True)
            # Clean the working tree WITHOUT re-staging: index still has the em-dash!
            doc.write_text("clean text\n", encoding="utf-8")

            errors: list[str] = []
            staged_files, blob_map = check_repo.check_staged_with_blobs(root, errors)
            check_repo.check_text_hygiene(root, staged_files, errors, content_map=blob_map)
            self.assertTrue(any("em-dash" in e for e in errors), f"expected em-dash error from index, got {errors}")

    def test_corrupt_android_notebook_reports_error_instead_of_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "FiberSaver_Android_Build.ipynb").write_text("{not valid json", encoding="utf-8")
            errors: list[str] = []
            check_repo.check_version_parity(root, None, errors)
            self.assertTrue(any("Android notebook" in e or "JSON" in e for e in errors), f"got {errors}")

    def test_swift_core_scopes_duplicate_funcs_and_catches_reversed_braces(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            core = root / "apple/Sources/FiberSaverCore"
            ext = root / "apple/Sources/FiberSaverApp"
            core.mkdir(parents=True)
            ext.mkdir(parents=True)
            # Distinct structs sharing func reset() MUST pass.
            (core / "TwoTypes.swift").write_text(
                "public struct A { public init() {} public func reset() {} }\n"
                "public struct B { public init() {} public func reset() {} }\n",
                encoding="utf-8",
            )
            # Reversed braces in external target MUST fail.
            (ext / "Bad.swift").write_text("func f() } {\n", encoding="utf-8")
            errors: list[str] = []
            check_repo.check_swift_core(root, errors)
            self.assertFalse(any("duplicate Swift function" in e for e in errors), f"false dup: {errors}")
            self.assertTrue(any("unmatched" in e or "imbalanced" in e for e in errors), f"expected brace error: {errors}")

    def test_check_live_releases_flags_empty_body(self) -> None:
        import io
        import json
        from unittest import mock

        payload = json.dumps([
            {"tag_name": "v0.15.9", "id": 1, "body": "   \n"},
            {"tag_name": "v0.15.8", "id": 2, "body": "## FiberSaver v0.15.8\nOK.\n"},
        ]).encode("utf-8")

        class _FakeResp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        errors: list[str] = []
        with mock.patch("check_repo.urllib.request.urlopen", return_value=_FakeResp(payload)):
            count = check_repo.check_live_releases(Path(__file__).resolve().parents[1], "o/r", errors)
        self.assertEqual(count, 2)
        self.assertEqual(errors, ["empty release notes: release:v0.15.9"])

    def test_check_swift_core_runs_clean_on_repo(self) -> None:
        errors: list[str] = []
        check_repo.check_swift_core(Path(__file__).resolve().parents[1], errors)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
