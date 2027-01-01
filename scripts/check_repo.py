"""Unified cross-platform repository integrity and regression guard for FiberSaver.

Zero external dependencies (Python 3.10+ stdlib only). Run locally, from
.githooks/pre-commit, from .agents/skills/fibersaver-e2e-workflow/scripts/verify.ps1,
and from GitHub Actions (.github/workflows/ci.yml and release.yml).

Usage:
  python scripts/check_repo.py
  python scripts/check_repo.py --staged
  python scripts/check_repo.py --expected-version 0.16.0
  python scripts/check_repo.py --expected-preview-version 0.1.3
  python scripts/check_repo.py --release-notes notes.md
  python scripts/check_repo.py --check-live-releases
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

CTRL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
BARE_CR_RE = re.compile(r"\r(?!\n)")
TAB_ALPHA_RE = re.compile(r"(?<=\S)\t[A-Za-z]")
KEYFRAMES_LAYOUT_PROP_RE = re.compile(r"(?<![-\w])(width|height|top|left|right|bottom|margin|padding)\s*:")
# High-signal fragments left behind when inline shell/Python strings unescape
# \a, \b, \f, \r, \t, or \v in backticked release notes or docs (e.g. v0.15.4).
MANGLED_ESCAPE_RE = re.compile(
    r"(?:\bhird-party\b|\buntime\.KeepAlive\b|\brame-ancestors\b|\berify\.ps1\b|\bier2\b|\busy checkpoint\b)"
)
DEFAULT_REPO_SLUG = "egyptdevTM/FiberSaver"

TEXT_EXTS = {
    ".go", ".md", ".html", ".htm", ".iss", ".py", ".ps1", ".yml", ".yaml",
    ".json", ".swift", ".xml", ".plist", ".entitlements", ".manifest", ".txt",
    ".sh", ".ipynb", ".toml", ".rs", ".kt", ".kts",
}
SKIP_DIRS = {".git", "bin", "dist", ".build", "build", "DerivedData", "node_modules", "target", ".gradle"}
FORBIDDEN_STAGED_RE = re.compile(
    r"(^|/)\.env(\.|$)"
    r"|\.(apk|exe|dll|sys|deb|ipa|tar\.gz|app\.zip|log|jks|keystore|p12|pem|key)$"
    r"|(^|/)(bin|dist)/",
    re.IGNORECASE,
)
SECRET_RE = re.compile(
    r"^\+.*("
    r"gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z\-_]{35}"
    r"|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
    r"|api\.codemagic\.io/hooks/[A-Za-z0-9]+"
    r")"
)


def strip_swift_strings_and_comments(src: str) -> str:
    out: list[str] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if i + 1 < n and src[i] == "/" and src[i + 1] == "*":
                    depth += 1
                    i += 2
                    continue
                if i + 1 < n and src[i] == "*" and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                    continue
                i += 1
            continue
        if c == "#" and i + 1 < n:
            j = i
            while j < n and src[j] == "#":
                j += 1
            hashes = j - i
            if j < n and src[j] == '"':
                if src[j : j + 3] == '"""':
                    end_delim = '"""' + ("#" * hashes)
                    i = j + 3
                    while i < n and not src.startswith(end_delim, i):
                        i += 1
                    i += len(end_delim)
                    continue
                end_delim = '"' + ("#" * hashes)
                i = j + 1
                while i < n and not src.startswith(end_delim, i):
                    i += 1
                i += len(end_delim)
                continue
        if src[i : i + 3] == '"""':
            i += 3
            while i + 2 < n and src[i : i + 3] != '"""':
                i += 1
            i += 3
            continue
        if c == '"':
            i += 1
            while i < n and src[i] != '"':
                if src[i] == "\\":
                    i += 2
                    continue
                i += 1
            i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def check_staged_with_blobs(root: Path, errors: list[str]) -> tuple[list[Path], dict[str, bytes]]:
    res = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return [], {}
    staged = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    for rel in staged:
        norm = rel.replace("\\", "/")
        if FORBIDDEN_STAGED_RE.search(norm):
            errors.append(f"forbidden staged file: {norm}")

    if staged:
        diff_res = subprocess.run(
            ["git", "diff", "--cached", "-U0"],
            cwd=root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        for line in diff_res.stdout.splitlines():
            if SECRET_RE.search(line):
                errors.append("potential secret token detected in staged diff (value suppressed)")
                break

    paths: list[Path] = []
    blobs: dict[str, bytes] = {}
    for rel in staged:
        norm = rel.replace("\\", "/")
        show = subprocess.run(
            ["git", "show", f":{norm}"],
            cwd=root,
            capture_output=True,
            check=False,
        )
        if show.returncode == 0:
            blobs[norm] = show.stdout
            paths.append(root / norm)
            continue
        p = root / norm
        if p.is_file():
            paths.append(p)
    return paths, blobs


def check_staged(root: Path, errors: list[str]) -> list[Path]:
    paths, _ = check_staged_with_blobs(root, errors)
    return paths


def tracked_files(root: Path) -> list[Path]:
    res = subprocess.run(
        ["git", "ls-files"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    files: list[Path] = []
    if res.returncode == 0:
        for rel in res.stdout.splitlines():
            p = root / rel.strip()
            if p.is_file():
                files.append(p)
    return files


def validate_prose_hygiene(label: str, text: str, errors: list[str], *, check_backticks: bool = True) -> None:
    if "\u2014" in text:
        line = text[: text.index("\u2014")].count("\n") + 1
        errors.append(f"em-dash (U+2014) found: {label}:{line}")
    if "\ufffd" in text:
        line = text[: text.index("\ufffd")].count("\n") + 1
        errors.append(f"replacement char (U+FFFD) found: {label}:{line}")
    if "\u2b06" in text:
        line = text[: text.index("\u2b06")].count("\n") + 1
        errors.append(f"stray upward-arrow glyph (U+2B06, possible \\f escape mangling): {label}:{line}")
    m_ctrl = CTRL_CHAR_RE.search(text)
    if m_ctrl:
        line = text[: m_ctrl.start()].count("\n") + 1
        errors.append(f"ASCII control char {repr(m_ctrl.group(0))} found: {label}:{line}")
    m_cr = BARE_CR_RE.search(text)
    if m_cr:
        line = text[: m_cr.start()].count("\n") + 1
        errors.append(f"bare CR (possible \\r escape mangling) found: {label}:{line}")
    m_tab = TAB_ALPHA_RE.search(text)
    if m_tab:
        line = text[: m_tab.start()].count("\n") + 1
        errors.append(f"tab before ASCII letter (possible \\t escape mangling) found: {label}:{line}")
    m_frag = MANGLED_ESCAPE_RE.search(text)
    if m_frag:
        line = text[: m_frag.start()].count("\n") + 1
        errors.append(f"mangled escape fragment '{m_frag.group(0)}' found: {label}:{line}")
    if check_backticks:
        if text.count("```") % 2 != 0:
            errors.append(f"unbalanced fenced code block (```) in {label}")
        else:
            no_fence = re.sub(r"```[\s\S]*?```", "", text)
            if no_fence.count("`") % 2 != 0:
                errors.append(f"odd inline backtick count in {label}")


def check_text_hygiene(
    root: Path,
    files: list[Path],
    errors: list[str],
    *,
    content_map: dict[str, bytes] | None = None,
) -> None:
    for p in files:
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.suffix.lower() not in TEXT_EXTS:
            continue
        rel = p.relative_to(root).as_posix()
        if content_map is not None and rel in content_map:
            raw = content_map[rel]
        else:
            try:
                raw = p.read_bytes()
            except OSError:
                continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            errors.append(f"invalid UTF-8: {rel}")
            continue
        if p.suffix.lower() in {".md", ".txt"}:
            validate_prose_hygiene(rel, text, errors, check_backticks=p.suffix.lower() == ".md")
        else:
            if "\u2014" in text:
                line = text[: text.index("\u2014")].count("\n") + 1
                errors.append(f"em-dash (U+2014) found: {rel}:{line}")
            if "\ufffd" in text:
                line = text[: text.index("\ufffd")].count("\n") + 1
                errors.append(f"replacement char (U+FFFD) found: {rel}:{line}")
            m_ctrl = CTRL_CHAR_RE.search(text)
            if m_ctrl:
                line = text[: m_ctrl.start()].count("\n") + 1
                errors.append(f"ASCII control char {repr(m_ctrl.group(0))} found: {rel}:{line}")
            m_cr = BARE_CR_RE.search(text)
            if m_cr:
                line = text[: m_cr.start()].count("\n") + 1
                errors.append(f"bare CR found: {rel}:{line}")
        if p.suffix.lower() in {".yml", ".yaml"} and "\t" in text:
            line = text[: text.index("\t")].count("\n") + 1
            errors.append(f"tab indentation in YAML: {rel}:{line}")


def load_github_token(root: Path) -> str:
    env_tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if env_tok:
        return env_tok
    env_file = root / ".env.local"
    if not env_file.is_file():
        return ""
    for line in env_file.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if s.startswith("GITHUB_TOKEN="):
            return s.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def check_live_releases(root: Path, repo_slug: str, errors: list[str]) -> int:
    url = f"https://api.github.com/repos/{repo_slug}/releases?per_page=100"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "FiberSaver-CheckRepo",
    }
    tok = load_github_token(root)
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            releases = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        errors.append(f"failed to fetch live GitHub releases from {repo_slug}: {type(exc).__name__}: {exc}")
        return 0
    for rel in sorted(releases, key=lambda r: r.get("tag_name", "")):
        tag = rel.get("tag_name") or str(rel.get("id", "unknown"))
        body = rel.get("body") or ""
        if not body.strip():
            errors.append(f"empty release notes: release:{tag}")
            continue
        validate_prose_hygiene(f"release:{tag}", body, errors, check_backticks=True)
    return len(releases)


def check_notebooks(
    root: Path,
    errors: list[str],
    *,
    content_map: dict[str, bytes] | None = None,
) -> None:
    for p in sorted(root.glob("*.ipynb")):
        rel = p.name
        try:
            raw = content_map[rel].decode("utf-8") if (content_map is not None and rel in content_map) else p.read_text(encoding="utf-8")
            nb = json.loads(raw)
        except Exception as exc:
            errors.append(f"invalid notebook JSON ({rel}): {exc}")
            continue
        cells = nb.get("cells")
        if not isinstance(cells, list) or not cells:
            errors.append(f"notebook missing cells list: {rel}")


def _read_manifest_version(path: Path) -> str | None:
    root_el = ET.fromstring(path.read_text(encoding="utf-8"))
    for el in root_el.iter():
        tag = el.tag.rsplit("}", 1)[-1]
        if tag == "assemblyIdentity":
            ver = el.attrib.get("version", "")
            m = re.match(r"^(\d+\.\d+\.\d+)\.\d+$", ver)
            if m:
                return m.group(1)
    return None


def check_version_parity(root: Path, expected: str | None, errors: list[str]) -> str | None:
    found: dict[str, str] = {}
    patterns = [
        ("internal/service/engine.go", r'Version\s*=\s*"(\d+\.\d+\.\d+)"'),
        ("packaging/FiberSaver.iss", r'#define\s+MyAppVersion\s+"(\d+\.\d+\.\d+)"'),
        ("internal/core/listfetch/fetch.go", r'FiberSaver/(\d+\.\d+\.\d+)'),
    ]
    for rel, pat in patterns:
        p = root / rel
        if not p.is_file():
            continue
        txt = p.read_text(encoding="utf-8")
        m = re.search(pat, txt)
        if not m:
            errors.append(f"version pattern not found in {rel}")
            continue
        found[rel] = m.group(1)

    manifest = root / "cmd/fibersaver/FiberSaver.manifest"
    if manifest.is_file():
        try:
            ver = _read_manifest_version(manifest)
        except Exception as exc:
            errors.append(f"invalid manifest XML (cmd/fibersaver/FiberSaver.manifest): {exc}")
        else:
            if ver:
                found["cmd/fibersaver/FiberSaver.manifest"] = ver
            else:
                errors.append("version pattern not found in cmd/fibersaver/FiberSaver.manifest")

    android_gradle = root / "android/app/build.gradle.kts"
    if android_gradle.is_file():
        src = android_gradle.read_text(encoding="utf-8")
        names = sorted(set(re.findall(r'versionName\s*=\s*"(\d+\.\d+\.\d+)"', src)))
        codes = sorted(set(re.findall(r"versionCode\s*=\s*(\d+)", src)))
        if len(names) != 1:
            errors.append(f"android/app/build.gradle.kts versionName drift: {names}")
        else:
            found["android/app/build.gradle.kts"] = names[0]
        if len(codes) != 1:
            errors.append(f"android/app/build.gradle.kts versionCode drift: {codes}")
    else:
        android_nb = root / "FiberSaver_Android_Build.ipynb"
        if android_nb.is_file():
            try:
                nb = json.loads(android_nb.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                errors.append(f"invalid Android notebook JSON (FiberSaver_Android_Build.ipynb): {exc}")
            else:
                src = "\n".join("".join(c.get("source", [])) for c in nb.get("cells", []))
                names = sorted(set(re.findall(r'versionName\s*=\s*"(\d+\.\d+\.\d+)"', src)))
                codes = sorted(set(re.findall(r"versionCode\s*=\s*(\d+)", src)))
                if len(names) != 1:
                    errors.append(f"Android notebook versionName drift: {names}")
                else:
                    found["FiberSaver_Android_Build.ipynb"] = names[0]
                if len(codes) != 1:
                    errors.append(f"Android notebook versionCode drift: {codes}")

    unique = sorted(set(found.values()))
    if len(unique) > 1:
        errors.append(f"version mismatch across files: {found}")
    if expected and any(v != expected for v in unique):
        errors.append(f"expected version {expected}, found {found}")
    return unique[0] if len(unique) == 1 else None


def check_preview_version_parity(root: Path, expected_preview: str | None, errors: list[str]) -> str | None:
    found: dict[str, str] = {}
    cfg_p = root / "apple/Sources/FiberSaverCore/Config.swift"
    if cfg_p.is_file():
        m = re.search(r'public\s+static\s+let\s+version\s*=\s*"(\d+\.\d+\.\d+)"', cfg_p.read_text(encoding="utf-8"))
        if m:
            found["apple/Sources/FiberSaverCore/Config.swift"] = m.group(1)
        else:
            errors.append("version pattern not found in apple/Sources/FiberSaverCore/Config.swift")

    proj_p = root / "apple/project.yml"
    if proj_p.is_file():
        m = re.search(r'MARKETING_VERSION:\s*"(\d+\.\d+\.\d+)"', proj_p.read_text(encoding="utf-8"))
        if m:
            found["apple/project.yml"] = m.group(1)
        else:
            errors.append("MARKETING_VERSION pattern not found in apple/project.yml")

    linux_cargo = root / "linux/Cargo.toml"
    linux_http = root / "linux/src/https_client.rs"
    if linux_cargo.is_file():
        cargo_m = re.search(r'^version\s*=\s*"(\d+\.\d+\.\d+)"', linux_cargo.read_text(encoding="utf-8"), re.MULTILINE)
        if cargo_m:
            found["linux/Cargo.toml"] = cargo_m.group(1)
        else:
            errors.append("missing version pin in linux/Cargo.toml")
        if linux_http.is_file():
            ua_m = re.search(r'User-Agent:\s*FiberSaver-Linux/(\d+\.\d+\.\d+)', linux_http.read_text(encoding="utf-8"))
            if ua_m:
                found["linux/src/https_client.rs:ua"] = ua_m.group(1)
            else:
                errors.append("missing User-Agent version pin in linux/src/https_client.rs")
    else:
        linux_nb = root / "FiberSaver_Linux_Rust_Build.ipynb"
        if linux_nb.is_file():
            try:
                lnb = json.loads(linux_nb.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                errors.append(f"invalid Linux notebook JSON (FiberSaver_Linux_Rust_Build.ipynb): {exc}")
            else:
                src = "\n".join("".join(c.get("source", [])) for c in lnb.get("cells", []))
                cargo_m = re.search(r'^version\s*=\s*"(\d+\.\d+\.\d+)"', src, re.MULTILINE)
                ua_m = re.search(r'User-Agent:\s*FiberSaver-Linux/(\d+\.\d+\.\d+)', src)
                deb_m = re.search(r'^Version:\s*(\d+\.\d+\.\d+)', src, re.MULTILINE)
                if cargo_m:
                    found["FiberSaver_Linux_Rust_Build.ipynb:cargo"] = cargo_m.group(1)
                if ua_m:
                    found["FiberSaver_Linux_Rust_Build.ipynb:ua"] = ua_m.group(1)
                if deb_m:
                    found["FiberSaver_Linux_Rust_Build.ipynb:deb"] = deb_m.group(1)
                if not (cargo_m and ua_m and deb_m):
                    errors.append("missing version pin in FiberSaver_Linux_Rust_Build.ipynb (cargo/ua/deb)")

    unique = sorted(set(found.values()))
    if len(unique) > 1:
        errors.append(f"preview version mismatch across files: {found}")
    if expected_preview and any(v != expected_preview for v in unique):
        errors.append(f"expected preview version {expected_preview}, found {found}")
    return unique[0] if len(unique) == 1 else None


def check_xml_files(root: Path, errors: list[str]) -> None:
    targets = list((root / "apple").rglob("*.plist")) + list((root / "apple").rglob("*.entitlements"))
    manifest = root / "cmd/fibersaver/FiberSaver.manifest"
    if manifest.is_file():
        targets.append(manifest)
    for p in sorted(targets):
        try:
            ET.fromstring(p.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"invalid XML ({p.relative_to(root).as_posix()}): {exc}")


def _check_balanced_delims(stripped: str, rel: str, errors: list[str]) -> None:
    for op, cl in [("{", "}"), ("(", ")"), ("[", "]")]:
        depth = 0
        for ch in stripped:
            if ch == op:
                depth += 1
            elif ch == cl:
                depth -= 1
                if depth < 0:
                    errors.append(f"unmatched '{cl}' in {rel}")
                    break
        if depth != 0:
            errors.append(f"imbalanced '{op}{cl}' ({depth}) in {rel}")


def check_swift_core(root: Path, errors: list[str]) -> None:
    core_dir = root / "apple/Sources/FiberSaverCore"
    if not core_dir.is_dir():
        return

    # Collect public structs and whether each defines a public init.
    struct_has_init: dict[str, bool] = {}
    func_decl_re = re.compile(r"\b(static\s+)?func\s+(\w+)\s*\(([^)]*)\)")
    for p in sorted(core_dir.rglob("*.swift")):
        rel = p.relative_to(root).as_posix()
        src = p.read_text(encoding="utf-8")
        stripped = strip_swift_strings_and_comments(src)
        _check_balanced_delims(stripped, rel, errors)
        # Guard against duplicate func signatures within the same brace scope.
        seen_sigs: set[tuple[int, str]] = set()
        next_scope = 1
        scope_stack = [0]
        pos = 0
        for fm in func_decl_re.finditer(stripped):
            for ch in stripped[pos : fm.start()]:
                if ch == "{":
                    scope_stack.append(next_scope)
                    next_scope += 1
                elif ch == "}" and len(scope_stack) > 1:
                    scope_stack.pop()
            pos = fm.start()
            cur_scope = scope_stack[-1]
            is_static = "static " if fm.group(1) else ""
            fname = fm.group(2)
            raw_params = fm.group(3).strip()
            labels: list[str] = []
            if raw_params:
                for param in raw_params.split(","):
                    part = param.split(":", 1)[0].strip()
                    if part:
                        labels.append(part.split()[0])
            sig = f"{is_static}{fname}({':'.join(labels)}{':' if labels else ''})"
            key = (cur_scope, sig)
            if key in seen_sigs:
                errors.append(f"duplicate Swift function declaration '{sig}' in {rel}")
            seen_sigs.add(key)
        for m in re.finditer(r"public\s+struct\s+(\w+)[^{]*\{", stripped):
            name = m.group(1)
            brace_start = m.end() - 1
            depth = 0
            end = brace_start
            for i in range(brace_start, len(stripped)):
                if stripped[i] == "{":
                    depth += 1
                elif stripped[i] == "}":
                    depth -= 1
                    if depth == 0:
                        end = i
                        break
            body = stripped[brace_start:end]
            struct_has_init[name] = bool(re.search(r"\bpublic\s+init\b", body))

    # Fail if any external Swift target constructs a FiberSaverCore struct without public init.
    ext_dirs = [
        root / "apple/Sources/FiberSaverApp",
        root / "apple/Sources/FiberSaverTunnel",
        root / "apple/Sources/fibersaver-cli",
    ]
    for d in ext_dirs:
        if not d.is_dir():
            continue
        for p in sorted(d.rglob("*.swift")):
            rel = p.relative_to(root).as_posix()
            src = strip_swift_strings_and_comments(p.read_text(encoding="utf-8"))
            _check_balanced_delims(src, rel, errors)
            for name, has_init in struct_has_init.items():
                if not has_init and re.search(rf"\b{name}\s*\(", src):
                    errors.append(
                        f"external target constructs FiberSaverCore.{name} without public init: {rel}"
                    )


def check_apple_project(root: Path, errors: list[str]) -> None:
    proj = root / "apple/project.yml"
    if proj.is_file():
        txt = proj.read_text(encoding="utf-8")
        # Prevent XcodeGen global PRODUCT_NAME collision between app and app-extension targets.
        in_root_base = False
        for line in txt.splitlines():
            if line.startswith("settings:"):
                in_root_base = True
                continue
            if in_root_base and line and not line.startswith(" "):
                in_root_base = False
            if in_root_base and re.match(r"^\s{4}PRODUCT_NAME\s*:", line):
                errors.append("apple/project.yml sets PRODUCT_NAME under root settings.base (collides across targets)")

    cm = root / "codemagic.yaml"
    if cm.is_file():
        ctxt = cm.read_text(encoding="utf-8")
        for legacy in ("FiberSaver-0.1.0-ios-unsigned.ipa", "FiberSaver-0.1.0-macos-unsigned.app.zip"):
            if legacy in ctxt:
                errors.append(f"codemagic.yaml uses legacy artifact name: {legacy}")
        if "FiberSaverTunnel.appex" not in ctxt:
            errors.append("codemagic.yaml missing embedded FiberSaverTunnel.appex verification")
        if "scripts/check_repo.py" not in ctxt:
            errors.append("codemagic.yaml missing scripts/check_repo.py gate")


def check_docs_localization(root: Path, errors: list[str]) -> None:
    en_docs = [
        "CODE_SIGNING_POLICY.md",
        "DESIGN_SYSTEM.md",
        "how_savings_work.md",
        "release_signing.md",
        "router_setup_egypt.md",
        "THIRD_PARTY_NOTICES.md",
        "tier15_pac_spec.md",
        "win32_contracts.md",
    ]
    if not (root / "README.ar.md").is_file():
        errors.append("missing README.ar.md Arabic README localization")
    if not (root / "docs/ar/README.md").is_file():
        errors.append("missing docs/ar/README.md Arabic docs index")
    if not (root / "docs/ar/dialects.md").is_file():
        errors.append("missing docs/ar/dialects.md dialect reference matrix")
    else:
        dtxt = (root / "docs/ar/dialects.md").read_text(encoding="utf-8")
        for code in ("ar-eg", "ar-msa", "ar-gulf", "ar-lev", "ar-mag"):
            if code not in dtxt:
                errors.append(f"docs/ar/dialects.md missing dialect code '{code}'")
    for name in en_docs:
        if not (root / "docs" / name).is_file():
            errors.append(f"missing docs/{name}")
        ar = root / "docs/ar" / name
        if not ar.is_file():
            errors.append(f"missing Arabic localization docs/ar/{name}")
            continue
        txt = ar.read_text(encoding="utf-8")
        if 'dir="rtl"' not in txt:
            errors.append(f"docs/ar/{name} missing dir=\"rtl\" wrapper")
    # Also enforce hygiene on untracked/new markdown docs during full checks.
    for p in [root / "README.ar.md", root / "docs/how_savings_work.md"] + sorted((root / "docs/ar").glob("*.md")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        txt = p.read_text(encoding="utf-8")
        if "\u2014" in txt:
            errors.append(f"em-dash (U+2014) found: {rel}")
        if "\ufffd" in txt:
            errors.append(f"replacement char (U+FFFD) found: {rel}")
        if txt.count("`") % 2 != 0:
            errors.append(f"odd backtick count in {rel}")


def check_ui_craft(root: Path, errors: list[str]) -> None:
    ds = root / "docs/DESIGN_SYSTEM.md"
    if not ds.is_file():
        errors.append("missing docs/DESIGN_SYSTEM.md design system contract")
    else:
        dstxt = ds.read_text(encoding="utf-8")
        if "Motion & Animation Frame Contract" not in dstxt:
            errors.append("docs/DESIGN_SYSTEM.md missing Motion & Animation Frame Contract")
        if "Brand-Signature Motif Rule" not in dstxt:
            errors.append("docs/DESIGN_SYSTEM.md missing Brand-Signature Motif Rule")

    ui = root / "internal/dashboard/ui.html"
    if ui.is_file():
        txt = ui.read_text(encoding="utf-8")
        if re.search(r'<div\s+class="logo"[^>]*>\s*[A-Za-z]\s*</div>', txt):
            errors.append("internal/dashboard/ui.html reverted to placeholder letter logo box")
        for req, label in [
            ("tabular-nums", "tabular-nums numeric alignment"),
            ("prefers-reduced-motion", "prefers-reduced-motion guard"),
            ("prefers-color-scheme", "prefers-color-scheme dark mode support"),
            ('dir="rtl"', "RTL Arabic layout support"),
            ("focus-visible", "keyboard focus-visible styles"),
            ("cubic-bezier(0.22, 1, 0.36, 1)", "design system settle easing curve"),
            ("statusDot", "live state-driven statusDot element"),
            ("prism-watermark", "Fiber Prism watermark brand signature"),
            ("radial-gradient(", "optical dot-lattice / glow signature"),
            ("repeating-linear-gradient(", "Fiber-Stream optical tick rail"),
            ("ar-eg", "Egyptian Arabic dialect"),
            ("ar-msa", "Modern Standard Arabic dialect"),
            ("ar-gulf", "Gulf Arabic dialect"),
            ("ar-lev", "Levantine Arabic dialect"),
            ("ar-mag", "Maghrebi Arabic dialect"),
        ]:
            if req not in txt:
                errors.append(f"internal/dashboard/ui.html missing {label}")
        # Compositor-only @keyframes guard: forbid animating layout properties.
        for m in re.finditer(r"@keyframes\s+([A-Za-z0-9_-]+)\s*\{", txt):
            kname = m.group(1)
            start = m.end() - 1
            depth = 0
            end = start
            for i in range(start, len(txt)):
                if txt[i] == "{":
                    depth += 1
                elif txt[i] == "}":
                    depth -= 1
                    if depth == 0:
                        end = i
                        break
            block = txt[start:end]
            lm = KEYFRAMES_LAYOUT_PROP_RE.search(block)
            if lm:
                errors.append(
                    f"internal/dashboard/ui.html @keyframes {kname} animates layout property '{lm.group(1)}' "
                    "(use transform/opacity only for 60fps frames)"
                )

    apple_ui = root / "apple/Sources/FiberSaverApp/DashboardView.swift"
    if apple_ui.is_file():
        atxt = apple_ui.read_text(encoding="utf-8")
        cfg_p = root / "apple/Sources/FiberSaverCore/Config.swift"
        cfg_txt = cfg_p.read_text(encoding="utf-8") if cfg_p.is_file() else ""
        combined = atxt + cfg_txt
        for req, label in [
            ("FiberPrismMark", "FiberPrismMark brand emblem"),
            ("FiberPrismWatermark", "FiberPrismWatermark hero watermark"),
            ("FiberLatticeBackground", "FiberLatticeBackground optical dot-lattice canvas"),
            ("FiberKicker", "FiberKicker diamond marker header"),
            ("FiberStatusDot", "FiberStatusDot state-driven live beacon"),
            ("FiberCardModifier", "FiberCardModifier signature card frame"),
            ("FiberStreamBar", "FiberStreamBar optical progress rail"),
            ("FiberCardRiseModifier", "FiberCardRiseModifier staggered entrance"),
            ("monospacedDigit()", "monospacedDigit() numeric alignment"),
            ("rightToLeft", "RTL Arabic layout direction"),
            ("accessibilityReduceMotion", "accessibilityReduceMotion guard"),
            ("arEG", "Apple Egyptian Arabic dialect"),
            ("arMSA", "Apple MSA dialect"),
            ("arGulf", "Apple Gulf Arabic dialect"),
            ("arLev", "Apple Levantine Arabic dialect"),
            ("arMag", "Apple Maghrebi Arabic dialect"),
        ]:
            if req not in combined:
                errors.append(f"Apple app missing {label}")

    linux_dash = root / "linux/src/dashboard.rs"
    linux_nb = root / "FiberSaver_Linux_Rust_Build.ipynb"
    linux_label = ""
    lsrc = ""
    if linux_dash.is_file():
        linux_label = "linux/src/dashboard.rs"
        lsrc = linux_dash.read_text(encoding="utf-8")
    elif linux_nb.is_file():
        linux_label = "FiberSaver_Linux_Rust_Build.ipynb"
        try:
            lnb = json.loads(linux_nb.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"invalid Linux notebook JSON (FiberSaver_Linux_Rust_Build.ipynb): {exc}")
            lnb = None
        lsrc = "\n".join("".join(c.get("source", [])) for c in lnb.get("cells", [])) if lnb else ""
    if lsrc:
        for req, label in [
            ("prism-watermark", "Fiber Prism watermark brand signature"),
            ("radial-gradient(", "optical dot-lattice / glow signature"),
            ("repeating-linear-gradient(", "Fiber-Stream optical tick rail"),
            ("barFlow", "Fiber-Stream barFlow motion keyframe"),
            ("cubic-bezier(0.22, 1, 0.36, 1)", "design system settle easing curve"),
            ("prefers-reduced-motion", "prefers-reduced-motion guard"),
            ("prefers-color-scheme", "prefers-color-scheme dark mode support"),
            ("tabular-nums", "tabular-nums numeric alignment"),
            ("statusDot", "live state-driven statusDot element"),
            ('dir="rtl"', "RTL Arabic layout support"),
            ("ar-eg", "Egyptian Arabic dialect"),
            ("ar-msa", "Modern Standard Arabic dialect"),
            ("ar-gulf", "Gulf Arabic dialect"),
            ("ar-lev", "Levantine Arabic dialect"),
            ("ar-mag", "Maghrebi Arabic dialect"),
        ]:
            if req not in lsrc:
                errors.append(f"{linux_label} missing {label}")
        for m in re.finditer(r"@keyframes\s+([A-Za-z0-9_-]+)\s*\{", lsrc):
            kname = m.group(1)
            start = m.end() - 1
            depth = 0
            end = start
            for i in range(start, len(lsrc)):
                if lsrc[i] == "{":
                    depth += 1
                elif lsrc[i] == "}":
                    depth -= 1
                    if depth == 0:
                        end = i
                        break
            lm = KEYFRAMES_LAYOUT_PROP_RE.search(lsrc[start:end])
            if lm:
                errors.append(
                    f"{linux_label} @keyframes {kname} animates layout property '{lm.group(1)}' "
                    "(use transform/opacity only for 60fps frames)"
                )

    android_app = root / "android/app/src/main"
    android_nb = root / "FiberSaver_Android_Build.ipynb"
    if android_app.is_dir():
        parts: list[str] = []
        for p in sorted(android_app.rglob("*")):
            if p.is_file() and p.suffix.lower() in {".kt", ".xml"}:
                parts.append(p.relative_to(android_app).as_posix())
                parts.append(p.read_text(encoding="utf-8"))
        asrc = "\n".join(parts)
        android_label = "android/app/src/main"
    elif android_nb.is_file():
        try:
            anb = json.loads(android_nb.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"invalid Android notebook JSON (FiberSaver_Android_Build.ipynb): {exc}")
            anb = None
        asrc = "\n".join("".join(c.get("source", [])) for c in anb.get("cells", [])) if anb else ""
        android_label = "FiberSaver_Android_Build.ipynb"
    else:
        asrc = ""
        android_label = ""
    if asrc:
        for req, label in [
            ("ic_fiber_prism", "Fiber Prism emblem drawable"),
            ("ic_prism_watermark", "Fiber Prism hero watermark drawable"),
            ("ic_fiber_diamond", "diamond kicker marker drawable"),
            ("bg_fiber_trace_edge", "fiber-trace top hairline drawable"),
            ("bg_fiber_rail_track", "Fiber-Stream progress rail track"),
            ("buildOpticalLatticeDrawable", "optical dot-lattice canvas"),
            ("viewStatusDot", "live state-driven status dot"),
            ('android:fontFeatureSettings="tnum"', "tabular numeral alignment"),
            ("areAnimatorsEnabled()", "reduced-motion animator guard"),
            ("#14B8A6", "brand teal #14B8A6 token"),
            ("#0F766E", "brand teal #0F766E token"),
            ("values-ar/strings.xml", "Android MSA strings"),
            ("values-ar-rEG/strings.xml", "Android Egyptian strings"),
            ("values-ar-rSA/strings.xml", "Android Gulf strings"),
            ("values-ar-rJO/strings.xml", "Android Levantine strings"),
            ("values-ar-rMA/strings.xml", "Android Maghrebi strings"),
            ("btnLang", "Android dialect picker button"),
            ("btn1440p", "Android 2K/1440p quality button"),
            ("btn2160p", "Android 4K/2160p quality button"),
        ]:
            if req not in asrc:
                errors.append(f"{android_label} missing {label}")


def main() -> int:
    parser = argparse.ArgumentParser(description="FiberSaver repository integrity guard")
    parser.add_argument("--staged", action="store_true", help="Fast pre-commit check on staged files only")
    parser.add_argument("--expected-version", default=None, help="Assert exact version X.Y.Z across all targets")
    parser.add_argument("--expected-preview-version", default=None, help="Assert exact Preview version X.Y.Z across Apple and Linux targets")
    parser.add_argument("--release-notes", default=None, help="Validate a release-notes Markdown file for escape mangling and hygiene")
    parser.add_argument("--check-live-releases", action="store_true", help="Fetch and validate all live GitHub releases (ground-truth check against stale screenshots)")
    parser.add_argument("--repo", default=DEFAULT_REPO_SLUG, help="GitHub owner/repo for --check-live-releases")
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[1]
    errors: list[str] = []

    if args.release_notes or args.check_live_releases:
        modes: list[str] = []
        if args.release_notes:
            rn_path = Path(args.release_notes)
            if not rn_path.is_file():
                errors.append(f"release-notes file not found: {rn_path}")
            else:
                try:
                    rn_text = rn_path.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    errors.append(f"invalid UTF-8 in release-notes file: {rn_path}")
                else:
                    if not rn_text.strip():
                        errors.append(f"empty release notes: {rn_path.name}")
                    else:
                        validate_prose_hygiene(rn_path.name, rn_text, errors, check_backticks=True)
            modes.append(f"release-notes ({rn_path.name})")
        if args.check_live_releases:
            count = check_live_releases(root, args.repo, errors)
            modes.append(f"live-releases ({count} checked)")
        mode = ", ".join(modes)
    elif args.staged:
        staged_files, staged_blobs = check_staged_with_blobs(root, errors)
        check_text_hygiene(root, staged_files, errors, content_map=staged_blobs)
        if any(p.suffix == ".ipynb" for p in staged_files):
            check_notebooks(root, errors, content_map=staged_blobs)
        if any(p.relative_to(root).as_posix().startswith("apple/") or p.name == "codemagic.yaml" for p in staged_files):
            check_xml_files(root, errors)
            check_swift_core(root, errors)
            check_apple_project(root, errors)
        if any(p.relative_to(root).as_posix() in {
            "internal/dashboard/ui.html",
            "apple/Sources/FiberSaverApp/DashboardView.swift",
            "apple/Sources/FiberSaverCore/Config.swift",
            "docs/DESIGN_SYSTEM.md",
            "FiberSaver_Linux_Rust_Build.ipynb",
            "linux/src/dashboard.rs",
            "FiberSaver_Android_Build.ipynb",
            "android/app/src/main/java/dev/egyptdev/fibersaver/ui/MainActivity.kt",
        } for p in staged_files):
            check_ui_craft(root, errors)
        # Check version parity if any version-bearing file is staged.
        version_files = {
            "internal/service/engine.go",
            "cmd/fibersaver/FiberSaver.manifest",
            "packaging/FiberSaver.iss",
            "internal/core/listfetch/fetch.go",
            "FiberSaver_Android_Build.ipynb",
            "android/app/build.gradle.kts",
        }
        if any(p.relative_to(root).as_posix() in version_files for p in staged_files):
            check_version_parity(root, args.expected_version, errors)
        preview_files = {
            "apple/Sources/FiberSaverCore/Config.swift",
            "apple/project.yml",
            "FiberSaver_Linux_Rust_Build.ipynb",
            "linux/Cargo.toml",
            "linux/src/https_client.rs",
        }
        if any(p.relative_to(root).as_posix() in preview_files for p in staged_files):
            check_preview_version_parity(root, args.expected_preview_version, errors)
        mode = f"staged ({len(staged_files)} files)"
    else:
        all_files = tracked_files(root)
        for p in all_files:
            rel = p.relative_to(root).as_posix()
            if FORBIDDEN_STAGED_RE.search(rel):
                errors.append(f"forbidden tracked file: {rel}")
        check_text_hygiene(root, all_files, errors)
        check_notebooks(root, errors)
        ver = check_version_parity(root, args.expected_version, errors)
        pver = check_preview_version_parity(root, args.expected_preview_version, errors)
        check_xml_files(root, errors)
        check_swift_core(root, errors)
        check_apple_project(root, errors)
        check_ui_craft(root, errors)
        check_docs_localization(root, errors)
        mode = f"full ({len(all_files)} tracked files, version={ver or 'DRIFT'}, preview={pver or 'DRIFT'})"

    if errors:
        print(f"CHECK FAIL [{mode}]: {len(errors)} issue(s)")
        for err in errors:
            print(f"  - {err}")
        return 1

    print(f"CHECK PASS [{mode}]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
