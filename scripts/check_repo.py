"""Unified cross-platform repository integrity and regression guard for FiberSaver.

Zero external dependencies (Python 3.10+ stdlib only). Run locally, from
.githooks/pre-commit, from .agents/skills/fibersaver-e2e-workflow/scripts/verify.ps1,
and from GitHub Actions (.github/workflows/ci.yml and release.yml).

Usage:
  python scripts/check_repo.py
  python scripts/check_repo.py --staged
  python scripts/check_repo.py --expected-version 0.15.7
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

TEXT_EXTS = {
    ".go", ".md", ".html", ".htm", ".iss", ".py", ".ps1", ".yml", ".yaml",
    ".json", ".swift", ".xml", ".plist", ".entitlements", ".manifest", ".txt",
    ".sh", ".ipynb", ".toml", ".rs", ".kt", ".kts",
}
SKIP_DIRS = {".git", "bin", "dist", ".build", "build", "DerivedData", "node_modules"}
FORBIDDEN_STAGED_RE = re.compile(
    r"(^|/)\.env(\.|$)"
    r"|\.(apk|exe|dll|sys|deb|ipa|tar\.gz|app\.zip|log|jks|keystore|p12|pem|key)$"
    r"|^(bin|dist)/",
    re.IGNORECASE,
)
SECRET_RE = re.compile(
    r"^\+.*(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35})"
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
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                i += 1
            i += 2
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


def check_staged(root: Path, errors: list[str]) -> list[Path]:
    res = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return []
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
    for rel in staged:
        p = root / rel
        if p.is_file():
            paths.append(p)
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


def check_text_hygiene(root: Path, files: list[Path], errors: list[str]) -> None:
    for p in files:
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.suffix.lower() not in TEXT_EXTS:
            continue
        try:
            raw = p.read_bytes()
        except OSError:
            continue
        rel = p.relative_to(root).as_posix()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            errors.append(f"invalid UTF-8: {rel}")
            continue
        if "\u2014" in text:
            line = text[: text.index("\u2014")].count("\n") + 1
            errors.append(f"em-dash (U+2014) found: {rel}:{line}")
        if "\ufffd" in text:
            line = text[: text.index("\ufffd")].count("\n") + 1
            errors.append(f"replacement char (U+FFFD) found: {rel}:{line}")
        if p.suffix.lower() in {".yml", ".yaml"} and "\t" in text:
            line = text[: text.index("\t")].count("\n") + 1
            errors.append(f"tab indentation in YAML: {rel}:{line}")


def check_notebooks(root: Path, errors: list[str]) -> None:
    for p in sorted(root.glob("*.ipynb")):
        rel = p.name
        try:
            nb = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"invalid notebook JSON ({rel}): {exc}")
            continue
        cells = nb.get("cells")
        if not isinstance(cells, list) or not cells:
            errors.append(f"notebook missing cells list: {rel}")


def check_version_parity(root: Path, expected: str | None, errors: list[str]) -> str | None:
    found: dict[str, str] = {}
    patterns = [
        ("internal/service/engine.go", r'Version\s*=\s*"(\d+\.\d+\.\d+)"'),
        ("cmd/fibersaver/FiberSaver.manifest", r'name="[^"]*FiberSaver[^"]*"[^>]*version="(\d+\.\d+\.\d+)\.\d+"|version="(\d+\.\d+\.\d+)\.\d+"[^>]*name="[^"]*FiberSaver'),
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
            # Fallback specifically for FiberSaver.manifest where version sits before/after attributes.
            if rel.endswith(".manifest"):
                m2 = re.search(r'<assemblyIdentity\b[^>]*\bversion="(\d+\.\d+\.\d+)\.\d+"', txt)
                if m2:
                    found[rel] = m2.group(1)
                    continue
            errors.append(f"version pattern not found in {rel}")
            continue
        ver = next((g for g in m.groups() if g), "")
        found[rel] = ver

    android_nb = root / "FiberSaver_Android_Build.ipynb"
    if android_nb.is_file():
        nb = json.loads(android_nb.read_text(encoding="utf-8"))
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


def check_swift_core(root: Path, errors: list[str]) -> None:
    core_dir = root / "apple/Sources/FiberSaverCore"
    if not core_dir.is_dir():
        return

    # Collect public structs and whether each defines a public init.
    struct_has_init: dict[str, bool] = {}
    for p in sorted(core_dir.rglob("*.swift")):
        src = p.read_text(encoding="utf-8")
        stripped = strip_swift_strings_and_comments(src)
        for op, cl in [("{", "}"), ("(", ")"), ("[", "]")]:
            depth = 0
            for ch in stripped:
                if ch == op:
                    depth += 1
                elif ch == cl:
                    depth -= 1
                    if depth < 0:
                        errors.append(f"unmatched '{cl}' in {p.relative_to(root).as_posix()}")
                        break
            if depth != 0:
                errors.append(f"imbalanced '{op}{cl}' ({depth}) in {p.relative_to(root).as_posix()}")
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
            src = strip_swift_strings_and_comments(p.read_text(encoding="utf-8"))
            for op, cl in [("{", "}"), ("(", ")"), ("[", "]")]:
                if src.count(op) != src.count(cl):
                    errors.append(f"imbalanced '{op}{cl}' in {p.relative_to(root).as_posix()}")
            for name, has_init in struct_has_init.items():
                if not has_init and re.search(rf"\b{name}\s*\(", src):
                    errors.append(
                        f"external target constructs FiberSaverCore.{name} without public init: "
                        f"{p.relative_to(root).as_posix()}"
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
        layout_prop_re = re.compile(r"\b(width|height|top|left|right|bottom|margin|padding)\s*:")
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
            lm = layout_prop_re.search(block)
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

    linux_nb = root / "FiberSaver_Linux_Rust_Build.ipynb"
    if linux_nb.is_file():
        lnb = json.loads(linux_nb.read_text(encoding="utf-8"))
        lsrc = "\n".join("".join(c.get("source", [])) for c in lnb.get("cells", []))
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
                errors.append(f"FiberSaver_Linux_Rust_Build.ipynb missing {label}")
        layout_prop_re = re.compile(r"\b(width|height|top|left|right|bottom|margin|padding)\s*:")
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
            lm = layout_prop_re.search(lsrc[start:end])
            if lm:
                errors.append(
                    f"FiberSaver_Linux_Rust_Build.ipynb @keyframes {kname} animates layout property '{lm.group(1)}' "
                    "(use transform/opacity only for 60fps frames)"
                )

    android_nb = root / "FiberSaver_Android_Build.ipynb"
    if android_nb.is_file():
        anb = json.loads(android_nb.read_text(encoding="utf-8"))
        asrc = "\n".join("".join(c.get("source", [])) for c in anb.get("cells", []))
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
                errors.append(f"FiberSaver_Android_Build.ipynb missing {label}")


def main() -> int:
    parser = argparse.ArgumentParser(description="FiberSaver repository integrity guard")
    parser.add_argument("--staged", action="store_true", help="Fast pre-commit check on staged files only")
    parser.add_argument("--expected-version", default=None, help="Assert exact version X.Y.Z across all targets")
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[1]
    errors: list[str] = []

    if args.staged:
        staged_files = check_staged(root, errors)
        check_text_hygiene(root, staged_files, errors)
        if any(p.suffix == ".ipynb" for p in staged_files):
            check_notebooks(root, errors)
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
            "FiberSaver_Android_Build.ipynb",
        } for p in staged_files):
            check_ui_craft(root, errors)
        # Check version parity if any version-bearing file is staged.
        version_files = {
            "internal/service/engine.go",
            "cmd/fibersaver/FiberSaver.manifest",
            "packaging/FiberSaver.iss",
            "internal/core/listfetch/fetch.go",
            "FiberSaver_Android_Build.ipynb",
        }
        if any(p.relative_to(root).as_posix() in version_files for p in staged_files):
            check_version_parity(root, args.expected_version, errors)
        mode = f"staged ({len(staged_files)} files)"
    else:
        all_files = tracked_files(root)
        check_text_hygiene(root, all_files, errors)
        check_notebooks(root, errors)
        ver = check_version_parity(root, args.expected_version, errors)
        check_xml_files(root, errors)
        check_swift_core(root, errors)
        check_apple_project(root, errors)
        check_ui_craft(root, errors)
        check_docs_localization(root, errors)
        mode = f"full ({len(all_files)} tracked files, version={ver or 'DRIFT'})"

    if errors:
        print(f"CHECK FAIL [{mode}]: {len(errors)} issue(s)")
        for err in errors:
            print(f"  - {err}")
        return 1

    print(f"CHECK PASS [{mode}]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
