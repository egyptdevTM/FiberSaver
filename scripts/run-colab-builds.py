"""Run FiberSaver's Linux Rust and Android Colab builds headlessly.

Reads the live version pins from internal/service/engine.go and
apple/Sources/FiberSaverCore/Config.swift so it never drifts across bumps.
Downloads finished artifacts into dist/ (never into the repo root).

Usage (from a normal terminal outside the sandbox):
  python scripts/run-colab-builds.py            # prepare scripts only
  python scripts/run-colab-builds.py --run      # run Linux + Android builds
  python scripts/run-colab-builds.py --run --only linux
  python scripts/run-colab-builds.py --run --only android
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parents[1]
DIST = REPO / "dist"


def read_versions() -> tuple[str, str]:
    eng_src = (REPO / "internal" / "service" / "engine.go").read_text(encoding="utf-8")
    m_main = re.search(r'Version\s*=\s*"(\d+\.\d+\.\d+)"', eng_src)
    if not m_main:
        raise SystemExit("Could not read main version from internal/service/engine.go")

    cfg_src = (REPO / "apple" / "Sources" / "FiberSaverCore" / "Config.swift").read_text(encoding="utf-8")
    m_prev = re.search(r'public\s+static\s+let\s+version\s*=\s*"(\d+\.\d+\.\d+)"', cfg_src)
    if not m_prev:
        raise SystemExit("Could not read preview version from apple/Sources/FiberSaverCore/Config.swift")

    return m_main.group(1), m_prev.group(1)


def nb_to_py(nb_path: pathlib.Path, out_path: pathlib.Path, skip_cells: set[int]) -> None:
    nb = json.loads(nb_path.read_text(encoding="utf-8"))
    parts = ["import subprocess, sys\n"]
    for i, cell in enumerate(nb["cells"]):
        if cell.get("cell_type") != "code" or i in skip_cells:
            continue
        src = "".join(cell.get("source", []))
        lines = src.splitlines()
        if lines and lines[0].strip() == "%%bash":
            bash_body = "\n".join(lines[1:])
            parts.append(f"\n# --- Cell {i} (bash) ---\n")
            parts.append(
                "p = subprocess.Popen(['bash', '-lc', "
                + repr(bash_body)
                + "], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)\n"
                "for ln in p.stdout:\n"
                "    print(ln, end='', flush=True)\n"
                "rc = p.wait()\n"
                "if rc != 0:\n"
                "    raise RuntimeError(f'Cell " + str(i) + " bash failed with exit code {rc}')\n"
            )
        else:
            parts.append(f"\n# --- Cell {i} (python) ---\n")
            parts.append(src + "\n")
    out_path.write_text("".join(parts), encoding="utf-8")


def read_ks_pass() -> str:
    env_file = REPO / ".env.local"
    if not env_file.is_file():
        raise SystemExit("Missing .env.local with FIBERSAVER_KS_PASS")
    for line in env_file.read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("FIBERSAVER_KS_PASS="):
            pw = line.split("=", 1)[1].strip().strip('"').strip("'")
            if len(pw) >= 6:
                return pw
    raise SystemExit("FIBERSAVER_KS_PASS missing or shorter than 6 characters in .env.local")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run FiberSaver Colab builds headlessly.")
    parser.add_argument("--run", action="store_true", help="Execute builds on Colab (default: generate scripts only)")
    parser.add_argument("--only", choices=("linux", "android", "all"), default="all")
    args = parser.parse_args()

    main_ver, prev_ver = read_versions()
    out_dir = pathlib.Path(tempfile.gettempdir()) / "fibersaver-colab"
    out_dir.mkdir(parents=True, exist_ok=True)
    DIST.mkdir(parents=True, exist_ok=True)

    linux_py = out_dir / "linux_colab_run.py"
    android_py = out_dir / "android_colab_run.py"
    android_setup = out_dir / "android_setup_keystore.py"

    nb_to_py(REPO / "FiberSaver_Linux_Rust_Build.ipynb", linux_py, skip_cells={3})
    nb_to_py(REPO / "FiberSaver_Android_Build.ipynb", android_py, skip_cells={3, 5})

    android_setup.write_text(
        f"""import os, pathlib
ks_path = pathlib.Path('/content/drive/MyDrive/FiberSaver/fibersaver-upload.jks')
if not ks_path.exists():
    raise SystemExit(f'Missing persistent keystore at {{ks_path}}. Run `colab drivemount` first!')
ks_pass = os.environ.get('FS_KS_PASS', '').strip()
if len(ks_pass) < 6:
    raise SystemExit('FS_KS_PASS env var missing or too short.')
props = pathlib.Path('/content/fibersaver-keystore.properties')
def esc(s):
    return s.replace('\\\\', '\\\\\\\\').replace(':', '\\\\:').replace('=', '\\\\=')
props.parent.mkdir(parents=True, exist_ok=True)
props.write_text(f'storeFile={{esc(str(ks_path))}}\\nstorePassword={{esc(ks_pass)}}\\nkeyAlias=fibersaver\\nkeyPassword={{esc(ks_pass)}}\\n', encoding='utf-8')
os.chmod(props, 0o600)
print('Configured persistent Drive keystore for Android {main_ver}.')
""",
        encoding="utf-8",
    )

    print(f"Versions: main={main_ver}, preview={prev_ver}")
    print(f"Linux script:   {linux_py}")
    print(f"Android script: {android_py}")
    print(f"Output dir:     {DIST}")

    if not args.run:
        return 0

    if args.only in ("all", "linux"):
        print(f"\n=== Starting Linux Rust Preview {prev_ver} Colab build ===")
        subprocess.run(["colab", "new", "-s", "fs-linux"], check=True)
        try:
            subprocess.run(["colab", "exec", "--timeout", "900", "-s", "fs-linux", "-f", str(linux_py)], check=True)
            subprocess.run([
                "colab", "download", "-s", "fs-linux",
                f"/content/FiberSaver/linux/dist/FiberSaver-Linux-Preview-{prev_ver}-x64.deb",
                str(DIST / f"FiberSaver-Linux-Preview-{prev_ver}-x64.deb"),
            ], check=True)
            subprocess.run([
                "colab", "download", "-s", "fs-linux",
                f"/content/FiberSaver/linux/dist/FiberSaver-Linux-Preview-{prev_ver}-x64.tar.gz",
                str(DIST / f"FiberSaver-Linux-Preview-{prev_ver}-x64.tar.gz"),
            ], check=True)
            subprocess.run([
                "colab", "download", "-s", "fs-linux",
                "/content/FiberSaver/linux/dist/SHA256SUMS-linux.txt",
                str(DIST / "SHA256SUMS-linux.txt"),
            ], check=True)
        finally:
            subprocess.run(["colab", "stop", "-s", "fs-linux"], check=False)

    if args.only in ("all", "android"):
        ks_pass = read_ks_pass()
        print(f"\n=== Starting Android {main_ver} Colab build ===")
        subprocess.run(["colab", "new", "-s", "fs-android"], check=True)
        try:
            subprocess.run(["colab", "drivemount", "-s", "fs-android", "/content/drive"], check=True)
            setup_code = (
                f"import os; os.environ['FS_KS_PASS'] = {ks_pass!r}\n"
                + android_setup.read_text(encoding="utf-8")
                + "\nos.environ.pop('FS_KS_PASS', None)\n"
            )
            subprocess.run(["colab", "exec", "--timeout", "120", "-s", "fs-android"], input=setup_code, text=True, check=True)
            subprocess.run(["colab", "exec", "--timeout", "900", "-s", "fs-android", "-f", str(android_py)], check=True)
            subprocess.run([
                "colab", "download", "-s", "fs-android",
                f"/content/FiberSaver/android/dist/FiberSaver-Android-{main_ver}.apk",
                str(DIST / f"FiberSaver-Android-{main_ver}.apk"),
            ], check=True)
        finally:
            subprocess.run(["colab", "stop", "-s", "fs-android"], check=False)

    print("\nCOLAB BUILDS AND DOWNLOADS COMPLETE!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
