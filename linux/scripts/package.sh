#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LINUX_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${1:-${LINUX_DIR}/dist}"

VER="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "${LINUX_DIR}/Cargo.toml" | head -n 1)"
if [ -z "$VER" ]; then
  echo "ERROR: could not read version from ${LINUX_DIR}/Cargo.toml" >&2
  exit 1
fi

BIN="${LINUX_DIR}/target/release/fibersaver"
if [ ! -x "$BIN" ]; then
  echo "ERROR: release binary missing at ${BIN}; run cargo build --release first" >&2
  exit 1
fi

"$BIN" version
"$BIN" selftest

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

STAGE="${WORK}/pkg-portable"
mkdir -p "$STAGE"
cp "$BIN" "${STAGE}/fibersaver"
"$BIN" systemd > "${STAGE}/fibersaver.service"
tar -czf "${OUT_DIR}/FiberSaver-Linux-Preview-${VER}-x64.tar.gz" -C "$STAGE" fibersaver fibersaver.service

DEB="${WORK}/pkg-deb"
mkdir -p "${DEB}/DEBIAN" "${DEB}/usr/bin" "${DEB}/lib/systemd/system" "${DEB}/etc/fibersaver" "${DEB}/var/lib/fibersaver"
cp "$BIN" "${DEB}/usr/bin/fibersaver"
chmod 755 "${DEB}/usr/bin/fibersaver"
"$BIN" systemd > "${DEB}/lib/systemd/system/fibersaver.service"
chmod 644 "${DEB}/lib/systemd/system/fibersaver.service"

cat > "${DEB}/DEBIAN/control" <<EOF
Package: fibersaver
Version: ${VER}
Section: net
Priority: optional
Architecture: amd64
Maintainer: FiberSaver Contributors
Description: Pure-Rust lightweight bandwidth saver (DNS filter, video/bulk PAC pacer, SQLite WAL quota ledger, EN/AR dashboard)
EOF

cat > "${DEB}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1; then
  systemctl stop fibersaver.service >/dev/null 2>&1 || true
fi
if [ "${1:-}" = "remove" ] || [ "${1:-}" = "deconfigure" ]; then
  if [ -x /usr/bin/fibersaver ]; then
    /usr/bin/fibersaver recover >/dev/null 2>&1 || true
  fi
fi
EOF
chmod 755 "${DEB}/DEBIAN/prerm"

dpkg-deb --build "$DEB" "${OUT_DIR}/FiberSaver-Linux-Preview-${VER}-x64.deb"

cd "$OUT_DIR"
sha256sum "FiberSaver-Linux-Preview-${VER}-x64.deb" "FiberSaver-Linux-Preview-${VER}-x64.tar.gz" > SHA256SUMS-linux.txt
sha256sum -c SHA256SUMS-linux.txt
ls -lh
cat SHA256SUMS-linux.txt
