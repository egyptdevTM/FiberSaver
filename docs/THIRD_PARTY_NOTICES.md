# Third-Party Notices

> [العربية (مصر)](ar/THIRD_PARTY_NOTICES.md) | **English**

FiberSaver is licensed under the Apache-2.0 License.

## Opt-In Dynamic Dependency: WinDivert 2.2.2 (LGPLv3)

- **Project:** WinDivert (Windows Packet Divert)
- **Upstream:** https://github.com/basil00/Divert (release `v2.2.2`)
- **License:** GNU Lesser General Public License v3.0 (LGPLv3)
- **Distribution:** WinDivert binaries (`WinDivert.dll` and `WinDivert64.sys`) are **excluded** from the FiberSaver base installer and are **never** statically linked into FiberSaver.
- **Usage:** Tier 2 packet shaping loads unmodified, user-supplied `WinDivert.dll` dynamically at runtime via `windows.NewLazyDLL` only when explicitly opted in, Windows Memory Integrity (HVCI) is off, the file matches the user-pinned SHA-256 checksum, and no kernel anti-cheat is detected. Users can replace or remove the WinDivert files at any time.

## Windows Go Edition (`FiberSaver.exe`) Dependencies (`go.mod`)
- `golang.org/x/sys` `v0.51.0` (BSD-3-Clause)
- `modernc.org/sqlite` `v1.64.0` (BSD-3-Clause; bundles transpiled SQLite public domain source and `LICENSE-SQLITE_VEC` notice)
- `modernc.org/libc` `v1.80.1` (BSD-3-Clause)
- `modernc.org/mathutil` `v1.7.1` (BSD-3-Clause)
- `modernc.org/memory` `v1.12.1` (BSD-3-Clause)
- `github.com/google/uuid` `v1.6.0` (BSD-3-Clause)
- `github.com/dustin/go-humanize` `v1.1.0` (MIT)
- `github.com/mattn/go-isatty` `v0.0.24` (MIT)
- `github.com/ncruces/go-strftime` `v1.1.0` (MIT)
- `github.com/remyoudompheng/bigfft` `v0.0.0-20230129092748-24d4a6f8daec` (BSD-3-Clause)

## Linux Rust Edition (`fibersaver` `v0.1.3`) Dependencies
- `rusqlite` `0.32` (MIT) with bundled SQLite (`libsqlite3-sys` `0.30`, SQLite public domain)
- `rustls` `0.23` (Apache-2.0 / ISC / MIT) with `ring` `0.17` (ISC / BoringSSL / OpenSSL-legacy license notices, zero runtime OpenSSL dependency)
- `webpki-roots` `0.26` (MPL-2.0 / CDLA-Permissive-2.0)
- `serde` / `serde_json` `1.0` (MIT / Apache-2.0)

## Apple Edition (`FiberSaverApple` `v0.1.3`, Swift)
- **Zero third-party dependencies.** Built exclusively with Apple system frameworks and libraries (`Foundation`, `SQLite3`, `Network`, `NetworkExtension`, `SwiftUI`).
