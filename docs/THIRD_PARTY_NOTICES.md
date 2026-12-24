# Third-Party Notices

FiberSaver is licensed under the Apache-2.0 License.

## Opt-In Dynamic Dependency: WinDivert 2.2.2 (LGPLv3)

- **Project:** WinDivert (Windows Packet Divert)
- **Upstream:** https://github.com/basil00/Divert (release `v2.2.2`)
- **License:** GNU Lesser General Public License v3.0 (LGPLv3)
- **Distribution:** WinDivert binaries (`WinDivert.dll` and `WinDivert64.sys`) are **excluded** from the FiberSaver base installer and are **never** statically linked into FiberSaver.
- **Usage:** Tier 2 packet shaping loads unmodified, user-supplied `WinDivert.dll` dynamically at runtime via `windows.NewLazyDLL` only when explicitly opted in, Windows Memory Integrity (HVCI) is off, the file matches the user-pinned SHA-256 checksum, and no kernel anti-cheat is detected. Users can replace or remove the WinDivert files at any time.
