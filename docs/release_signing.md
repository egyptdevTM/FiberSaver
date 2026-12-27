# Release Signing, Distribution, and Tier 2 Opt-In Policy

> [العربية (مصر)](ar/release_signing.md) | **English**

## 1. Windows Code Signing (SignPath Foundation)
See [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) for the public SignPath Foundation policy, team roles, MFA requirement, and application checklist.
- Sign every inner EXE (`FiberSaver.exe`, recovery helpers) **before** packaging inside Inno Setup 7.
- Apply an RFC 3161 SHA-256 timestamp and run `signtool verify /pa /all` as a hard CI gate.
- Build release artifacts with `CGO_ENABLED=0 -trimpath` and zero UPX/packers (dev-only `scripts/build-dev.ps1` with `-tags dev` is never shipped; `CGO_ENABLED=1` is used only for `go test -race`). Publish Sigstore SLSA Level 3 provenance alongside `SHA256SUMS.txt` and static `latest.json` (never poll `api.github.com` from the updater).

## 2. Package Managers
- **Winget:** Submit via Komac v2.17.2 pointing at the immutable GitHub Release URL and SHA-256.
- **Scoop:** Maintain a custom bucket manifest referencing the portable `win-x64` / `win-arm64` ZIPs and matching hashes.
- **Chocolatey:** Wrap the verified signed installer with silent flags and hash verification.

## 3. Android Release Signing
- Reuse the persistent PKCS12 keystore stored outside git (`MyDrive/FiberSaver/fibersaver-upload.jks` in Colab, or GitHub Actions secret for CI).
- Rotate from a short dev password to a strong passphrase before publishing to Play Store or F-Droid.
- Verify `apksigner verify --print-certs` matches the expected public SHA-256 fingerprint before uploading any release APK.

## 4. Tier 2 Opt-In (`WinDivert 2.2.2`, LGPLv3)
Tier 2 is **excluded from the base installer** and enforced by `internal/core/tier2.Evaluate`:
1. Explicit user opt-in (`tier2_opt_in: true`).
2. Windows Memory Integrity (`HVCI`) must be disabled.
3. Zero active anti-cheat processes (`Vanguard`, `Easy Anti-Cheat`, `BattlEye`).
4. Unmodified upstream `WinDivert.dll` matching a pinned 64-character SHA-256 digest.
5. Dynamic 60 ms overflow queue sized by `bucket.QueueBytes(rateBps, mtu)`.
6. Shipped strictly as separate, user-replaceable LGPLv3 files with upstream URL and license notice.
