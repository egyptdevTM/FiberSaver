# Code Signing Policy

> [العربية (مصر)](ar/CODE_SIGNING_POLICY.md) | **English**

**Current status:** Preparing application to the [SignPath Foundation](https://signpath.org/) open-source program. Official Windows release binaries are currently unsigned and ship with `SHA256SUMS.txt` and GitHub Actions SLSA Level 3 build provenance attestations (`actions/attest-build-provenance@v2`). This policy governs Windows code signing once approved.

## 1. Signing Provider & Attribution
- Free code signing for Windows open-source releases is provided by [SignPath.io](https://signpath.io/), using a certificate issued to the **SignPath Foundation** ([signpath.org](https://signpath.org/)).
- The project is licensed under **Apache-2.0** (OSI-approved, no commercial dual-licensing, and no proprietary or closed-source components).

## 2. Scope: What Gets Signed vs Excluded
**Signed (only after SignPath approval):**
- Official Windows release executables built from tagged commits (`v*`) by `.github/workflows/release.yml`:
  - `FiberSaver.exe` (`windows/amd64`) and `FiberSaver-arm64.exe` (`windows/arm64`), signed **before** packaging into portable ZIPs or the Inno Setup installer.
  - The Inno Setup 7 Windows installer (`FiberSaver-<version>-win-x64-installer.exe`), signed after wrapping the already-signed inner executable.

**Never signed under this certificate:**
- Local developer builds from personal machines.
- Opt-in dev builds (`scripts/build-dev.ps1`, `-tags dev`).
- Unreleased branch or pull-request CI builds.
- Third-party opt-in Tier 2 files (`WinDivert.dll` / `WinDivert64.sys`, LGPLv3), which are excluded from the base installer and supplied separately by the user.
- Non-Windows artifacts (Android APKs are signed separately with the project PKCS12 upload key; Linux packages and Apple previews are handled separately).

## 3. Team Roles & Security Controls
Because FiberSaver is currently maintained by a solo developer, all privileged roles map to the maintainer account:
- **Authors / Committers:** `@egyptdevTM` (external contributions enter only via reviewed pull requests).
- **Reviewers:** `@egyptdevTM` (changes to `main` and release tags must pass `scripts/check_repo.py`, `go vet`, `go test` on release and `-tags dev` tags, and `go test -race`).
- **Approvers:** `@egyptdevTM` (authorizes release tags and SignPath release-signing requests).
- **Multi-Factor Authentication (MFA/2FA):** Required on both GitHub and SignPath accounts with commit, repository admin, or signing-approval privileges.

## 4. Build Origin & CI Verification Requirements
- **GitHub-hosted runners only:** All build and signing jobs execute strictly on GitHub-hosted Windows runners (`windows-2025` / `windows-latest`). Self-hosted runners are disallowed for free SignPath Foundation signing.
- **Native artifact staging:** Unsigned binaries are uploaded via `actions/upload-artifact` and passed by `github-artifact-id` to `SignPath/github-action-submit-signing-request@v3` with explicit `artifact-configuration-slug`, `SIGNPATH_API_TOKEN`, and `SIGNPATH_ORGANIZATION_ID` GitHub Actions secrets.
- **Binary hygiene:** Release builds compile with `CGO_ENABLED=0 -trimpath` and zero UPX or executable packers.
- **Verification gates:** Every signed artifact receives an RFC 3161 SHA-256 timestamp and must pass `signtool verify /pa /all` in CI before publication alongside `SHA256SUMS.txt`, static `latest.json`, and SLSA Level 3 provenance attestations.
- **Updater verification:** FiberSaver's Windows auto-updater validates SHA-256 and Authenticode publisher subject `"SignPath Foundation"` (it never pins a single expiring certificate thumbprint).

## 5. Privacy & Safety Commitments
FiberSaver includes no telemetry endpoints, no VPN routing, no TLS MITM decryption or custom root certificates, no LAN ARP spoofing, and no proprietary drivers. See [SECURITY.md](../SECURITY.md) for the full security policy and vulnerability reporting process.

## 6. SignPath Foundation Application Checklist
- [x] OSI-approved license without commercial dual-licensing (`LICENSE`, Apache-2.0)
- [x] Clear public project description and documentation ([README.md](../README.md))
- [x] Active maintenance and published GitHub Releases (`v0.15.9`+)
- [x] Public Code Signing Policy (`docs/CODE_SIGNING_POLICY.md`)
- [x] GitHub-hosted CI workflow (`.github/workflows/release.yml`) with SLSA Level 3 provenance
- [x] Third-party `WinDivert 2.2.2` (LGPLv3) explicitly excluded from base installer and signing scope
- [ ] Confirm 2FA/MFA is enabled on `@egyptdevTM` GitHub account and SignPath account
- [ ] Submit application at [signpath.org](https://signpath.org/) / [SignPath OSS portal](https://signpath.io/solutions/open-source-community)
- [ ] Create SignPath organization, project slug, nested `artifact-configuration` XML (inner EXE before Inno Setup installer), and release-signing policy
- [ ] Add `SIGNPATH_API_TOKEN` and `SIGNPATH_ORGANIZATION_ID` to GitHub repository secrets and wire `SignPath/github-action-submit-signing-request@v3` + `signtool verify /pa /all` into `.github/workflows/release.yml`
