# <img src="assets/fibersaver.svg" width="32" height="32" align="absmiddle" alt="FiberSaver"> FiberSaver

Stretch your home or mobile internet quota on Windows and Android. No extra drivers, no spying, no ads, and one click to pause for games or undo everything.

> بالعربي (مصر): برنامج مجاني وخفيف يساعدك تحافظ على باقة النت في البيت أو الموبايل: بيمنع الإعلانات، بينظم جودة الفيديو (`360p` لحد `1080p`)، وفيه زرار **وقّف للعب** وترجيع كل حاجة زي ما كانت في ثانية.

## Quick Start (Windows)
1. Download `FiberSaver-*-win-x64-portable.zip` (or `win-arm64`) from [GitHub Releases](https://github.com/egyptdevTM/FiberSaver/releases) and extract it.
2. Double-click `FiberSaver.exe` (it asks for administrator access once to protect your connection).
3. Pick your monthly quota (`Cap GB`) and renewal day (`Renew day`), then choose video quality (`240p`, `360p`, `480p`, `720p`, or `1080p`). Right-click the tray for one-tap profiles (**WE Home**, **Vodafone Hotspot**, **Study**), **Auto Quality**, and **Social Video**.
4. Playing a game? Tap **Pause for Games**. Need to check technical internals? Click **Details**.
5. Protect Smart TVs, PlayStation, and iPhones too: see [docs/router_setup_egypt.md](docs/router_setup_egypt.md).
6. Want to undo everything? Right-click the tray icon and choose **Revert Policies** or **Uninstall Service**.

## Android App (Kotlin, No Root)
Build the native Kotlin Android APK (`dev.egyptdev.fibersaver`) on Google Colab using [FiberSaver_Android_Build.ipynb](FiberSaver_Android_Build.ipynb), or grab the latest APK from [GitHub Releases](https://github.com/egyptdevTM/FiberSaver/releases). Includes English and light Egyptian Arabic RTL, `360p` to `1080p` video saving, **Pause for Games**, a Quick Settings tile, and a collapsed **Details** section for technical info.

---

## For Developers

Single-binary, driverless, HVCI-safe Tier 1 + Tier 1.5 Windows bandwidth saver built with Go 1.27 (`CGO_ENABLED=0`, zero WebView2/Electron/GPU overhead, `requireAdministrator` manifest with Common Controls v6 and Per-Monitor v2 DPI).

One executable (`FiberSaver.exe`) provides every mode:
- **Double-click (no args):** Native Win32 system tray icon (`x64` + `arm64`, `RT_ICON` 16..256 px) and double-buffered antialiased status UI (`CreateDIBSection` + ClearType Segoe UI, live light/dark + `WM_SETTINGCHANGE` + `WM_DPICHANGED`) with hero savings card, quota progress bar, inline custom Cap GB and Renewal Day editors, Ad Blocker / Video Saver / Pause toggle pills, `360p`/`480p`/`720p`/`1080p` segmented selector, collapsed **Details** toggle (showing `WFP`, `ETW`, `Def`, `QUIC`/`MTU`, meter counts, and heap/RAM), live Top Apps with category pills and bars, `Dashboard`, `Restart`, `Hide` (frees DIB buffer), plus full tray context menu (`QUIC Guard`, `Revert Policies`, `Uninstall Service`).
- **`-show`:** Launch tray and open the status window immediately.
- **Windows SCM launch / `-service`:** Elevated background service (`GOMEMLIMIT=20MiB`, `GOGC=25`) running live `Microsoft-Windows-Kernel-Network` ETW per-PID accounting (8 MB ring, `recMu` isolated), `GetIfTable2` reconciliation clamped to physical NIC deltas, LAN exclusion, SQLite WAL rollups (90-day auto-prune + 7-day diagnostic prune), graceful shutdown flush, adaptive Tier 1.5 video pacing, optional Ethernet auto-metering, dynamic WFP session (`FWPM_SESSION_FLAG_DYNAMIC`), Defender RTP health monitoring, and SDDL-locked Named Pipe IPC (`\\.\pipe\FiberSaverService` with `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, and `ImpersonateNamedPipeClient`).
- **`-console`:** Run the same service loop interactively in the foreground.
- **`-install` / `-restart` / `-uninstall [-revert-policies]`:** Register, restart, or remove the `FiberSaver` Windows SCM service, with crash-3 recovery wired to `FiberSaver.exe -recover`.
- **`-recover [-dry-run] [-revert-policies]`:** Fast `advapi32` NRPT cleanup (no PowerShell), DHCP restoration only on saved adapters, and reversible policy + browser `ProxySettings` + WinINet `AutoConfigURL` revert (with instant `InternetSetOptionW` refresh).
- **CLI subcommands:**
  - `setup [-profile basic|balanced|strict] [-cap-gb N] [-renewal-day D] [-dry-run]`
  - `apps status` (live per-app protection layers across system background, browsers, cloud sync, desktop apps, and games)
  - `fix quic status|probe|apply|revert [-apply-mtu] [-mtu auto|1492]` (live automatic zero-knowledge `ERR_QUIC_PROTOCOL_ERROR` guard: dynamic WFP UDP/443 block for instant zero-restart TCP/HTTP2 fallback + jitter-proof path MTU probing & reversible PPPoE/FTTH MTU self-healing on link switch; opt out via `"auto_fix_quic": false` or tray `QUIC Guard`)
  - `games status` (driverless anti-cheat guard status and safe launcher rate-cap hints)
  - `dashboard [-pipe path]` (embedded on-demand localhost HTTP/1.1 dashboard, 0 MB idle, 256-bit token, English + Arabic RTL)
  - `pac serve|apply-browsers|revert-browsers` (Tier 1.5 driverless video CDN PAC/CONNECT pacer + Chrome/Edge `ProxySettings` + WinINet `AutoConfigURL` with `InternetSetOptionW` refresh)
  - `dns check|list-fetch|serve` (presets: `hagezi-pro`, `hagezi-pro-plus`, `hagezi-ultimate`, `hagezi-tif`, `oisd-big`; pointer-free sorted `domainIndex` keeping live service heap ~6.2 to 6.4 MB; bounded TTL response cache cuts repeat DoH round-trips; UDP + `TC=1` TCP retry + RFC 8484 DoH upstreams)
  - `usage snapshot|status|prune|reset -yes`
  - `policy list|plan|apply|revert|validate|backup-verify` (merges backups to preserve original pre-FiberSaver values)
  - `meter status|ethernet|wifi`
  - `security check` (Defender RTP, HVCI, PE `WIN_CERTIFICATE` CVE-2013-3900 padding check, Authenticode)
  - `update check|verify` (SHA-256 + Authenticode + PE padding check)
  - `adapters [-all]`, `wfp check`, `diag [-out path]`, `selftest`, `bucket calc`, `quota eval`, `config init|show|set-cap|set-renewal`, `version`

## Layout
- `cmd/fibersaver/`: Unified entry point building `FiberSaver.exe` (`-H=windowsgui` with `AttachConsole`).
- `internal/dashboard/`: Embedded zero-dependency localhost dashboard (`ui.html` + token/Host/Origin guards).
- `internal/service/`: Background engine (ETW + `GetIfTable2`, adaptive PAC cap, hot-toggle DNS/PAC, SQLite WAL, shutdown flush, daily prune).
- `internal/ipc/`: JSON protocol and hardened Windows Named Pipe transport.
- `internal/core/`: OS-agnostic logic across 16 packages (`accounting`, `appcover`, `bucket`, `config`, `dnsfilter`, `dnsproxy`, `etwparse`, `games`, `ledger`, `listfetch`, `pacproxy`, `policy`, `savings`, `selftest`, `sni`, `updater`; 21 total tested `internal/` packages including `dashboard`, `ipc`, `service`, `store/sqlite`, `winapi`).
- `internal/store/sqlite/`: Pure-Go SQLite WAL (`modernc.org/sqlite`) rollup store.
- `internal/winapi/`: Win32 adapters (`GetIfTable2`, `GetExtendedTcpTable` service ownership, ETW, dynamic WFP + sublayer, 64-bit registry, `DusmSvc` / `netsh` metering, Chrome/Edge `ProxySettings` + WinINet `AutoConfigURL` with `InternetSetOptionW` refresh, anti-cheat/launcher detection, safe port-conflict killer, Defender read-only check, Authenticode + PE padding) with compile-time `amd64` ABI assertions.
- `docs/`: `win32_contracts.md`, `tier15_pac_spec.md`.

## Build & Quick Start
```powershell
go test ./internal/...
go build -trimpath -ldflags="-H=windowsgui -s -w" -o bin/FiberSaver.exe ./cmd/fibersaver

# Preview and apply reversible balanced setup (elevated)
.\bin\FiberSaver.exe setup -profile balanced -dry-run
.\bin\FiberSaver.exe setup -profile balanced

# Undo all policy, browser proxy, and NRPT changes anytime
.\bin\FiberSaver.exe -recover -revert-policies
```

## Security & Scope Note
FiberSaver complements (does not replace) Microsoft Defender antivirus. It uses zero third-party kernel drivers in Tier 1/1.5, zero TLS MITM decryption, zero custom root certificates, and zero telemetry.

## Code Signing Policy
Free code signing will be applied via SignPath Foundation once public beta approval is complete (current development builds are unsigned).

- **Attribution (once active):** Free code signing provided by SignPath.io, certificate by SignPath Foundation.
- **Privacy notice:** This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.
- **Roles:** Authors, Reviewers, and Approvers are managed on the repository with MFA enforced on both GitHub and SignPath.

## License
Apache License 2.0 ([LICENSE](LICENSE)).
