# <img src="assets/fibersaver.svg" width="32" height="32" align="absmiddle" alt="FiberSaver"> FiberSaver

> **English** | [العربية (مصر)](README.ar.md) | [How Savings & Math Work](docs/how_savings_work.md) | [فهرس التوثيق العربي](docs/ar/README.md)

> **Buildable Beta (`main`):** Unreleased `v0.16.0` / Previews `v0.1.3` on `main` are **Buildable Betas** intended for community developers building from source (provided **AS IS** without warranty or liability under [Apache-2.0](LICENSE) sections 7 and 8). For everyday use, download the latest tagged release (`v0.15.9` / Previews `v0.1.2`) from [GitHub Releases](https://github.com/egyptdevTM/FiberSaver/releases).

Stretch your home or mobile internet quota on Windows and Android (`v0.16.0`, Buildable Beta), plus **Linux Preview** (`v0.1.3`, Rust, Buildable Beta) and **Apple Preview** (`v0.1.3`, Swift, iOS/iPadOS/macOS, Buildable Beta). No extra drivers in default mode, no spying, no ads, and one click to pause for games or undo everything.

> بالعربي (مصر): برنامج مجاني وخفيف يساعدك تحافظ على باقة النت في البيت أو الموبايل: بيمنع الإعلانات والتتبع، بينظم جودة الفيديو (`480p` للبيت و `360p` للهوت سبوت) وتحديثات البرامج والألعاب عشان الباقة تكمل معاك، وفيه زرار **وقّف للعب** وترجيع كل حاجة زي ما كانت في ثانية.

## Quick Start (Windows)
1. Download `FiberSaver-*-win-x64-portable.zip` (or `win-arm64`) from [GitHub Releases](https://github.com/egyptdevTM/FiberSaver/releases) and extract it.
2. Double-click `FiberSaver.exe` (it asks for administrator access once to protect your connection).
3. Pick your monthly quota (`Cap GB`) and renewal day (`Renew day`). Fresh installs start on **Max Saver** (`480p` smooth video on home fiber, `360p` on mobile hotspot, `hagezi-pro-plus` ad/tracker blocking, auto-learned safe video hosts, and a separate update/download pacing lane).
4. Want to switch quality or modes? Choose `240p`, `360p`, `480p`, `720p`, `1080p`, `2K` (`1440p`), or `4K` (`2160p`), or right-click the tray for **Max Saver**, **WE Home**, **Vodafone Hotspot**, **Study**, **Balanced**, **Auto Quality**, and **Social Video**.
5. Playing a game? Tap **Pause for Games**. It also pauses video and background download pacing immediately. Need technical details? Click **Details**.
6. Protect Smart TVs, PlayStation, and iPhones too: see [docs/router_setup_egypt.md](docs/router_setup_egypt.md).
7. Want to undo everything? Right-click the tray icon and choose **Revert Policies** or **Uninstall Service**.

## Android App (Kotlin, No Root)
Build the native Kotlin Android APK (`dev.egyptdev.fibersaver` `0.16.0`, `versionCode 160`, API 36) from [android/](android/) via [`.github/workflows/android.yml`](.github/workflows/android.yml) (or the thin Colab wrapper [FiberSaver_Android_Build.ipynb](FiberSaver_Android_Build.ipynb)), or grab the latest published APK from [GitHub Releases](https://github.com/egyptdevTM/FiberSaver/releases). Includes:
- English and light Egyptian Arabic RTL (`values-ar`) with Android 15 edge-to-edge (`WindowCompat` + `WindowInsetsControllerCompat`) and IME keyboard insets
- **Family Mode (`FamilyGuard`):** Sync your WE/Vodafone GB total on a canonical combined scope (unaffected by `TOP APPS` filters) to track how much other home Wi-Fi devices burn, auto-tightens video to `360p` under `5 GB/day` left (including `0 GB/day`), sorts clock-skewed snapshots safely, and shows a collapsible **Family Wi-Fi & Router** checklist with one-tap **Open Router** (`http://192.168.1.1`)
- **Per-network usage clarity:** Separate **All / Wi-Fi / Mobile** `TOP APPS` filter, `TAG_NONE` duplicate-row guard, `24h:` and `W ... / M ...` breakdown per app row, background `usageExec` reads, and in-memory UID label caching
- Local DNS filtering defaulting to `hagezi-pro-plus` (16 MB max list cap, unique temp fetch validated before rename, `loadFile` returns `0` on empty/corrupt input so bad ETags are never saved, single immutable rule-set swap, safe DNS modifier allowlist, `Locale.ROOT` normalization, IP-literal Google DoH `https://8.8.8.8/dns-query` with bounded deadline and `Content-Type` check, per-upstream cooldown, dynamic answer TTL caching `10..300s`, IPv4 fragment/`QR=1` filtering, MTU `1492` `TC=1` replies, UDP/53 failover)
- Android 10+ (API 29+) `VpnService.Builder.setHttpProxy` enabled by default with fail-open `https:`-guarded `; DIRECT` PAC, dedicated accept thread, 48-thread pool, bounded header drain, `180s` idle tunnel timeout, `reuseAddress`, `shutdownOutput` half-close, IPv4+IPv6 doc/benchmark/Teredo/6to4/NAT64 SSRF checks, guarded stats ticks, single-intent `ACTION_RESTART`, and an in-app toggle
- Separate video pacing (`240p` to `4K`, scrollable 7-button row, effective cap shown in Details, **Boost Savings** never raises `240p` to `360p`) and bulk update download lane (`8.0 Mbps`, unthrottled bytes skipped from `video_paced_bytes` on **Pause for Games**)
- Singleton SQLite WAL stats store (transactional `addDns`/`addVideo`), API 26 to 28 Usage Access compatibility, **Saved vs Used** card, live idle/saving/using rate, off-main-thread `usageExec` reads (for both polling and **Sync ISP**, guarded with `finally` and `pendingRefresh`), reused top-5 data-burner buttons (no tap loss on refresh), **Pause for Games**, and a Quick Settings tile that falls back to opening the app on Android 12+ background FGS limits

## Linux Preview (Needs Testing, Pure Rust)
> **Linux Preview:** Early build (`fibersaver` `0.1.3`) that has passed unit tests and `selftest` in Colab, **not yet field-tested on daily desktop/router Linux setups**. Expect rough edges and report issues.

Grab `FiberSaver-Linux-Preview-0.1.3-x64.deb`, `FiberSaver-Linux-Preview-0.1.3-x64.tar.gz`, and `SHA256SUMS-linux.txt` from [GitHub Releases](https://github.com/egyptdevTM/FiberSaver/releases), or build from [linux/](linux/) via [`.github/workflows/linux.yml`](.github/workflows/linux.yml) (or the thin Colab wrapper [FiberSaver_Linux_Rust_Build.ipynb](FiberSaver_Linux_Rust_Build.ipynb)). Verified: `9/9` Rust unit tests (`0.02s`), `2.6M` release binary, `selftest OK`.
- Quick install (Debian/Ubuntu): `sudo dpkg -i FiberSaver-Linux-Preview-0.1.3-x64.deb && sudo systemctl enable --now fibersaver` (undo anytime with `sudo fibersaver recover`)
- Pure Rust TLS (`rustls` 0.23 + `webpki-roots` 0.26, zero OpenSSL) with IP-literal SAN verification on `https://8.8.8.8/dns-query` DoH upstreams
- Bundled SQLite WAL quota ledger (`rusqlite` `0.32`) tracking `/proc/net/dev` hardware WAN counters (skipping loopback, Docker, WSL, VM, and VPN interfaces) with 90-day auto-prune and `TRUNCATE` checkpoints
- Fail-open local DNS proxy (`127.0.0.1:53` + `[::1]:53`) with HaGeZi Multi Pro+ / Pro / TIF / OISD Big ETag cache, `CD=1` cache protection, echoed question validation, `QR=1` drop, RFC 2308 SOA, LAN bypass, and strict `allow_lan_only` enforcement
- Tier 1.5 HTTP/1.1 `/proxy.pac` + `CONNECT` video (`240p`..`1080p`) & bulk update (`8.0`/`3.0 Mbps`) pacer with `"https://"` `DIRECT` guard, IPv4+IPv6 SSRF blocking, 64-line/16 KB header cap, `180s` idle timeout, and `shutdown(Write)` half-close
- Embedded localhost HTTP/1.1 dashboard (English + light Egyptian Arabic RTL, `<bdi dir="ltr">`, `HttpOnly; SameSite=Strict` cookie, CSP `frame-ancestors 'none'`, Family Mode, profiles, **Pause for Games**, collapsed `Details`)
- Hardened `systemd` unit (`MemoryMax=48M`, `CAP_NET_BIND_SERVICE`) plus reversible `/etc/resolv.conf` backup/restore (`sudo fibersaver recover`)

## Apple Preview (Needs Testing, Pure Swift, iOS 16+ / iPadOS / macOS 13+)
> **Apple Preview:** Early build (`v0.1.3`, zero third-party dependencies) compiled on **Codemagic (`mac_mini_m2`, Xcode `27.2`, Swift `6.4.2`)** via [codemagic.yaml](codemagic.yaml). Artifacts are **unsigned** and **need live macOS/iOS device testing** before daily use.

Grab `FiberSaver-iOS-Preview-0.1.3-unsigned.ipa`, `FiberSaver-macOS-Preview-0.1.3-unsigned.app.zip`, `FiberSaver-macOS-CLI-Preview-0.1.3-arm64.tar.gz`, and `SHA256SUMS-apple.txt` from [GitHub Releases](https://github.com/egyptdevTM/FiberSaver/releases). Source in [apple/](apple/) with XcodeGen (`apple/project.yml`), Codemagic CI ([codemagic.yaml](codemagic.yaml)), and manual backup workflow ([.github/workflows/apple.yml](.github/workflows/apple.yml)). Verified: `10/10` XCTest unit tests, `fibersaver` CLI `selftest OK`, both `.ipa` and `.app.zip` contain embedded `FiberSaverTunnel.appex`. See [apple/README.md](apple/README.md) for signing/sideloading steps and iOS sandbox limits.
- **Core + CLI (`SwiftPM`):** `FiberSaverCore` (SSRF IPv4+IPv6 guard, HaGeZi/OISD ETag blocklist + `CD=1`/EDNS0/RFC 2308 SOA DNS handling, RFC 8484 DoH, strict `"https://"` `CONNECT` PAC pacer via `NWListener`, Feb 31 budget cycle, hourly sleep-gap drop, Family Mode, honest savings math, system `libsqlite3` WAL store, Darwin `getifaddrs` WAN counter reader) plus `fibersaver` CLI and 10 XCTest unit tests
- **Tunnel Extension (`NEPacketTunnelProvider`):** Local virtual DNS IP (`198.18.0.2`) + loopback `NEProxySettings` PAC pacing (zero remote VPN routing, zero TLS MITM, bounded for iOS's 50 MB Jetsam limit)
- **SwiftUI App (`iOS` + `macOS` `MenuBarExtra`):** English + 5 Arabic dialects (RTL), **Saved vs Used**, **Pause for Games**, **Boost Savings**, `240p`..`4K` (`1440p` / `2160p`), **Family Mode**, collapsed **Details**, and honest iOS Low Data Mode / carrier GB guidance

---

## For Developers

Single-binary, driverless-default, HVCI-safe Tier 1 + Tier 1.5 Windows bandwidth saver (plus opt-in dynamic LGPLv3 Tier 2 `WinDivert 2.2.2`) built with Go 1.27 (`CGO_ENABLED=0`, zero WebView2/Electron/GPU overhead, `requireAdministrator` manifest with Common Controls v6 and Per-Monitor v2 DPI).

One executable (`FiberSaver.exe`) provides every mode:
- **Double-click (no args):** Native Win32 system tray icon (`x64` + `arm64`, `RT_ICON` 16..256 px) and double-buffered antialiased status UI (`CreateDIBSection` + ClearType Segoe UI, live light/dark + `WM_SETTINGCHANGE` + `WM_DPICHANGED`) with hero savings card, quota progress bar, inline custom Cap GB and Renewal Day editors, Ad Blocker / Video Saver / Pause toggle pills, `240p` to `4K` segmented selector (unchecked and marked `Paused` during `Pause for Games`), collapsed **Details** toggle (showing `WFP`, `ETW`, `Def`, `QUIC`/`MTU`, meter counts, and heap/RAM), live Top Apps, `Dashboard`, `Restart`, `Hide` (frees DIB buffer), plus full tray context menu (`Max Saver`, `WE Home`, `Vodafone Hotspot`, `Study`, `Balanced`, `QUIC Guard`, `Revert Policies`, `Uninstall Service`).
- **`-show`:** Launch tray and open the status window immediately.
- **`-service`:** Elevated background service (`GOMEMLIMIT=20MiB`, `GOGC=25`) running live `Microsoft-Windows-Kernel-Network` ETW per-PID accounting (8 MB ring, `recMu` isolated, short-lived `pidNames` cache), `GetIfTable2` reconciliation clamped to physical NIC deltas, LAN exclusion, SQLite WAL rollups (90-day auto-prune, 7-day diagnostic prune, `TRUNCATE` checkpoint when `-wal > 256 KiB`), graceful shutdown flush, adaptive Tier 1.5 video + bulk download pacing (labeled `FiberSaver (video proxy)` / `FiberSaver (تنظيم الفيديو)` in Top Apps), auto-learned safe video hosts (capped at `64`, preserving banking/auth/gov/mail/payment/game deny-lists), download + upload burst detection (`500 MB` down / `250 MB` up in 5 min), dual-stack local DNS (`127.0.0.1:53` + best-effort `[::1]:53`), dynamic WFP session (`FWPM_SESSION_FLAG_DYNAMIC`), Defender RTP health monitoring, and SDDL-locked Named Pipe IPC (`\\.\pipe\FiberSaverService` without `FILE_CREATE_PIPE_INSTANCE` for Interactive Users, `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, and `ImpersonateNamedPipeClient`).
- **`-console`:** Run the same service loop interactively in the foreground.
- **`-install` / `-restart` / `-uninstall [-revert-policies]`:** Register, upgrade (`sc config` on error `1073`), restart, or remove the `FiberSaver` Windows SCM service, with crash-3 recovery wired to `FiberSaver.exe -recover` (locale-independent `sc query` parsing, quote/control path validation, and clean service stop before recovery on uninstall).
- **`-recover [-dry-run] [-revert-policies]`:** Elevated fast `advapi32` NRPT cleanup (no PowerShell), DHCP restoration only on saved adapters, and reversible policy + browser `ProxySettings` + WinINet `AutoConfigURL` (with `InternetSetOptionW` refresh) + Firefox `distribution/policies.json` + MTU revert.
- **Opt-in dev build (`-tags dev`, `scripts/build-dev.ps1`):** Produces isolated `bin\FiberSaver-dev.exe` with local JSONL logging (`devlog tail|summary|clear|path`, secret/token scrubbing), isolated ETW session (`FiberSaverKernelNetworkDev`), and read-only HVCI/Tier 2 telemetry without touching production. Never included in release builds.
- **CLI subcommands:**
  - `setup [-profile basic|balanced|strict|max-saver|we-home|vodafone-hotspot|study] [-cap-gb N] [-renewal-day D] [-dry-run]`
  - `apps status` (live per-app protection layers across system background, browsers, cloud sync, desktop apps, and games)
  - `fix quic status|probe|apply|revert [-apply-mtu] [-mtu auto|1492]` (live automatic `ERR_QUIC_PROTOCOL_ERROR` guard: dynamic WFP UDP/443 block + jitter-proof path MTU probing & reversible PPPoE/FTTH MTU self-healing)
  - `tier2 status` (read-only opt-in LGPLv3 `WinDivert 2.2.2` safety-gate check: HVCI, anti-cheat, regular file `<= 16 MB`, constant-time SHA-256, dynamic 60 ms queue bytes)
  - `games status` (driverless anti-cheat guard status and safe launcher rate-cap hints)
  - `dashboard [-pipe path]` (embedded on-demand localhost HTTP/1.1 dashboard, 0 MB idle, 256-bit token in URL fragment `/#t=<token>` with legacy `/?t=` `303` redirect and `X-FiberSaver-Token` header auth on `/api/*`, rejecting cookies and query strings, CSP `frame-ancestors 'none'`, English + Arabic RTL with `<bdi dir="ltr">` IP isolation and localized budget units, **Whole-House Family Mode** alert with dynamic `role="alert"` + jump button + collapsible **Family Wi-Fi & Router** checklist with one-tap LAN-only router DNS toggle driven by `lan_dns_enabled`, `aria-pressed` / in-flight disable, and Copy IP feedback, honest **Saved vs Used** bar, live idle/saving/using rate, unmeasured bonus shield badge, top burning app, one-tap **Boost Savings**, focus-preserving host suggestions, separate warning/error banners, `Updates Slowed` exact counter)
  - `pac serve|apply-browsers|revert-browsers` (Tier 1.5 driverless HTTPS video CDN + separate bulk update/launcher download PAC/CONNECT pacer with strict `https://` `DIRECT` guard + Chrome/Edge/Brave `ProxySettings` via `EnsureMissingBrowserPAC` + WinINet `AutoConfigURL` + Firefox `distribution/policies.json`)
  - `dns check|list-fetch|serve` (presets: `hagezi-pro`, `hagezi-pro-plus`, `hagezi-ultimate`, `hagezi-tif`, `oisd-big`; pointer-free sorted `domainIndex` with `::`/`::1` hosts support, inline comment/IP-literal/trailing-empty-`$` rejection, and safe DNS modifier allowlist; 4096-entry TTL-decrementing response cache keyed by `domain|qtype` that excludes `CD=1` DNSSEC Checking Disabled responses and verifies echoed QNAME before returning or learning `DomainCache`; RFC 2181 MSB-set TTL guard; RFC 2308 negative-cache SOA on blocked queries; dual-stack `[::1]:53` kept alive in both `127.0.0.1:53` and `0.0.0.0:53` modes; wildcard/`ExtraListenAddr` auto-`AllowLANOnly`; `QR=1` response drop; separate TCP/UDP semaphores with bounded TCP `ProcessQuery` deadlines; RFC 8484 DoH upstreams with bootstrap IP literals and 10s cooldown)
  - `usage snapshot|status|prune|reset -yes`
  - `policy list|plan|apply|revert|validate|backup-verify` (includes reversible background-suppression policies: `win_search_web_off`, `win_search_highlights_off`, `win_consumer_features_off`, `win_cloud_content_off`, `win_soft_landing_off`, `edge_sidebar_off`, `edge_ntp_content_off`, `edge_shopping_off`; `win_widgets_off` is excluded from auto-setup because Windows protects `Microsoft\Dsh`)
  - `meter status|ethernet|wifi`
  - `security check` (Defender RTP, HVCI, PE `WIN_CERTIFICATE` CVE-2013-3900 padding check, Authenticode)
  - `update check|verify` (SHA-256 + Authenticode + PE padding check; strict public SSRF target guard rejecting CGNAT `100.64.0.0/10`, NAT64, 6to4, documentation ranges, `0.0.0.0/8`, `240.0.0.0/4`, `255.255.255.255`)
  - `adapters [-all]`, `wfp check`, `diag [-out path]`, `selftest`, `bucket calc`, `quota eval`, `config init|show|set-cap|set-renewal|set-isp-used|set-hourly-cap|lan-dns|profile`, `version`

## Layout
- `cmd/fibersaver/`: Unified entry point building `FiberSaver.exe` (`-H=windowsgui` with `AttachConsole`).
- `internal/dashboard/`: Embedded zero-dependency localhost dashboard (`ui.html` + token/Host/Origin guards + `/api/approve-host`).
- `internal/service/`: Background engine (ETW + `GetIfTable2`, `cfgMu`/`pacReloadMu`/`familyLoadMu` serialization, per-component `errByComp`, `tier2.Evaluate` outside `e.mu`, cached OS/registry status probes, `set_isp_used_gb` LAN-peer subtraction, `stopDNSAndWait` + post-timeout ready watcher, `pidEpoch` TOCTOU guard, WAL checkpoint error logging, pause-aware auto-learned safe video hosts, adaptive video + bulk caps, SQLite WAL, shutdown flush, daily prune).
- `internal/ipc/`: JSON protocol and hardened Windows Named Pipe transport.
- `internal/core/`: OS-agnostic logic across 25 packages (`accounting`, `appcover`, `autocover`, `bucket`, `budget`, `burst`, `config`, `debuglog`, `dnsfilter`, `dnsproxy`, `etwparse`, `familyguard`, `games`, `hourly`, `lansync`, `ledger`, `listfetch`, `pacproxy`, `policy`, `savings`, `schedule`, `selftest`, `sni`, `tier2`, `updater`; 32 total tested packages including `dashboard`, `ipc`, `service`, `store/sqlite`, `winapi`, and `cmd/fibersaver`).
- `internal/store/sqlite/`: Pure-Go SQLite WAL (`modernc.org/sqlite`) rollup store.
- `internal/winapi/`: Win32 adapters (`GetIfTable2`, `GetExtendedTcpTable` service ownership, ETW, dynamic WFP + sublayer, 64-bit registry, `DusmSvc` / `netsh` metering, Chrome/Edge/Brave `ProxySettings`, WinINet `AutoConfigURL`, Firefox `distribution/policies.json`, anti-cheat/launcher detection, report-only port-conflict detector, Defender read-only check, Authenticode + PE padding, `runtime.KeepAlive` GC pinning on `LazyProc.Call`, opt-in dynamic `WinDivert 2.2.2` loader with IPv4+IPv6 WAN filter, receive-first shutdown, and compile-time ABI assertions).
- `android/`: Native Kotlin Gradle project (`compileSdk`/`targetSdk = 36`, AGP `8.9.1`, `.github/workflows/android.yml`); `FiberSaver_Android_Build.ipynb` is a thin community Colab wrapper.
- `linux/`: Pure-Rust Cargo crate (`linux/scripts/package.sh`, `.github/workflows/linux.yml`); `FiberSaver_Linux_Rust_Build.ipynb` is a thin community Colab wrapper.
- `apple/`: Pure-Swift iOS 16+ / macOS 13+ package (`apple/project.yml`, `codemagic.yaml`, manual `.github/workflows/apple.yml`).
- `scripts/`: `check_repo.py` (+ `test_check_repo.py`), `rebuild.ps1`, `build-dev.ps1`, `install-hooks.ps1`, `trigger-codemagic.ps1`, `run-colab-builds.py` (downloads into `dist/`).
- `docs/`: `how_savings_work.md`, `DESIGN_SYSTEM.md`, `win32_contracts.md`, `tier15_pac_spec.md`, `router_setup_egypt.md`, `release_signing.md`, `CODE_SIGNING_POLICY.md`, `THIRD_PARTY_NOTICES.md`, plus full Arabic localization (`ar-eg`, `ar-msa`, `ar-gulf`, `ar-lev`, `ar-mag`) in `docs/ar/` (see `docs/ar/dialects.md`) and `README.ar.md`.

## Build & Quick Start
```powershell
go test ./internal/... ./cmd/fibersaver
# Optional race suite (requires local cgo/MinGW-w64 or CI windows-2025)
$env:CGO_ENABLED = "1"; go test -race -count=1 ./internal/... ./cmd/fibersaver; Remove-Item Env:CGO_ENABLED

# Release binary (always pure Go, CGO_ENABLED=0)
.\scripts\rebuild.ps1

# Isolated local dev build with JSONL logs and separate ETW session
.\scripts\build-dev.ps1

# Preview and apply reversible max-saver setup (elevated)
.\bin\FiberSaver.exe setup -profile max-saver -dry-run
.\bin\FiberSaver.exe setup -profile max-saver

# Check opt-in Tier 2 WinDivert 2.2.2 safety gate (read-only)
.\bin\FiberSaver.exe tier2 status

# Undo all policy, browser proxy, Firefox policies.json, MTU, and NRPT changes anytime
.\bin\FiberSaver.exe -recover -revert-policies
```

## Security & Scope Note
FiberSaver complements (does not replace) Microsoft Defender antivirus. It uses zero third-party kernel drivers in default Tier 1/1.5 mode, zero TLS MITM decryption, zero custom root certificates, and zero telemetry. Opt-in Tier 2 (`WinDivert 2.2.2`, LGPLv3) is excluded from the base installer and gated behind explicit opt-in, HVCI off, SHA-256 verification, and active anti-cheat detection (see [docs/THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md)).

## Code Signing Policy
Free code signing will be applied via SignPath Foundation once public beta approval is complete (current development builds are unsigned).

- **Attribution (once active):** Free code signing provided by SignPath.io, certificate by SignPath Foundation.
- **Privacy notice:** This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.
- **Roles:** Authors, Reviewers, and Approvers are managed on the repository with MFA enforced on both GitHub and SignPath.

## License
Apache License 2.0 ([LICENSE](LICENSE)).
