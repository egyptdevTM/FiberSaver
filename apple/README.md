# FiberSaver Apple Preview (Needs Testing, Swift)

> **Apple Preview:** Early ground-up Swift implementation (`v0.1.1`) targeting **iOS 16+** and **macOS 13+** with zero third-party dependencies (`Foundation`, `SQLite3`, `Network`, `NetworkExtension`, and `SwiftUI`). Compiled cleanly on **Codemagic (`mac_mini_m2`, Xcode `27.2`, Swift `6.4.2`)** via [codemagic.yaml](../codemagic.yaml): `12` XCTest unit tests, `fibersaver` CLI `selftest OK`, and unsigned `FiberSaver-iOS-Preview-0.1.1-unsigned.ipa`, `FiberSaver-macOS-Preview-0.1.1-unsigned.app.zip` (both containing embedded `FiberSaverTunnel.appex`), and `FiberSaver-macOS-CLI-Preview-0.1.1-arm64.tar.gz` are built via [GitHub Releases](https://github.com/egyptdevTM/FiberSaver/releases). Artifacts are unsigned and **need live device testing** before daily use.

## What's Included
- **`Sources/FiberSaverCore/`:** OS-agnostic pure Swift logic (EN + 5 Arabic dialects: `ar-eg`, `ar-msa`, `ar-gulf`, `ar-lev`, `ar-mag`):
  - `Config.swift`: `max-saver` default (`480p` / `2.0 Mbps` home, `360p` / `1.0 Mbps` cellular/hotspot, `hagezi-pro-plus`, App Group storage)
  - `NetGuard.swift`: IPv4 + IPv6 public-IP SSRF guard (CGNAT, NAT64, 6to4, Teredo, documentation, benchmarking, ULA, link-local, multicast)
  - `DnsFilter.swift`, `DnsPacket.swift`, `DnsCache.swift`, `DohClient.swift`: HaGeZi / OISD ETag blocklist loader, safe modifier allowlist, `QR=1` drop, `CD=1` cache exclusion, EDNS0 strip + 33-byte RFC 2308 SOA, dynamic TTL `10..300s`, RFC 8484 DoH (`https://8.8.8.8/dns-query`, `https://1.1.1.1/dns-query`)
  - `PacScript.swift`, `PacProxy.swift`: `NWListener` HTTP/1.1 `/proxy.pac` + `CONNECT` video/bulk pacer with strict `"https://"` `DIRECT` guard, 64-line / 16 KB header cap, `180s` idle timeout, 48-tunnel cap, and SSRF validation
  - `Budget.swift`, `Hourly.swift`, `FamilyGuard.swift`, `Savings.swift`: Feb 31 cycle clamping, sleep-gap drop, Family Mode `<5 GB/day` strict `360p` step-down, honest savings math (`BulkPacedBytes` excluded)
  - `SQLiteStore.swift`: System `libsqlite3` WAL store with 90-day auto-prune and `TRUNCATE` checkpoints
  - `InterfaceStats.swift`: Darwin `getifaddrs` hardware WAN counter reader (skips `lo`, `utun`, `awdl`, `llw`, `bridge`, `vmnet`)
  - `Localization.swift`: English + 5 Arabic dialects (`ar-eg`, `ar-msa`, `ar-gulf`, `ar-lev`, `ar-mag`) RTL strings
- **`Sources/FiberSaverTunnel/`:** `NEPacketTunnelProvider` extension routing only the virtual DNS IP (`198.18.0.2`) into `packetFlow` plus loopback `NEProxySettings` PAC pacing (zero remote VPN routing, zero TLS MITM, designed to stay under iOS's 50 MB Jetsam limit).
- **`Sources/FiberSaverApp/`:** Multiplatform SwiftUI app (iOS `NavigationStack` + macOS `MenuBarExtra` tray) with **Saved vs Used**, **Pause for Games**, **Boost Savings**, `240p`..`4K` (`1440p` / `2160p`) picker, **Family Mode** (`http://192.168.1.1`), EN + 5 Arabic dialects RTL menu, and collapsed **Details**.
- **`Sources/fibersaver-cli/`:** Standalone macOS CLI (`version`, `selftest`, `status`, `pac-print`, `dns-check`, `interfaces`).
- **`Tests/FiberSaverCoreTests/`:** 12 XCTest unit tests covering SSRF, DNS wire/SOA/`CD=1`, PAC `"https://"`, cycle clamping, hourly sleep-gap drop, Family Mode, savings honesty, interface filtering, SQLite WAL, Arabic dialects, and 2K/4K quality presets.

## Honest Apple Sandbox Limits
- **iOS cannot read other apps' byte counts:** Apple blocks cross-app traffic stats on iOS, so the app asks for your carrier GB to track family usage.
- **iOS Low Data Mode:** Apps cannot flip system Low Data Mode programmatically; the app guides users to Settings > Cellular / Wi-Fi > Low Data Mode.
- **Network Extension entitlement:** Real iOS hardware requires the `com.apple.developer.networking.networkextension` (`packet-tunnel-provider`) entitlement signed by an Apple Developer account (or a compatible sideloading tool/certificate). Free personal Apple IDs can still run the SwiftUI UI, unit tests, and macOS CLI build.

## Build & Test
### Codemagic (Recommended, Free `mac_mini_m2` Minutes)
Connect this repository in Codemagic and run workflow `apple-preview-build` from [codemagic.yaml](../codemagic.yaml) (or trigger it locally with `.\scripts\trigger-codemagic.ps1` once `CODEMAGIC_WEBHOOK_URL` is saved in `.env.local`). It runs `scripts/check_repo.py`, `plutil -lint`, `swift test --parallel` + `--sanitize=thread`, builds the `arm64` macOS CLI (`FiberSaver-macOS-CLI-Preview-0.1.1-arm64.tar.gz`), generates `FiberSaver.xcodeproj` with `xcodegen`, builds and verifies unsigned `FiberSaver-macOS-Preview-0.1.1-unsigned.app.zip` + `FiberSaver-iOS-Preview-0.1.1-unsigned.ipa` (both checked for embedded `FiberSaverTunnel.appex`) + iOS Simulator debug app, and writes/verifies `SHA256SUMS-apple.txt`.

### SwiftPM (Local Mac)
```bash
cd apple
swift test
swift build -c release --product fibersaver
.build/release/fibersaver selftest
```

### Generate Xcode Project (iOS + macOS App & Tunnel Extension)
```bash
brew install xcodegen
cd apple
xcodegen generate
open FiberSaver.xcodeproj
```
Select your Team in Signing & Capabilities on both `FiberSaverApp` and `FiberSaverTunnel`, then run on macOS or an iOS device/simulator.
