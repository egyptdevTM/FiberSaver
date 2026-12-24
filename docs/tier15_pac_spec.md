# Tier 1.5 Driverless ABR Video & Bulk Download Pacing Spec

Status: Implemented in `v0.7` through `v0.15.4`.

## 1. Problem Statement
With Windows 11 Memory Integrity (HVCI) enabled by default on modern systems, kernel-mode `WinDivert64.sys` cannot load (`ERROR_INVALID_IMAGE_HASH`). Video streaming and silent OS/launcher downloads account for the majority of residential fiber consumption (e.g., 150 GB, 250 GB, and 500 GB monthly caps), so a driverless pacing layer is required alongside Tier 1 policies, DNS filtering, and WFP enforcement.

## 2. Tier 1.5 Architecture (v0.15.4)
- **Zero kernel drivers, zero TLS MITM, zero custom root certs.**
- **Local HTTP/1.1 listener:** Pure Go Winsock TCP bound strictly to `127.0.0.1:18881` (avoids `HTTP.sys` and localhost HTTP/2 issues).
- **PAC endpoint (`/proxy.pac`):** Returns `FindProxyForURL(url, host)` normalizing trailing dots, sending non-`https:` URLs straight to `"DIRECT"` (so plain HTTP downloads never hit HTTP 405), and routing only verified HTTPS video CDN suffixes, opt-in/auto-learned safe media hosts (capped at `64`, preserving banking/auth/gov/mail/payment/game deny-lists), and verified bulk update/patch download CDNs through `"PROXY 127.0.0.1:<port>; DIRECT"`.
  - Fail-open: trailing `; DIRECT` and `"ProxyPacMandatory": false` ensure stopping or crashing FiberSaver restores direct connections immediately.
  - Top Apps displays FiberSaver's own proxy traffic as `FiberSaver (video proxy)` (`FiberSaver (تنظيم الفيديو)` in Arabic).
- **Separate pacing clocks (`pacproxy`):**
  - **Video lane (`CapMbps`):** Smooth `max-saver` default `2.0 Mbps` (`480p`) on home fiber, tightening automatically to `1.0 Mbps` (`360p`) on mobile hotspot/tether (stepping down to `0.5 Mbps` / `240p` only on budget warnings or hourly emergency brakes). Presets: `240p`, `360p`, `480p`, `720p`, `1080p`.
  - **Bulk download lane (`BulkCapMbps`):** Independent clock (`8.0 Mbps` home / `3.0 Mbps` hotspot / `100.0 Mbps` during `Pause for Games`) for OS/browser/launcher patch CDNs (`dl.delivery.mp.microsoft.com`, `tlu.dl.delivery.mp.microsoft.com`, `download.windowsupdate.com`, `au.download.windowsupdate.com`, `steamcontent.com`, `cdn.cloudflare.steamstatic.com`, `cdn.akamai.steamstatic.com`, `download.epicgames.com`, `epicgames-download1.akamaized.net`, `blzddist1-a.akamaihd.net`, `gvt1.com`) so background updates never starve video playback.
  - **Honest accounting:** `BulkPacedBytes` is tracked strictly as an **exact** counter and never added to `TotalSavedEstBytes` (slowing a fixed patch does not erase bytes).
- **HTTP `CONNECT` tunnel pacing:**
  - Plaintext authority hostname works even with Encrypted Client Hello (ECH) enabled, without terminating TLS.
  - Upstream host resolution runs through `accounting.DialPublicIPv4First` using strict `IsPublicSSRFTarget` (blocks loopback, RFC 1918, ULA, link-local, multicast, CGNAT `100.64.0.0/10`, `0.0.0.0/8`, `240.0.0.0/4`, `255.255.255.255`).
  - Downstream copy loop paces reads in 8 KB chunks with `context.AfterFunc` teardown so idle tunnels close immediately on shutdown; mismatched `req.Host` vs `req.URL.Host` is rejected and both sockets close cleanly when either direction exits.
- **Reversible browser & OS proxy configuration:**
  - Chrome / Edge / Brave: `REG_SZ` `ProxySettings` JSON (`ProxyPacMandatory: false`) plus `DnsOverHttpsMode="off"`.
  - System WinINet: `HKCU\...\Internet Settings\AutoConfigURL` with `InternetSetOptionW` refresh.
  - Firefox (when installed): atomic backup/merge/revert of `distribution/policies.json` (`DNSOverHTTPS.Enabled=false`, `DisableTelemetry=true`, `NetworkPrediction=false`).
  - Android 10+ (API 29+): `VpnService.Builder.setHttpProxy` enabled by default with `https:`-guarded fail-open `; DIRECT` PAC, public-IP SSRF checks, 8s connect timeout, `bulkCapMbps` pause reset, and an in-app toggle.

### Known Trade-Offs
- Writing Chrome/Edge/Brave `ProxySettings` displays a "Managed by your organization" notice in browser settings.
- Can conflict with an existing corporate or VPN PAC proxy; revert cleanly via `FiberSaver.exe -recover -revert-policies`.
- Encrypted HTTPS payloads cannot be compressed or deduplicated in-flight without TLS MITM (intentionally out of scope).

## 3. Embedded Dashboard Decision
- Embedded localhost HTTP/1.1 dashboard inside the single `FiberSaver.exe` binary (`embed.FS`, ephemeral loopback port, 256-bit random session token exchanged via `303 See Other` into an `HttpOnly; SameSite=Strict` cookie, CSP `frame-ancestors 'none'; base-uri 'none'; form-action 'self'`, strict `Host`/`Origin` checks, English + light Egyptian Arabic `dir="rtl"`, `prefers-color-scheme`, `prefers-reduced-motion`, full ARIA).
- Consumes 0 MB RAM when closed, requires zero Node.js/WebView2 build overhead, and keeps SignPath signing to a single inner executable.
