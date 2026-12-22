# Tier 1.5 Driverless ABR Video Pacing & v0.8 Dashboard Decision

Status: Approved design specification (implementation planned for v0.7 and v0.8).

## 1. Problem Statement
With Windows 11 Memory Integrity (HVCI) enabled by default on modern systems, kernel-mode `WinDivert64.sys` cannot load (`ERROR_INVALID_IMAGE_HASH`). Video streaming accounts for the majority of residential fiber consumption (e.g., 250 GB and 500 GB monthly caps), so a driverless video-pacing layer is required alongside Tier 1 policies, DNS filtering, and WFP enforcement.

## 2. Tier 1.5 Architecture (v0.7)
- **Zero kernel drivers, zero TLS MITM, zero custom root certs.**
- **Local HTTP/1.1 listener:** Pure Go Winsock TCP bound strictly to `127.0.0.1:<port>` (avoids `HTTP.sys` and localhost HTTP/2 issues).
- **PAC endpoint (`/proxy.pac`):** Returns `FindProxyForURL(url, host)` routing only verified video CDN suffixes through `"PROXY 127.0.0.1:<port>; DIRECT"` and returning `"DIRECT"` for every other host (banking, games, general web, LAN).
  - Initial allowlist: `googlevideo.com`, `nflxvideo.net`, `ttvnw.net`, `jtvnw.net`, `aiv-cdn.net`, `aiv-delivery.net`, `dssott.com`.
  - Fail-open: trailing `; DIRECT` and `"ProxyPacMandatory": false` ensure stopping or crashing FiberSaver restores direct video immediately.
- **HTTP `CONNECT` tunnel pacing:**
  - Plain `PROXY` rules carry TCP only, prompting browsers to fall back from HTTP/3 QUIC to HTTP/2 over TLS/TCP specifically for matched video CDN hosts while leaving QUIC untouched elsewhere.
  - Plaintext authority hostname works even with Encrypted Client Hello (ECH) enabled, without terminating TLS.
  - Upstream host resolution runs through `accounting.IsWANAddress` before dialing (SSRF protection: blocks loopback, RFC 1918, ULA, link-local, multicast).
  - Downstream copy loop paces reads in 4 KB to 16 KB chunks using the existing 60 ms token-bucket ceiling (presets: `2.0 Mbps` 480p, `3.5 Mbps` 720p, `5.5 Mbps` 1080p), producing lossless TCP receive-window backpressure so ABR players step down cleanly without packet drops or retransmit waste.
  - Covers Edge PlayReady 4K Netflix and Chrome/Firefox streams alike without disturbing DRM license exchanges.
- **Opt-in Browser Configuration:**
  - Chrome / Edge: `REG_SZ` `ProxySettings` JSON under `HKLM\SOFTWARE\Policies\Google\Chrome` and `HKLM\SOFTWARE\Policies\Microsoft\Edge`:
    `{"ProxyMode":"pac_script","ProxyPacUrl":"http://127.0.0.1:<port>/proxy.pac","ProxyPacMandatory":false}`
  - Avoid the deprecated standalone `ProxyPacUrl` policy key.
  - Back up prior value before writing and revert cleanly on opt-out, `-recover -revert-policies`, and uninstall.

### Known Trade-Offs (To Surface in UI)
- Writing Chrome/Edge `ProxySettings` displays a "Managed by your organization" notice in browser settings.
- Can conflict with an existing corporate or VPN PAC proxy; detect and warn before overwriting.
- Covers browser traffic honoring system/policy PAC; does not pace standalone desktop apps (Steam, Epic, native players) which remain covered by opt-in Tier 2 on HVCI-off PCs.

## 3. v0.8 Dashboard Decision
- **Approved choice:** Embedded localhost HTTP/1.1 dashboard inside the single `FiberSaver.exe` binary (`embed.FS` vanilla HTML/CSS/JS, ephemeral loopback port, 256-bit random session token, strict `Host`/`Origin` checks, English + Arabic `dir="rtl"`, `prefers-color-scheme`, full ARIA).
- **Rationale:** Adds ~100 to 250 KB to `FiberSaver.exe`, consumes 0 MB RAM when closed, requires zero Node.js/WebView2 build overhead on the 8 GB DDR3 workstation, and keeps SignPath signing to a single inner application executable.
- **Win32 tray scope:** Keep `tray_windows.go` as a compact quick-status popup and menu (add DPI scaling and Win11 dark mode in v0.8; avoid building charts or rule editors in raw Win32).
- **Revisit trigger:** Add an optional separate Wails v3.0.0 companion (`fibersaver-ui.exe`) only after v1.0 if users explicitly ask for a standalone desktop window.

## 4. Verification Requirements Before Pinning External Artifacts
- Verify upstream SHA-256 digests directly before pinning `innosetup-7.1.1-x64.exe`, `WinDivert-2.2.2-A.zip`, `WinDivert64.sys`, and `WinDivert.dll` in CI or Go source.
- Run `go test` on RFC 9001 (QUIC v1) and RFC 9369 (QUIC v2) golden vectors before shipping Tier 2.
- Validate fresh-PC `DusmSvc\Profiles\<GUID>\*` creation on a clean Windows 11 24H2/25H2 VM.
