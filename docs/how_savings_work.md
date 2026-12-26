# How FiberSaver Saves Quota & Calculates Saved vs Used

> [العربية (مصر)](ar/how_savings_work.md) | **English**

FiberSaver is built on one promise: **never fake savings numbers.** Every screen separates **exact measured counters** from **conservative estimates**, and explains what was slowed without claiming it was erased.

> بالعربي (مختصر): البرنامج عمره ما بيبالغ في أرقام التوفير. أي رقم **متقاس بالظبط** مفصول عن أي رقم **تقديري محافظ**، والتحديثات اللي اتبطّأت مش بتتحسب على إنها جيجات اتوفّرت.

---

## Part 1: How FiberSaver Saves Your Quota (5 Layers)

1. **Ad & Tracker Blocking (DNS Level):**
   Before your browser or app even opens a connection to an ad, analytics, or telemetry server, FiberSaver's local DNS filter (default `hagezi-pro-plus`, optional `hagezi-pro`, `hagezi-ultimate`, `hagezi-tif`, or `oisd-big`) replies immediately with a blocked answer. That prevents the TCP handshake, TLS handshake, ad scripts, and tracker beacons from downloading at all.
   - No remote VPN server, no TLS decryption, no custom root certificates.

2. **Smooth Video Quality Pacing (Tier 1.5 `/proxy.pac` + `CONNECT`):**
   Video streaming (YouTube, TikTok, Instagram, Facebook, Twitch, Netflix CDNs) is the #1 quota burner on Egyptian home fiber and mobile hotspots. Adaptive bitrate (ABR) players pick HD/4K automatically when speed looks fast. FiberSaver gently paces verified HTTPS video CDN tunnels so players settle smoothly on a lower quality:
   - `240p`: `0.5 Mbps` (emergency / hourly spike brake)
   - `360p`: `1.0 Mbps` (mobile hotspot/tether default, or under `5 GB/day` left)
   - `480p`: `2.0 Mbps` (`max-saver` home fiber default)
   - `720p`: `3.5 Mbps`
   - `1080p`: `5.5 Mbps` (`6.0 Mbps` on Apple)
   - `1440p` (2K): `12.0 Mbps` (smooth 2K; `0 B` claimed as saved vs the `8.0 Mbps` HD baseline)
   - `2160p` (4K): `25.0 Mbps` (smooth 4K; `0 B` claimed as saved vs the `8.0 Mbps` HD baseline)

3. **Separate Background Update Lane (`BulkCapMbps`):**
   Windows Update, Microsoft Store, Chrome updates, Steam, Epic Games, and Battle.net download huge patches silently in the background. FiberSaver puts those CDNs on a separate lane (`8.0 Mbps` on home fiber, `3.0 Mbps` on hotspot, `100.0 Mbps` during **Pause for Games**) so updates stay calm without starving your video playback.

4. **Reversible Background-Suppression Policies & OS Tips:**
   On Windows (opt-in and fully backed up before editing), FiberSaver marks Ethernet (`DusmSvc\...\UserCost = 2`) and Wi-Fi (`cost=fixed`) as metered, disables Delivery Optimization peering (`DODownloadMode = 0`), sets Store auto-updates off (`AutoDownload = 2`), enables OneDrive metered mode, and turns off Chrome/Edge network prediction. On Android and iOS, FiberSaver guides you to **Metered Wi-Fi / Low Data Mode** and **Family Wi-Fi & Router DNS**.

5. **Whole-Home Family Mode & LAN Exclusion:**
   Traffic between devices inside your home Wi-Fi (`RFC 1918` LAN, loopback, link-local, multicast) does **not** bill your WE/Vodafone quota, so FiberSaver tracks it separately (`LANExcludedBytes`) and never counts it as used ISP data. Syncing your carrier app reading (**My WE** / **Ana Vodafone**) lets you see what other devices (Smart TVs, consoles, other phones) burn.

---

## Part 2: Exact Formulas for Saved vs Used

### 2.1 Estimated Saved (`TotalSavedEstBytes`)

```text
TotalSavedEstBytes = DNSSavedEstBytes + VideoSavedEstBytes
```

1. **Blocked Ad & Tracker Estimate (`DNSSavedEstBytes`):**
   - Constant: `DefaultDNSQueryEstBytes = 8,192 B` (`8 KiB`) per blocked query (`internal/core/savings/savings.go`, `apple/Sources/FiberSaverCore/Savings.swift`).
   - Formula:
     ```text
     DNSSavedEstBytes = DNSBlockedCount * 8,192 B
     ```
   - Why `8 KiB`? A conservative average of the TCP/TLS handshake and HTTP payload avoided when an ad/tracker domain is blocked before connecting.

2. **Video Pacing Estimate (`VideoSavedEstBytes`):**
   - Baseline: `DefaultVideoBaselineMbps = 8.0 Mbps` (a typical unthrottled desktop HD stream avoided while a video tunnel is actively paced).
   - **Windows Go (`internal/core/pacproxy/proxy.go`):** Every 1-second tick, only when `bytesSec > 0` AND `(wasThrottled || liveMbps >= capMbps * 0.65)` AND `baselineMbps > capMbps`:
     ```text
     capBytesPerSec = (capMbps * 1,000,000) / 8
     fillRatio      = min(1.0, bytesSec / capBytesPerSec)
     avoidedBytes   = bytesSec * ((baselineMbps / capMbps) - 1.0) * fillRatio
     ```
     Using `fillRatio` guarantees that a tiny 64 KB burst never inflates into a full second of "saved HD video".
   - **Apple Swift (`apple/Sources/FiberSaverCore/Savings.swift`):**
     ```text
     ratio        = min((8.0 - activeCapMbps) / activeCapMbps, 15.0)
     avoidedBytes = pacedBytes * ratio
     ```
     Capped at `15x` so extreme low presets never exaggerate estimates.

3. **What Is Intentionally EXCLUDED From Saved:**
   - **`BulkPacedBytes` ("Updates Slowed"):** Never added to `TotalSavedEstBytes`. Slowing a fixed `1 GB` Windows or Steam patch spreads it over more time; it does **not** erase bytes from your monthly quota.
   - **Bonus shield policies / paused traffic:** Shown honestly as separate active flags, never converted into guessed gigabytes.

### 2.2 Used Bytes (`EffectiveUsed`)

| Platform | Measured Source | Excluded Automatically |
|---|---|---|
| **Windows** | `ETW` (`Microsoft-Windows-Kernel-Network`) per-PID payloads reconciled with `GetIfTable2` | Loopback, RFC 1918 LAN, link-local, multicast |
| **Android** | `NetworkStatsManager` per-UID Wi-Fi + Mobile (`all` canonical scope for quota math) | `TOP APPS` filter never alters quota total |
| **Linux Preview** | `/proc/net/dev` hardware WAN counters | Loopback, Docker, WSL, VM, and VPN adapters |
| **Apple Preview** | macOS `getifaddrs` hardware WAN; iOS local tunnel + manual carrier GB sync | iOS sandboxes other apps' byte counts |

Optional ISP sync (**My WE** / **Ana Vodafone**):
```text
householdOffset = ispReportedBytes - deviceUsedBytes
EffectiveUsed   = clamp(deviceUsedBytes + householdOffset, 0, MaxInt64)
```

### 2.3 Saved vs Used Percentages (`internal/service/engine.go`)

```text
EffectiveAvoidedPct = (TotalSavedEstBytes / (EffectiveUsed + TotalSavedEstBytes)) * 100
QuotaSavedPct       = (TotalSavedEstBytes / CapBytes) * 100
```

- **`EffectiveAvoidedPct`** powers the **Saved vs Used** bar: *"Out of all the data you would have burned (used + estimated saved), what share did FiberSaver avoid?"*
- **`QuotaSavedPct`** shows how much of your monthly bundle cap the estimated savings represent.

### 2.4 Live Rolling Rate & Status Dot

Tracked over a rolling `10 s` to `10 min` window (up to `16` samples, reset automatically on cycle rollover or ISP sync):
- `IdleRateThresholdBytesPerMin = 1,000,000 B/min` (`~60 MB/hr`, `1,048,576 B/min` on Swift).
- **`warming`:** Fewer than 2 samples or less than `10 s` elapsed.
- **`idle`:** Both `usedPerMin` and `savedPerMin` are below threshold (calm steady dot, no wasted alarm).
- **`saving`:** Active traffic where `savedPerMin >= usedPerMin` (luminous breathing status dot).
- **`using`:** Active traffic where `usedPerMin > savedPerMin` (e.g. downloading a large game patch or browsing non-video sites).

### 2.5 Daily Budget & Auto-Tighten (`internal/core/budget/budget.go`)

```text
RemainingBytes      = max(0, CapBytes - EffectiveUsed)
DailyAllowanceBytes = RemainingBytes / DaysLeft
PaceRatio           = EffectiveUsed / ((CapBytes / TotalDays) * DaysElapsed)
```

- **`safe`:** Pace is healthy.
- **`slow_down`:** `PaceRatio >= 1.05` OR used `>= 75%` of monthly cap.
- **`save_hard`:** `RemainingBytes == 0` OR `PaceRatio >= 1.25` OR used `>= 90%` of monthly cap.

---

## Part 3: Concrete Worked Example

Suppose you have a **150 GB** WE Home Fiber bundle, `max-saver` (`480p` / `2.0 Mbps`), and right now:
- **Exact ads/trackers blocked:** `4,000` queries
  - `DNSSavedEstBytes = 4,000 * 8,192 B = 32,768,000 B` (`~32.8 MB`)
- **Exact video delivered at full `2.0 Mbps` cap (`fillRatio = 1.0`):** `1.0 GB`
  - `VideoSavedEstBytes = 1.0 * ((8.0 / 2.0) - 1.0) * 1.0 = ~3.0 GB`
- **Exact updates slowed (`BulkPacedBytes`):** `1.5 GB` Windows/Steam patch
  - Added to `TotalSavedEstBytes`: **`0 B`** (displayed separately under **Updates Slowed**)
- **Total estimated saved:** `~3.03 GB`
- **Exact used (`EffectiveUsed`):** `12.0 GB`
- **Saved vs Used (`EffectiveAvoidedPct`):** `3.03 / (12.0 + 3.03) = ~20.2%`
- **Percent of 150 GB cap (`QuotaSavedPct`):** `3.03 / 150.0 = ~2.0%`

---

## Why Might My WE/Vodafone Report Still Look High?
1. **Other home devices:** Smart TVs playing 4K (`~7 GB/hr`), PlayStation/Xbox auto-updates, and other phones are **not** protected unless you configure [Router DNS](router_setup_egypt.md) or **Family Mode**.
2. **Large non-video downloads:** Slowing a `20 GB` game download protects responsiveness, not total size.
3. **Cloud backups:** Google Photos, WhatsApp video backups, and OneDrive uploads drain GB silently unless Wi-Fi is marked **Metered / Low Data Mode**.
4. **ISP vs PC timing:** Always use **Sync ISP** with the exact reading from My WE / Ana Vodafone to see the honest household gap.
