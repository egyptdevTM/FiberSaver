# Whole-Home Router Setup Guide (WE & Vodafone Egypt)

> [العربية (مصر)](ar/router_setup_egypt.md) | **English**

Protect Smart TVs, PlayStation/Xbox consoles, iPhones, and every phone on your home Wi-Fi without installing anything on each device.

> بالعربي (مصر): تقدر تحمي كل أجهزة البيت (التلفزيون الذكي، البلايستيشن، والآيفون) من الإعلانات وتضييع الباقة بخطوة واحدة في إعدادات الراوتر، وتقدر ترجعها تاني في ثانية.

## Option A: Public Ad-Blocking DNS on Your Router (Works Even When Your PC Is Off)
Use a trusted, zero-logging public DNS resolver (for example AdGuard DNS `94.140.14.14` / `94.140.15.15`, or Quad9 `9.9.9.9` / `149.112.112.112` for malware blocking):

1. Open your router admin page (usually `http://192.168.1.1`) and sign in using the sticker on the back of your router.
2. **WE Fiber / DSL (Huawei HG630 V2, DG8045, ZTE H168N, ZTE H188A, ZTE F679L):**
   - Look under **Home Network > LAN > DHCP Server** (or **Local Network > LAN > DHCP Server** on ZTE).
   - Change **Primary DNS** and **Secondary DNS** from automatic to `94.140.14.14` and `94.140.15.15` (or `9.9.9.9` and `149.112.112.112` for malware blocking).
   - **ZTE F679L tips (WE Fiber):**
     - PPPoE max MTU on WE is `1492` (setting `1500` fails negotiation). Use `.\bin\FiberSaver.exe fix quic probe` if HTTPS sites stall.
     - Split the 2.4 GHz and 5 GHz Wi-Fi SSIDs (disable Band Steering) to stop weak-signal roam bounces.
     - Disable IPv6 / DHCPv6 on the LAN page if your WE line is IPv4-only so devices do not wait on dead IPv6 timeouts.
   - Save and reconnect Wi-Fi on your phones/TVs so they pick up the new DNS.
3. **Vodafone DSL / Router (HG630, HG531, H108N):**
   - Look under **Basic > LAN > DHCP** (or **Network > LAN > DHCP Server**).
   - Enter the same Primary/Secondary DNS values and save.

## Option B: LAN-Only FiberSaver Home DNS (PC Acts as Your Family Filter)
Starting in `v0.15.5`, toggle **Family Router DNS** straight from the dashboard (**Family Wi-Fi & Router** card) or run:
```powershell
.\bin\FiberSaver.exe config lan-dns on
```
(Or set `"lan_dns_enabled": true` and `"dns_listen_addr": "0.0.0.0:53"` in `C:\ProgramData\FiberSaver\config.json`.)
- FiberSaver strictly rejects any query from outside your private home Wi-Fi / LAN (`RFC 1918`, link-local, or loopback only). It **never** acts as an open internet resolver.
- In `v0.15.6+`, LAN IP detection skips point-to-point and virtual/VPN adapters (`vEthernet`, `WSL`, `Docker`, `VMware`, `VirtualBox`, `Tailscale`, `WireGuard`, etc.), and local IPv6 loopback (`[::1]:53`) stays active alongside `0.0.0.0:53`.
- Point your router's **Primary DNS** to your PC's static LAN IP (shown in the dashboard with a **Copy IP** button, for example `192.168.1.10`). Leave **Secondary DNS** blank if your router allows it, or use an ad-blocking fallback (`94.140.14.14` / `9.9.9.9`). Avoid setting **Secondary DNS** to `8.8.8.8`: Windows, Android, and iOS send queries to Secondary DNS even while Primary is online, which bypasses ad blocking.
- Turn it off anytime with `.\bin\FiberSaver.exe config lan-dns off` (after restoring automatic DNS on the router).

## How to Undo Anytime
Open the same **DHCP Server** page, restore **Automatic / ISP DNS** (or clear the custom fields), save, and toggle Wi-Fi off/on.

## Notes
- Router DNS changes block ad and tracker domains across every device, without TLS decryption or custom certificates.
- For WE Fiber `ERR_QUIC_PROTOCOL_ERROR`, keep FiberSaver's `8.8.8.8` DoH default on Windows/Android devices (which avoids blackholed `188.114.96.0/22` addresses).
