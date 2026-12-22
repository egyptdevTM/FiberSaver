# Security Policy

## Scope & Safety Invariants
- FiberSaver Tier 1 uses zero third-party kernel drivers and stays compatible with Windows 11 Memory Integrity (HVCI).
- No telemetry endpoints, no VPN routing, no TLS MITM decryption or custom root certificates, and no LAN ARP spoofing.
- All user-mode WFP sessions use `FWPM_SESSION_FLAG_DYNAMIC` so rules vanish automatically on process exit or crash.
- Downloads (blocklists and update manifests) enforce HTTPS, block private/loopback/link-local targets including after redirects, and verify SHA-256 before executing updates.
- Updates use static `releases/latest/download/latest.json` (never `api.github.com`) to stay CGNAT-safe.

## Reporting a Vulnerability
Open a private security advisory on GitHub Security Advisories for this repository, or run `FiberSaver.exe diag -out diagnostics.json` and review the sanitized JSON before attaching it to a report.
