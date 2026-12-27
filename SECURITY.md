# Security Policy

## Scope & Safety Invariants
- FiberSaver Tier 1 and Tier 1.5 use zero third-party kernel drivers and stay compatible with Windows 11 Memory Integrity (HVCI).
- Opt-in Tier 2 (`WinDivert 2.2.2`, LGPLv3) is excluded from the base installer and fails closed unless explicitly opted in, HVCI is off, no kernel anti-cheat is active, the file is a regular binary `<= 16 MB`, and its constant-time SHA-256 matches the pinned checksum.
- No telemetry endpoints, no VPN routing, no TLS MITM decryption or custom root certificates, and no LAN ARP spoofing.
- All user-mode WFP sessions use `FWPM_SESSION_FLAG_DYNAMIC` so rules vanish automatically on process exit or crash.
- Outbound downloads (DoH, blocklists, and update manifests) and PAC `CONNECT` tunnels enforce `accounting.IsPublicSSRFTarget` (and equivalent public-IP checks on Android), blocking loopback, private LAN, link-local, multicast, CGNAT (`100.64.0.0/10`), NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`), documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), `0.0.0.0/8`, `240.0.0.0/4`, and `255.255.255.255` (including after redirects).
- The embedded Windows localhost dashboard delivers the 256-bit session token in the URL fragment (`/#t=<token>`, redirecting legacy `/?t=` via `303 See Other`) and authenticates `/api/*` solely via the `X-FiberSaver-Token` header (rejecting cookies and query strings on `/api/*`), with CSP `frame-ancestors 'none'; base-uri 'none'; form-action 'self'`.
- Port-conflict detection (`internal/winapi/portconflict_windows.go`) is report-only and never terminates external processes or services.
- Opt-in local dev logs (`-tags dev` only, excluded from release binaries) scrub token/secret keys and `ghp_`, `github_pat_`, and `Bearer ` strings automatically.
- Updates use static `releases/latest/download/latest.json` (never `api.github.com`) and verify SHA-256, PE padding, and Authenticode before execution.

## Reporting a Vulnerability
Open a private security advisory on GitHub Security Advisories for this repository, or run `FiberSaver.exe diag -out diagnostics.json` and review the sanitized JSON before attaching it to a report.
