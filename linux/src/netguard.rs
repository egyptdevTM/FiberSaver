use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Strictly allows public routable WAN targets (blocks loopback, RFC 1918,
/// CGNAT 100.64/10, link-local, multicast, docs, benchmark, ULA, Teredo, 6to4, NAT64).
pub fn is_public_ssrf_target(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_v4(mapped);
            }
            if let Some(compat) = to_ipv4_compat(v6) {
                let _ = compat;
                return false;
            }
            is_public_v6(v6)
        }
    }
}

fn to_ipv4_compat(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = v6.segments();
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return Some(Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xFF) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xFF) as u8,
        ));
    }
    None
}

fn is_public_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    if a == 0 || a == 10 || a == 127 || a >= 224 {
        return false;
    }
    if a == 100 && (64..=127).contains(&b) {
        return false; // CGNAT 100.64.0.0/10
    }
    if a == 169 && b == 254 {
        return false;
    }
    if a == 172 && (16..=31).contains(&b) {
        return false;
    }
    if a == 192 && b == 168 {
        return false;
    }
    if a == 192 && b == 0 && (c == 0 || c == 2) {
        return false; // IETF / TEST-NET-1
    }
    if a == 192 && b == 88 && c == 99 {
        return false; // 6to4 relay anycast
    }
    if a == 198 && (b == 18 || b == 19) {
        return false; // benchmark
    }
    if a == 198 && b == 51 && c == 100 {
        return false; // TEST-NET-2
    }
    if a == 203 && b == 0 && c == 113 {
        return false; // TEST-NET-3
    }
    true
}

fn is_public_v6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return false;
    }
    let s = v6.segments();
    if (s[0] & 0xFE00) == 0xFC00 {
        return false; // ULA fc00::/7
    }
    if (s[0] & 0xFFC0) == 0xFE80 || (s[0] & 0xFFC0) == 0xFEC0 {
        return false; // link-local / deprecated site-local
    }
    if s[0] == 0x2001 && s[1] == 0x0DB8 {
        return false; // documentation
    }
    if s[0] == 0x2001 && s[1] == 0x0000 {
        return false; // Teredo
    }
    if s[0] == 0x2002 {
        return false; // 6to4
    }
    if s[0] == 0x0064 && s[1] == 0xFF9B && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return false; // NAT64 well-known
    }
    if s[0] == 0x0064 && s[1] == 0xFF9B && s[2] == 0x0001 {
        return false; // NAT64 local-use 64:ff9b:1::/48
    }
    if s[0] == 0x2001 && (s[1] == 0x0002 && s[2] == 0 || (s[1] & 0xFFF0) == 0x0010 || (s[1] & 0xFFF0) == 0x0020) {
        return false; // benchmarking / ORCHID / ORCHIDv2
    }
    if s[0] == 0x3FFF {
        return false; // RFC 9637 documentation 3fff::/20
    }
    if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
        return false; // discard-only 100::/64
    }
    true
}

/// True only for loopback, RFC 1918 LAN, link-local, or IPv6 ULA clients.
pub fn is_local_lan_client(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_loopback()
                || a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 169 && b == 254)
        }
        IpAddr::V6(v6) => {
            if let Some(m) = v6.to_ipv4_mapped() {
                return is_local_lan_client(IpAddr::V4(m));
            }
            let s = v6.segments();
            v6.is_loopback() || (s[0] & 0xFE00) == 0xFC00 || (s[0] & 0xFFC0) == 0xFE80
        }
    }
}

pub fn is_virtual_iface_name(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    for p in [
        "lo", "docker", "veth", "virbr", "br-", "cni", "flannel", "calico",
        "tun", "tap", "wg", "tailscale", "zt", "nordlynx", "proton", "warp",
        "podman", "vboxnet", "vmnet", "lxc",
    ] {
        if low == p || low.starts_with(p) {
            return true;
        }
    }
    false
}

/// Resolves host:port and dials strictly public routable IPs (IPv4 first).
pub fn dial_public(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let clean = host.trim().trim_end_matches('.');
    let addrs: Vec<SocketAddr> = if let Ok(ip) = clean.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        (clean, port)
            .to_socket_addrs()
            .map_err(|e| format!("resolve {clean}: {e}"))?
            .collect()
    };
    if addrs.is_empty() {
        return Err(format!("no addresses resolved for {clean}"));
    }
    for sa in &addrs {
        if !is_public_ssrf_target(sa.ip()) {
            return Err(format!("blocked non-public target {} ({})", clean, sa.ip()));
        }
    }
    let deadline = std::time::Instant::now() + timeout;
    let mut last_err = String::new();
    for want_v4 in [true, false] {
        for sa in &addrs {
            if sa.is_ipv4() != want_v4 {
                continue;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return Err(format!("dial {clean}:{port} timed out: {last_err}"));
            }
            match TcpStream::connect_timeout(sa, deadline - now) {
                Ok(s) => return Ok(s),
                Err(e) => last_err = e.to_string(),
            }
        }
    }
    Err(format!("dial {clean}:{port} failed: {last_err}"))
}

/// Best-effort detection of this Linux host's physical private LAN IPv4 (prefers 192.168.x.x)
/// using a non-transmitting UDP connect probe.
pub fn detect_lan_ipv4() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:53").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    if is_local_lan_client(ip) && !ip.is_loopback() && ip.is_ipv4() {
        return Some(ip.to_string());
    }
    None
}
