use crate::config::is_non_loopback_listen;
use crate::dnsfilter::{Action, DnsFilter};
use crate::https_client::HttpsClient;
use crate::netguard::is_local_lan_client;
use std::collections::HashMap;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const DNS_HEADER_LEN: usize = 12;
const MAX_DNS_PACKET: usize = 4096;
const MAX_CACHE_ENTRIES: usize = 4096;
const FALLBACK_UDP_IPS: &[&str] = &["8.8.8.8:53", "8.8.4.4:53", "1.1.1.1:53"];

pub struct DnsStats {
    pub queries: u64,
    pub blocked: u64,
    pub cache_hits: u64,
    pub active: bool,
}

struct CacheEntry {
    wire: Vec<u8>,
    stored_at: Instant,
    expires_at: Instant,
}

pub struct DnsProxy {
    filter: Arc<DnsFilter>,
    upstreams: Vec<String>,
    allow_lan_only: bool,
    https: Option<Arc<HttpsClient>>,
    cache: Mutex<HashMap<String, CacheEntry>>,
    cooldown: Mutex<HashMap<String, Instant>>,
    queries: AtomicU64,
    blocked: AtomicU64,
    cache_hits: AtomicU64,
    active: AtomicBool,
    pub paused: AtomicBool,
}

impl DnsProxy {
    pub fn new(
        filter: Arc<DnsFilter>,
        upstreams: Vec<String>,
        listen_addr: &str,
        extra_listen: &str,
        mut allow_lan_only: bool,
    ) -> Self {
        if is_non_loopback_listen(listen_addr) || is_non_loopback_listen(extra_listen) {
            allow_lan_only = true;
        }
        let https = HttpsClient::new(Duration::from_secs(3)).ok().map(Arc::new);
        Self {
            filter,
            upstreams,
            allow_lan_only,
            https,
            cache: Mutex::new(HashMap::new()),
            cooldown: Mutex::new(HashMap::new()),
            queries: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            active: AtomicBool::new(false),
            paused: AtomicBool::new(false),
        }
    }

    pub fn stats(&self) -> DnsStats {
        DnsStats {
            queries: self.queries.load(Ordering::Relaxed),
            blocked: self.blocked.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            active: self.active.load(Ordering::Relaxed),
        }
    }

    pub fn clear_cache(&self) {
        self.cache.lock().unwrap().clear();
    }

    pub fn serve_udp(self: Arc<Self>, bind_addr: &str, stop: Arc<AtomicBool>) -> Result<(), String> {
        let sock = UdpSocket::bind(bind_addr).map_err(|e| format!("bind DNS UDP {bind_addr}: {e}"))?;
        let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
        self.active.store(true, Ordering::Relaxed);
        let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut buf = [0u8; MAX_DNS_PACKET];
        while !stop.load(Ordering::Relaxed) {
            let (n, src) = match sock.recv_from(&mut buf) {
                Ok(pair) => pair,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
                Err(_) => break,
            };
            if self.allow_lan_only && !is_local_lan_client(src.ip()) {
                continue;
            }
            if in_flight.load(Ordering::Relaxed) >= 64 {
                continue;
            }
            let req = buf[..n].to_vec();
            let me = self.clone();
            let sock_c = match sock.try_clone() {
                Ok(s) => s,
                Err(_) => continue,
            };
            let inf = in_flight.clone();
            inf.fetch_add(1, Ordering::Relaxed);
            thread::spawn(move || {
                if let Some(resp) = me.process_query(&req) {
                    let _ = sock_c.send_to(&resp, src);
                }
                inf.fetch_sub(1, Ordering::Relaxed);
            });
        }
        self.active.store(false, Ordering::Relaxed);
        Ok(())
    }

    pub fn process_query(&self, req: &[u8]) -> Option<Vec<u8>> {
        if req.len() < DNS_HEADER_LEN {
            return None;
        }
        // Drop incoming DNS responses (QR=1).
        if (req[2] & 0x80) != 0 {
            return None;
        }
        self.queries.fetch_add(1, Ordering::Relaxed);
        let (domain, q_end) = match parse_question(req) {
            Ok(v) => v,
            Err(_) => return Some(build_error_resp(req, DNS_HEADER_LEN, 1)),
        };
        let action = if self.paused.load(Ordering::Relaxed) {
            Action::Forward
        } else {
            self.filter.check(&domain)
        };
        match action {
            Action::BlockCanary | Action::BlockList => {
                self.blocked.fetch_add(1, Ordering::Relaxed);
                return Some(build_nxdomain(req, q_end));
            }
            Action::BypassLan | Action::Forward => {}
        }

        let qd = u16::from_be_bytes([req[4], req[5]]);
        let qtype = if q_end >= DNS_HEADER_LEN + 4 { u16::from_be_bytes([req[q_end - 4], req[q_end - 3]]) } else { 0 };
        let qclass = if q_end >= DNS_HEADER_LEN + 4 { u16::from_be_bytes([req[q_end - 2], req[q_end - 1]]) } else { 0 };
        // Exclude CD=1 (Checking Disabled) from cache so unvalidated answers never poison validating callers.
        let cacheable = qd == 1 && qtype != 0 && qclass == 1 && (req[3] & 0x10) == 0;
        let cache_key = format!("{}|{qtype}", domain.to_ascii_lowercase());
        if cacheable {
            if let Some(hit) = self.cache_get(&cache_key, req, &domain, qtype, qclass) {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some(hit);
            }
        }
        let resp = self.forward_fail_open(req, &domain, qtype, qclass)?;
        if cacheable && resp.len() >= DNS_HEADER_LEN && (resp[2] & 0x80) != 0 && (resp[2] & 0x02) == 0 && (resp[3] & 0x10) == 0 && (resp[3] & 0x0F) == 0 {
            if let Some(ttl_sec) = parse_min_answer_ttl(&resp) {
                if ttl_sec > 0 {
                    self.cache_put(cache_key, &resp, ttl_sec.min(3600));
                }
            }
        }
        Some(resp)
    }

    fn cache_get(&self, key: &str, req: &[u8], domain: &str, qtype: u16, qclass: u16) -> Option<Vec<u8>> {
        let now = Instant::now();
        let mut g = self.cache.lock().unwrap();
        let ent = g.get(key)?;
        if now >= ent.expires_at {
            g.remove(key);
            return None;
        }
        if !matches_echoed_question(&ent.wire, domain, qtype, qclass) {
            return None;
        }
        let mut out = ent.wire.clone();
        let elapsed = now.saturating_duration_since(ent.stored_at).as_secs() as u32;
        if elapsed > 0 && !decrement_ttls(&mut out, elapsed) {
            return None;
        }
        out[0] = req[0];
        out[1] = req[1];
        out[2] = (out[2] & !0x01) | (req[2] & 0x01);
        out[3] &= !0x10;
        Some(out)
    }

    fn cache_put(&self, key: String, resp: &[u8], ttl_sec: u32) {
        let now = Instant::now();
        let mut g = self.cache.lock().unwrap();
        if !g.contains_key(&key) && g.len() >= MAX_CACHE_ENTRIES {
            g.retain(|_, v| now < v.expires_at);
            if g.len() >= MAX_CACHE_ENTRIES {
                if let Some(k) = g.keys().next().cloned() {
                    g.remove(&k);
                }
            }
        }
        g.insert(
            key,
            CacheEntry {
                wire: resp.to_vec(),
                stored_at: now,
                expires_at: now + Duration::from_secs(ttl_sec as u64),
            },
        );
    }

    fn forward_fail_open(&self, req: &[u8], domain: &str, qtype: u16, qclass: u16) -> Option<Vec<u8>> {
        let qd = u16::from_be_bytes([req[4], req[5]]);
        let now = Instant::now();
        let mut ready = Vec::new();
        let mut cooling = Vec::new();
        {
            let cd = self.cooldown.lock().unwrap();
            for u in &self.upstreams {
                if cd.get(u).map(|&t| now < t).unwrap_or(false) {
                    cooling.push(u.clone());
                } else {
                    ready.push(u.clone());
                }
            }
        }
        ready.extend(cooling);
        for up in &ready {
            let res = if up.starts_with("https://") {
                self.https.as_ref().ok_or_else(|| "no TLS client".to_string()).and_then(|c| {
                    let r = c.post_bytes(up, "application/dns-message", "application/dns-message", req, MAX_DNS_PACKET)?;
                    if r.status != 200 {
                        return Err(format!("DoH HTTP {}", r.status));
                    }
                    Ok(r.body)
                })
            } else {
                exchange_udp(up, req, Duration::from_millis(1800))
            };
            match res {
                Ok(resp) if valid_reply(req, &resp) && (qd != 1 || matches_echoed_question(&resp, domain, qtype, qclass)) => {
                    self.cooldown.lock().unwrap().remove(up);
                    return Some(resp);
                }
                _ => {
                    self.cooldown.lock().unwrap().insert(up.clone(), Instant::now() + Duration::from_secs(10));
                }
            }
        }
        for ip in FALLBACK_UDP_IPS {
            if let Ok(resp) = exchange_udp(ip, req, Duration::from_millis(1200)) {
                if valid_reply(req, &resp) && (qd != 1 || matches_echoed_question(&resp, domain, qtype, qclass)) {
                    return Some(resp);
                }
            }
        }
        Some(build_error_resp(req, DNS_HEADER_LEN, 2)) // SERVFAIL
    }
}

fn exchange_udp(addr: &str, req: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let target: std::net::SocketAddr = addr.parse().map_err(|e| format!("bad DNS addr {addr}: {e}"))?;
    let bind_ip = if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let sock = UdpSocket::bind(bind_ip).map_err(|e| e.to_string())?;
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    sock.connect(target).map_err(|e| e.to_string())?;
    sock.send(req).map_err(|e| e.to_string())?;
    let mut buf = [0u8; MAX_DNS_PACKET];
    let n = sock.recv(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf[..n].to_vec())
}

fn valid_reply(req: &[u8], resp: &[u8]) -> bool {
    resp.len() >= DNS_HEADER_LEN && resp[0] == req[0] && resp[1] == req[1] && (resp[2] & 0x80) != 0
}

pub fn parse_question(buf: &[u8]) -> Result<(String, usize), ()> {
    if buf.len() < DNS_HEADER_LEN || u16::from_be_bytes([buf[4], buf[5]]) < 1 {
        return Err(());
    }
    let mut labels = Vec::new();
    let mut off = DNS_HEADER_LEN;
    let mut end_off = None;
    let mut jumped = false;
    let mut jumps = 0;
    while off < buf.len() && jumps < 32 {
        let len = buf[off] as usize;
        if len == 0 {
            if !jumped {
                end_off = Some(off + 1);
            }
            let e = end_off.ok_or(())?;
            if e + 4 > buf.len() {
                return Err(());
            }
            return Ok((labels.join("."), e + 4));
        }
        if (len & 0xC0) == 0xC0 {
            if off + 1 >= buf.len() {
                return Err(());
            }
            if !jumped {
                end_off = Some(off + 2);
                jumped = true;
            }
            let ptr = ((len & 0x3F) << 8) | (buf[off + 1] as usize);
            if ptr < DNS_HEADER_LEN || ptr >= buf.len() {
                return Err(());
            }
            off = ptr;
            jumps += 1;
            continue;
        }
        if (len & 0xC0) != 0 || off + 1 + len > buf.len() {
            return Err(());
        }
        let s = std::str::from_utf8(&buf[off + 1..off + 1 + len]).map_err(|_| ())?;
        labels.push(s.to_ascii_lowercase());
        off += 1 + len;
    }
    Err(())
}

fn skip_name(buf: &[u8], mut off: usize) -> Result<usize, ()> {
    let mut steps = 0;
    while off < buf.len() && steps < 128 {
        let l = buf[off] as usize;
        if l == 0 {
            return Ok(off + 1);
        }
        if (l & 0xC0) == 0xC0 {
            return if off + 1 < buf.len() { Ok(off + 2) } else { Err(()) };
        }
        if (l & 0xC0) != 0 || off + 1 + l > buf.len() {
            return Err(());
        }
        off += 1 + l;
        steps += 1;
    }
    Err(())
}

fn matches_echoed_question(resp: &[u8], want_dom: &str, want_type: u16, want_class: u16) -> bool {
    if resp.len() < DNS_HEADER_LEN || u16::from_be_bytes([resp[4], resp[5]]) != 1 {
        return false;
    }
    let Ok((got, next)) = parse_question(resp) else { return false };
    if !got.trim_end_matches('.').eq_ignore_ascii_case(want_dom.trim_end_matches('.')) {
        return false;
    }
    u16::from_be_bytes([resp[next - 4], resp[next - 3]]) == want_type
        && u16::from_be_bytes([resp[next - 2], resp[next - 1]]) == want_class
}

pub fn parse_min_answer_ttl(resp: &[u8]) -> Option<u32> {
    if resp.len() < DNS_HEADER_LEN {
        return None;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    if an == 0 {
        return None;
    }
    let mut off = DNS_HEADER_LEN;
    for _ in 0..qd {
        off = skip_name(resp, off).ok()? + 4;
        if off > resp.len() { return None; }
    }
    let mut min_ttl = u32::MAX;
    for _ in 0..an {
        let next = skip_name(resp, off).ok()?;
        if next + 10 > resp.len() { return None; }
        let ttl = u32::from_be_bytes([resp[next + 4], resp[next + 5], resp[next + 6], resp[next + 7]]);
        // RFC 2181: MSB-set TTL is treated as 0.
        if (ttl & 0x8000_0000) != 0 || ttl == 0 {
            return None;
        }
        let rdlen = u16::from_be_bytes([resp[next + 8], resp[next + 9]]) as usize;
        off = next + 10 + rdlen;
        if off > resp.len() { return None; }
        min_ttl = min_ttl.min(ttl);
    }
    if min_ttl == u32::MAX { None } else { Some(min_ttl) }
}

fn decrement_ttls(msg: &mut [u8], elapsed: u32) -> bool {
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let ns = u16::from_be_bytes([msg[8], msg[9]]) as usize;
    let ar = u16::from_be_bytes([msg[10], msg[11]]) as usize;
    let mut off = DNS_HEADER_LEN;
    for _ in 0..qd {
        let Ok(n) = skip_name(msg, off) else { return false };
        if n + 4 > msg.len() { return false; }
        off = n + 4;
    }
    for _ in 0..(an + ns + ar) {
        let Ok(n) = skip_name(msg, off) else { return false };
        if n + 10 > msg.len() { return false; }
        let rtype = u16::from_be_bytes([msg[n], msg[n + 1]]);
        let rdlen = u16::from_be_bytes([msg[n + 8], msg[n + 9]]) as usize;
        if n + 10 + rdlen > msg.len() { return false; }
        if rtype != 41 {
            let ttl = u32::from_be_bytes([msg[n + 4], msg[n + 5], msg[n + 6], msg[n + 7]]);
            let next_ttl = if (ttl & 0x8000_0000) != 0 || ttl <= elapsed { 0 } else { ttl - elapsed };
            msg[n + 4..n + 8].copy_from_slice(&next_ttl.to_be_bytes());
        }
        off = n + 10 + rdlen;
    }
    true
}

pub fn build_nxdomain(req: &[u8], q_end: usize) -> Vec<u8> {
    let safe_end = q_end.min(req.len()).max(DNS_HEADER_LEN.min(req.len()));
    let can_soa = safe_end > DNS_HEADER_LEN;
    let mut out = vec![0u8; safe_end + if can_soa { 33 } else { 0 }];
    out[..safe_end].copy_from_slice(&req[..safe_end]);
    out[2] = 0x80 | (req[2] & 0x01);
    out[3] = 0x83;
    if can_soa {
        out[4] = 0; out[5] = 1;
        out[6..12].fill(0);
        out[9] = 1; // NSCOUNT=1 (RFC 2308 negative-cache SOA TTL=300s)
        let mut o = safe_end;
        out[o] = 0; o += 1;
        out[o..o + 2].copy_from_slice(&6u16.to_be_bytes()); o += 2;
        out[o..o + 2].copy_from_slice(&1u16.to_be_bytes()); o += 2;
        out[o..o + 4].copy_from_slice(&300u32.to_be_bytes()); o += 4;
        out[o..o + 2].copy_from_slice(&22u16.to_be_bytes()); o += 2;
        out[o] = 0; o += 1; out[o] = 0; o += 1;
        for v in [1u32, 300, 300, 300, 300] {
            out[o..o + 4].copy_from_slice(&v.to_be_bytes()); o += 4;
        }
    }
    out
}

fn build_error_resp(req: &[u8], q_end: usize, rcode: u8) -> Vec<u8> {
    let safe_end = q_end.min(req.len()).max(DNS_HEADER_LEN.min(req.len()));
    let mut out = vec![0u8; safe_end];
    out[..safe_end].copy_from_slice(&req[..safe_end]);
    if out.len() >= DNS_HEADER_LEN {
        out[2] = 0x80 | (req[2] & 0x01);
        out[3] = 0x80 | (rcode & 0x0F);
        out[4..12].fill(0);
    }
    out
}
