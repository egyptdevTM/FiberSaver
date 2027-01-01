use crate::netguard::dial_public;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const VIDEO_BASELINE_MBPS: f64 = 12.0;

pub const VIDEO_SUFFIXES: &[&str] = &[
    "googlevideo.com", "nflxvideo.net", "ttvnw.net", "jtvnw.net", "twitchcdn.net",
    "aiv-cdn.net", "aiv-delivery.net", "dssott.com", "dmcdn.net", "vimeocdn.com",
    "live-video.net", "sndcdn.com", "jwpcdn.com", "jwpsrv.com", "brightcove.net",
];

pub const SOCIAL_SUFFIXES: &[&str] = &[
    "tiktokcdn.com", "tiktokcdn-us.com", "tiktokcdn-eu.com", "tiktokv.com",
    "tiktokv.us", "muscdn.com", "byteoversea.com", "ibytedtos.com",
    "video.twimg.com", "v.redd.it",
];

pub const BULK_SUFFIXES: &[&str] = &[
    "steamcontent.com", "cdn.cloudflare.steamstatic.com", "cdn.akamai.steamstatic.com",
    "download.epicgames.com", "epicgames-download1.akamaized.net",
    "blzddist1-a.akamaihd.net", "gvt1.com", "dl.google.com",
    "dl.delivery.mp.microsoft.com", "tlu.dl.delivery.mp.microsoft.com",
    "download.windowsupdate.com", "au.download.windowsupdate.com",
    "assets1.xboxlive.com", "assets2.xboxlive.com", "xvcf1.xboxlive.com",
    "dl.playstation.net", "gst.prod.dl.playstation.net", "gs2.ww.prod.dl.playstation.net",
    "updates.cdn-apple.com", "swcdn.apple.com", "appldnld.apple.com",
];

pub struct PacStats {
    pub paced_bytes: u64,
    pub bulk_paced_bytes: u64,
    pub saved_est_bytes: u64,
    pub active_tunnels: u64,
    pub active: bool,
    pub cap_mbps: f64,
    pub bulk_cap_mbps: f64,
}

pub struct PacServer {
    listen_addr: String,
    video_suffixes: Mutex<Vec<String>>,
    cap_mbps_bits: AtomicU64,
    bulk_cap_mbps_bits: AtomicU64,
    video_clock: Mutex<Instant>,
    bulk_clock: Mutex<Instant>,
    paced_bytes: AtomicU64,
    bulk_paced_bytes: AtomicU64,
    saved_est_bytes: AtomicU64,
    active_tunnels: AtomicU64,
    active: AtomicBool,
}

impl PacServer {
    pub fn new(listen_addr: String, cap_mbps: f64, bulk_mbps: f64, social: bool, custom: Vec<String>) -> Self {
        let mut sufs: Vec<String> = VIDEO_SUFFIXES.iter().map(|s| (*s).to_string()).collect();
        if social {
            sufs.extend(SOCIAL_SUFFIXES.iter().map(|s| (*s).to_string()));
        }
        sufs.extend(custom.into_iter().map(|s| s.trim().trim_matches('.').to_ascii_lowercase()));
        sufs.sort();
        sufs.dedup();
        Self {
            listen_addr,
            video_suffixes: Mutex::new(sufs),
            cap_mbps_bits: AtomicU64::new(cap_mbps.to_bits()),
            bulk_cap_mbps_bits: AtomicU64::new(bulk_mbps.to_bits()),
            video_clock: Mutex::new(Instant::now()),
            bulk_clock: Mutex::new(Instant::now()),
            paced_bytes: AtomicU64::new(0),
            bulk_paced_bytes: AtomicU64::new(0),
            saved_est_bytes: AtomicU64::new(0),
            active_tunnels: AtomicU64::new(0),
            active: AtomicBool::new(false),
        }
    }

    pub fn set_cap_mbps(&self, v: f64) {
        if v.is_finite() && v > 0.0 {
            self.cap_mbps_bits.store(v.to_bits(), Ordering::Relaxed);
        }
    }

    pub fn set_bulk_cap_mbps(&self, v: f64) {
        if v.is_finite() && v > 0.0 {
            self.bulk_cap_mbps_bits.store(v.to_bits(), Ordering::Relaxed);
        }
    }

    pub fn cap_mbps(&self) -> f64 { f64::from_bits(self.cap_mbps_bits.load(Ordering::Relaxed)) }
    pub fn bulk_cap_mbps(&self) -> f64 { f64::from_bits(self.bulk_cap_mbps_bits.load(Ordering::Relaxed)) }

    pub fn stats(&self) -> PacStats {
        PacStats {
            paced_bytes: self.paced_bytes.load(Ordering::Relaxed),
            bulk_paced_bytes: self.bulk_paced_bytes.load(Ordering::Relaxed),
            saved_est_bytes: self.saved_est_bytes.load(Ordering::Relaxed),
            active_tunnels: self.active_tunnels.load(Ordering::Relaxed),
            active: self.active.load(Ordering::Relaxed),
            cap_mbps: self.cap_mbps(),
            bulk_cap_mbps: self.bulk_cap_mbps(),
        }
    }

    pub fn pac_script(&self, proxy_hostport: &str) -> String {
        let mut all = self.video_suffixes.lock().unwrap().clone();
        all.extend(BULK_SUFFIXES.iter().map(|s| (*s).to_string()));
        let cond = all
            .iter()
            .map(|s| format!("dnsDomainIs(h, '.{s}') || h === '{s}'"))
            .collect::<Vec<_>>()
            .join(" || ");
        format!(
            "function FindProxyForURL(url, host) {{\n  var h = host.toLowerCase().replace(/\\.+$/, '');\n  if (url.substring(0, 8).toLowerCase() !== 'https://') return 'DIRECT';\n  if ({cond}) return 'PROXY {proxy_hostport}; DIRECT';\n  return 'DIRECT';\n}}\n"
        )
    }

    fn is_video_host(&self, host: &str) -> bool {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let g = self.video_suffixes.lock().unwrap();
        g.iter().any(|s| h == *s || h.ends_with(&format!(".{s}")))
    }

    fn is_bulk_host(&self, host: &str) -> bool {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        BULK_SUFFIXES.iter().any(|s| h == *s || h.ends_with(&format!(".{s}")))
    }

    pub fn serve(self: Arc<Self>, stop: Arc<AtomicBool>) -> Result<(), String> {
        let listener = TcpListener::bind(&self.listen_addr)
            .map_err(|e| format!("bind PAC {}: {e}", self.listen_addr))?;
        let actual_addr = listener.local_addr().map(|a| a.to_string()).unwrap_or_else(|_| self.listen_addr.clone());
        let _ = listener.set_nonblocking(true);
        let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        self.active.store(true, Ordering::Relaxed);
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    if in_flight.load(Ordering::Relaxed) >= 64 {
                        let _ = stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        continue;
                    }
                    let me = self.clone();
                    let addr_c = actual_addr.clone();
                    let stop_c = stop.clone();
                    let inf = in_flight.clone();
                    inf.fetch_add(1, Ordering::Relaxed);
                    thread::spawn(move || {
                        me.handle_client(stream, &addr_c, stop_c);
                        inf.fetch_sub(1, Ordering::Relaxed);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(_) => break,
            }
        }
        self.active.store(false, Ordering::Relaxed);
        Ok(())
    }

    fn handle_client(&self, mut client: TcpStream, proxy_hp: &str, stop: Arc<AtomicBool>) {
        let _ = client.set_nonblocking(false);
        let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = client.set_write_timeout(Some(Duration::from_secs(15)));
        let mut reader = BufReader::new(match client.try_clone() { Ok(c) => c, Err(_) => return });
        let mut req_line = String::new();
        if reader.by_ref().take(8192).read_line(&mut req_line).unwrap_or(0) == 0 || req_line.len() >= 8192 {
            return;
        }
        let mut hdr_count = 0usize;
        let mut hdr_bytes = req_line.len();
        loop {
            let mut h = String::new();
            match reader.by_ref().take(8192).read_line(&mut h) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    hdr_bytes += n;
                    hdr_count += 1;
                    if hdr_count > 64 || hdr_bytes > 16384 || n >= 8192 {
                        return;
                    }
                    if h == "\r\n" || h == "\n" {
                        break;
                    }
                }
            }
        }
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_ascii_uppercase();
        let target = parts.next().unwrap_or("");
        let path = target.split('?').next().unwrap_or(target);

        if method == "GET" && (path == "/proxy.pac" || path == "/pac") {
            let body = self.pac_script(proxy_hp);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = client.write_all(hdr.as_bytes());
            let _ = client.write_all(body.as_bytes());
            return;
        }
        if method != "CONNECT" {
            let _ = client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            return;
        }
        let Some((host_raw, port_str)) = target.rsplit_once(':') else {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            return;
        };
        let host = host_raw.trim_matches(|c| c == '[' || c == ']').trim_end_matches('.').to_ascii_lowercase();
        let Ok(dst_port) = port_str.parse::<u16>() else {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            return;
        };
        if dst_port != 443 && dst_port != 80 {
            let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            return;
        }
        let is_bulk = self.is_bulk_host(&host);
        if !self.is_video_host(&host) && !is_bulk {
            let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            return;
        }
        let mut upstream = match dial_public(&host, dst_port, Duration::from_secs(8)) {
            Ok(s) => s,
            Err(_) => {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                return;
            }
        };
        let _ = client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
        let _ = client.flush();
        let _ = client.set_read_timeout(Some(Duration::from_secs(180)));
        let _ = upstream.set_read_timeout(Some(Duration::from_secs(180)));

        self.active_tunnels.fetch_add(1, Ordering::Relaxed);
        let mut up_write = match upstream.try_clone() { Ok(u) => u, Err(_) => { self.active_tunnels.fetch_sub(1, Ordering::Relaxed); return; } };
        let stop_up = stop.clone();
        let up_handle = thread::spawn(move || {
            let mut buf = [0u8; 8192];
            while !stop_up.load(Ordering::Relaxed) {
                match reader.read(&mut buf) {
                    Ok(0) => {
                        let _ = up_write.shutdown(Shutdown::Write);
                        break;
                    }
                    Ok(n) => {
                        if up_write.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        let mut buf = [0u8; 8192];
        while !stop.load(Ordering::Relaxed) {
            match upstream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let wait = self.reserve_wait(n, is_bulk);
                    if !wait.is_zero() {
                        thread::sleep(wait);
                    }
                    if client.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    if is_bulk {
                        self.bulk_paced_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    } else {
                        let cap = self.cap_mbps();
                        if cap < VIDEO_BASELINE_MBPS {
                            self.paced_bytes.fetch_add(n as u64, Ordering::Relaxed);
                            let ratio = ((VIDEO_BASELINE_MBPS / cap) - 1.0).max(0.0);
                            let saved = (n as f64 * ratio) as u64;
                            self.saved_est_bytes.fetch_add(saved, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
        let _ = client.shutdown(Shutdown::Both);
        let _ = upstream.shutdown(Shutdown::Both);
        let _ = up_handle.join();
        self.active_tunnels.fetch_sub(1, Ordering::Relaxed);
    }

    fn reserve_wait(&self, bytes: usize, is_bulk: bool) -> Duration {
        let mbps = if is_bulk { self.bulk_cap_mbps() } else { self.cap_mbps() };
        let bps = (mbps * 1_000_000.0) / 8.0;
        if !bps.is_finite() || bps <= 0.0 {
            return Duration::ZERO;
        }
        let max_debt = Duration::from_secs(2);
        let dur_s = (bytes as f64 / bps).min(max_debt.as_secs_f64());
        let dur = Duration::from_secs_f64(dur_s);
        let now = Instant::now();
        let mut clk = if is_bulk { self.bulk_clock.lock().unwrap() } else { self.video_clock.lock().unwrap() };
        if *clk < now {
            *clk = now;
        }
        let wait = (*clk - now).min(max_debt);
        *clk = (now + wait) + dur;
        wait
    }
}
