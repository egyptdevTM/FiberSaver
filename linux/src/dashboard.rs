use crate::budget;
use crate::config::Config;
use crate::dnsfilter::DnsFilter;
use crate::dnsproxy::DnsProxy;
use crate::familyguard;
use crate::hourly::HourlyStatus;
use crate::ledger::{monthly_cycle, now_unix, threshold_label};
use crate::netguard::detect_lan_ipv4;
use crate::pacproxy::PacServer;
use serde::Serialize;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

pub struct SharedState {
    pub cfg_path: PathBuf,
    pub cfg: Mutex<Config>,
    pub used_bytes: Mutex<i64>,
    pub hourly: Mutex<HourlyStatus>,
    pub family_snaps: Mutex<Vec<familyguard::Snapshot>>,
    pub dns: Arc<DnsProxy>,
    pub filter: Arc<DnsFilter>,
    pub pac: Arc<PacServer>,
    pub token: String,
}

#[derive(Serialize)]
struct StatusJson {
    version: &'static str,
    used_bytes: i64,
    cap_bytes: i64,
    percent_used: f64,
    threshold: &'static str,
    cycle_start: String,
    renewal_day: u32,
    active_profile: String,
    pause_for_games: bool,
    auto_quality: bool,
    social_video: bool,
    study_mode: bool,
    lan_dns_enabled: bool,
    dns_active: bool,
    dns_queries: u64,
    dns_blocked: u64,
    dns_cache_hits: u64,
    dns_saved_est_bytes: u64,
    pac_active: bool,
    video_paced_bytes: u64,
    bulk_paced_bytes: u64,
    video_saved_est_bytes: u64,
    total_saved_est_bytes: u64,
    video_cap_mbps: f64,
    bulk_cap_mbps: f64,
    active_video_tunnels: u64,
    daily_allowance_bytes: i64,
    days_left: i32,
    budget_level: &'static str,
    hourly_burn_gb: f64,
    hourly_brake_active: bool,
    family_guard: familyguard::Report,
}

pub fn generate_token() -> Result<String, String> {
    let mut b = [0u8; 32];
    let mut f = fs::File::open("/dev/urandom").map_err(|e| format!("open urandom: {e}"))?;
    f.read_exact(&mut b).map_err(|e| format!("read urandom: {e}"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

pub fn serve_dashboard(state: Arc<SharedState>, addr: &str, stop: Arc<AtomicBool>) -> Result<(), String> {
    let listener = TcpListener::bind(addr).map_err(|e| format!("bind dashboard {addr}: {e}"))?;
    let expected_host = listener.local_addr().map(|a| a.to_string()).unwrap_or_else(|_| addr.to_string());
    let _ = listener.set_nonblocking(true);
    println!("Dashboard: http://{expected_host}/?t={}", state.token);
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let st = state.clone();
                let eh = expected_host.clone();
                thread::spawn(move || handle_http(stream, st, &eh));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(25)),
            Err(_) => break,
        }
    }
    Ok(())
}

fn handle_http(mut stream: TcpStream, state: Arc<SharedState>, expected_host: &str) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(match stream.try_clone() { Ok(c) => c, Err(_) => return });
    let mut req_line = String::new();
    if reader.by_ref().take(4096).read_line(&mut req_line).unwrap_or(0) == 0 || req_line.len() >= 4096 { return; }
    let mut host = String::new();
    let mut origin = String::new();
    let mut cookie = String::new();
    let mut content_len = 0usize;
    let mut count = 0usize;
    loop {
        let mut h = String::new();
        match reader.by_ref().take(4096).read_line(&mut h) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                count += 1;
                if count > 64 || n >= 4096 { return; }
                if h == "\r\n" || h == "\n" { break; }
                if let Some((k, v)) = h.split_once(':') {
                    let kl = k.trim().to_ascii_lowercase();
                    let val = v.trim().to_string();
                    match kl.as_str() {
                        "host" => host = val,
                        "origin" => origin = val,
                        "cookie" => cookie = val,
                        "content-length" => {
                            let parsed = val.parse::<usize>().unwrap_or(usize::MAX);
                            if parsed > 2048 {
                                send_resp(&mut stream, "413 Payload Too Large", "text/plain", b"body too large", None);
                                return;
                            }
                            content_len = parsed;
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    if host != expected_host {
        send_resp(&mut stream, "403 Forbidden", "text/plain", b"forbidden", None);
        return;
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_target, ""),
    };
    let mut query_token = "";
    for kv in query.split('&') {
        if let Some(v) = kv.strip_prefix("t=") {
            query_token = v;
        }
    }
    let has_cookie = cookie
        .split(';')
        .any(|c| c.trim() == format!("fs_tok={}", state.token));

    if method == "GET" && path == "/" && const_eq(query_token, &state.token) {
        let set_ck = format!("fs_tok={}; HttpOnly; SameSite=Strict; Path=/", state.token);
        let hdr = format!(
            "HTTP/1.1 303 See Other\r\nLocation: /\r\nSet-Cookie: {set_ck}\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let _ = stream.write_all(hdr.as_bytes());
        return;
    }
    if !has_cookie {
        send_resp(&mut stream, "401 Unauthorized", "text/plain", b"open URL with ?t=<token>", None);
        return;
    }
    if method == "POST" && !origin.is_empty() && origin != format!("http://{expected_host}") {
        send_resp(&mut stream, "403 Forbidden", "text/plain", b"bad origin", None);
        return;
    }
    match (method, path) {
        ("GET", "/") => send_resp(&mut stream, "200 OK", "text/html; charset=utf-8", DASHBOARD_HTML.as_bytes(), None),
        ("GET", "/api/status") => {
            let body = serde_json::to_vec(&build_status(&state)).unwrap_or_default();
            send_resp(&mut stream, "200 OK", "application/json", &body, None);
        }
        ("POST", "/api/action") => {
            let mut buf = vec![0u8; content_len];
            if content_len > 0 && reader.read_exact(&mut buf).is_err() {
                send_resp(&mut stream, "400 Bad Request", "application/json", br#"{"ok":false}"#, None);
                return;
            }
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(&buf) else {
                send_resp(&mut stream, "400 Bad Request", "application/json", br#"{"ok":false,"error":"bad json"}"#, None);
                return;
            };
            let res = apply_action(&state, &v);
            let body = match res {
                Ok(()) => serde_json::json!({"ok": true, "status": build_status(&state)}).to_string(),
                Err(e) => serde_json::json!({"ok": false, "error": e}).to_string(),
            };
            send_resp(&mut stream, "200 OK", "application/json", body.as_bytes(), None);
        }
        _ => send_resp(&mut stream, "404 Not Found", "text/plain", b"not found", None),
    }
}

fn apply_action(state: &SharedState, v: &serde_json::Value) -> Result<(), String> {
    let cmd = v.get("cmd").and_then(|x| x.as_str()).unwrap_or("");
    let mut cfg = state.cfg.lock().unwrap();
    match cmd {
        "pause_games" => {
            let on = v.get("value").and_then(|x| x.as_bool()).ok_or("missing boolean value")?;
            cfg.pause_for_games = on;
            state.dns.paused.store(on, Ordering::Relaxed);
            state.pac.set_cap_mbps(if on { 100.0 } else { cfg.pac_cap_mbps });
            state.pac.set_bulk_cap_mbps(if on { 100.0 } else { cfg.bulk_cap_mbps });
        }
        "profile" => {
            let p = v.get("profile").and_then(|x| x.as_str()).ok_or("missing profile")?;
            cfg.apply_profile(p)?;
            if !cfg.pause_for_games {
                state.pac.set_cap_mbps(cfg.pac_cap_mbps);
                state.pac.set_bulk_cap_mbps(cfg.bulk_cap_mbps);
            }
            if cfg.study_mode {
                state.filter.set_extra_blocked(crate::dnsfilter::STUDY_MODE_DOMAINS);
            } else {
                state.filter.set_extra_blocked(&[]);
            }
        }
        "cap_gb" => {
            let c = v.get("cap_gb").and_then(|x| x.as_f64()).ok_or("missing cap_gb")?;
            if !c.is_finite() || !(0.1..=100_000.0).contains(&c) {
                return Err("cap_gb must be 0.1..100000".to_string());
            }
            cfg.cap_gb = c;
        }
        "isp_used_gb" => {
            let gb = v.get("isp_used_gb").and_then(|x| x.as_f64()).ok_or("missing isp_used_gb")?;
            if !gb.is_finite() || !(0.0..=100_000.0).contains(&gb) {
                return Err("isp_used_gb must be 0..100000".to_string());
            }
            let now = now_unix();
            let cyc = monthly_cycle(now, cfg.renewal_day).key;
            let dev = *state.used_bytes.lock().unwrap();
            let isp = (gb * 1_000_000_000.0) as i64;
            cfg.household_offset_bytes = isp - dev;
            cfg.household_offset_cycle = cyc.clone();
            let mut snaps = state.family_snaps.lock().unwrap();
            *snaps = familyguard::append_snapshot(
                snaps.clone(),
                familyguard::Snapshot { unix_sec: now, cycle_key: cyc, isp_bytes: isp, device_bytes: dev },
            );
        }
        other => return Err(format!("unknown cmd '{other}'")),
    }
    cfg.save(&state.cfg_path)
}

fn build_status(state: &SharedState) -> StatusJson {
    let cfg = state.cfg.lock().unwrap().clone();
    let dev_used = *state.used_bytes.lock().unwrap();
    let now = now_unix();
    let win = monthly_cycle(now, cfg.renewal_day);
    let active_off = if cfg.household_offset_cycle == win.key { cfg.household_offset_bytes } else { 0 };
    let eff_used = budget::effective_used(dev_used, active_off);
    let cap_bytes = cfg.cap_bytes();
    let plan = budget::evaluate(eff_used, cap_bytes, now, cfg.renewal_day);
    let ds = state.dns.stats();
    let ps = state.pac.stats();
    let dns_est = ds.blocked * 8192;
    let hr = state.hourly.lock().unwrap().clone();
    let snaps = state.family_snaps.lock().unwrap().clone();
    let mut fg = familyguard::evaluate(&snaps, &win.key, dev_used, active_off, plan.daily_allowance_bytes);
    fg.lan_dns_active = cfg.lan_dns_enabled && ds.active;
    if fg.lan_dns_active || !fg.alert_level.is_empty() || fg.strict_budget {
        fg.lan_ip = detect_lan_ipv4().unwrap_or_default();
    }
    StatusJson {
        version: env!("CARGO_PKG_VERSION"),
        used_bytes: eff_used,
        cap_bytes,
        percent_used: if cap_bytes > 0 { (eff_used as f64 / cap_bytes as f64) * 100.0 } else { 0.0 },
        threshold: threshold_label(eff_used, cap_bytes),
        cycle_start: win.key,
        renewal_day: cfg.renewal_day,
        active_profile: cfg.profile,
        pause_for_games: cfg.pause_for_games,
        auto_quality: cfg.auto_quality,
        social_video: cfg.social_video,
        study_mode: cfg.study_mode,
        lan_dns_enabled: cfg.lan_dns_enabled,
        dns_active: ds.active,
        dns_queries: ds.queries,
        dns_blocked: ds.blocked,
        dns_cache_hits: ds.cache_hits,
        dns_saved_est_bytes: dns_est,
        pac_active: ps.active,
        video_paced_bytes: ps.paced_bytes,
        bulk_paced_bytes: ps.bulk_paced_bytes,
        video_saved_est_bytes: ps.saved_est_bytes,
        total_saved_est_bytes: dns_est + ps.saved_est_bytes,
        video_cap_mbps: ps.cap_mbps,
        bulk_cap_mbps: ps.bulk_cap_mbps,
        active_video_tunnels: ps.active_tunnels,
        daily_allowance_bytes: plan.daily_allowance_bytes,
        days_left: plan.days_left,
        budget_level: plan.level,
        hourly_burn_gb: hr.burn_gb_per_hour,
        hourly_brake_active: hr.brake_active,
        family_guard: fg,
    }
}

fn send_resp(stream: &mut TcpStream, status: &str, ctype: &str, body: &[u8], _extra: Option<&str>) {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body);
}

fn const_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (&x, &y) in a.as_bytes().iter().zip(b.as_bytes()) { diff |= x ^ y; }
    diff == 0
}

const DASHBOARD_HTML: &str = r##"<!DOCTYPE html>
<html lang="en" dir="ltr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>FiberSaver Linux</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Cdefs%3E%3ClinearGradient id='g' x1='0' y1='0' x2='1' y2='1'%3E%3Cstop offset='0' stop-color='%2314B8A6'/%3E%3Cstop offset='1' stop-color='%23064E4A'/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect x='3' y='3' width='58' height='58' rx='14' fill='url(%23g)'/%3E%3Cg transform='translate(32 32) rotate(45)'%3E%3Crect x='-16' y='-16' width='32' height='32' rx='4' fill='none' stroke='%23FFFFFF' stroke-width='6'/%3E%3Crect x='-6' y='-6' width='12' height='12' rx='2' fill='%2399F6E4'/%3E%3C/g%3E%3C/svg%3E">
<style>
:root{--bg:#f4f7f7;--surface:#ffffff;--line:#d6e2e1;--text:#0f2121;--muted:#4b6362;--accent:#0f766e;--accent-soft:#e6f4f2;--warn:#b45309;--warn-soft:#fef3c7;--bad:#b91c1c;--bad-soft:#fee2e2;--ok:#047857;--ok-soft:#d1fae5;--shadow:0 2px 10px rgba(15,33,33,.06)}
@media(prefers-color-scheme:dark){:root{--bg:#0c1414;--surface:#131f1f;--line:#233737;--text:#e6f1f0;--muted:#93acab;--accent:#2dd4bf;--accent-soft:#102b2a;--warn:#fbbf24;--warn-soft:#2e2208;--bad:#f87171;--bad-soft:#311212;--ok:#34d399;--ok-soft:#0c2b21;--shadow:0 4px 16px rgba(0,0,0,.35)}}
*{box-sizing:border-box}
body{margin:0;background-color:var(--bg);background-image:radial-gradient(color-mix(in srgb,var(--accent) 11%,transparent) 1px,transparent 1px);background-size:22px 22px;color:var(--text);font:14px/1.5 system-ui,-apple-system,sans-serif}
@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
@keyframes prismPulse{0%,100%{transform:scale(1);opacity:1}50%{transform:scale(1.22);opacity:.72}}
@keyframes cardRise{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:translateY(0)}}
@keyframes barFlow{0%{transform:translateX(-100%)}100%{transform:translateX(220%)}}
@keyframes barFlowRtl{0%{transform:translateX(100%)}100%{transform:translateX(-220%)}}
@keyframes metricTick{0%{opacity:.65;transform:translateY(-1px)}100%{opacity:1;transform:translateY(0)}}
.wrap{max-width:900px;margin:0 auto;padding:20px 18px 40px}
header{display:flex;justify-content:space-between;align-items:center;margin-bottom:18px;gap:12px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:12px}
.logo{width:36px;height:36px;border-radius:10px;display:grid;place-items:center;flex-shrink:0;box-shadow:0 4px 12px rgba(15,118,110,.28)}
.logo svg{width:36px;height:36px;display:block}
.brand-title{display:flex;align-items:center;gap:8px}
h1{margin:0;font-size:20px;font-weight:700;letter-spacing:-.02em}
.sub{color:var(--muted);font-size:12px}
.status-dot{width:9px;height:9px;border-radius:99px;background:var(--accent);display:inline-block;flex-shrink:0;box-shadow:0 0 0 3px var(--accent-soft);transition:background-color .24s cubic-bezier(0.22, 1, 0.36, 1),box-shadow .24s cubic-bezier(0.22, 1, 0.36, 1)}
.status-dot.saving{background:var(--ok);box-shadow:0 0 0 3px var(--ok-soft);animation:prismPulse 2.8s ease-in-out infinite}
.status-dot.paused{background:var(--warn);box-shadow:0 0 0 3px var(--warn-soft)}
.status-dot.error{background:var(--bad);box-shadow:0 0 0 3px var(--bad-soft)}
.controls{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
button,select.lang-select{border:1px solid var(--line);background:var(--surface);color:var(--text);padding:7px 13px;border-radius:9px;cursor:pointer;font:inherit;font-size:13px;font-weight:500;transition:border-color .16s ease,background-color .16s ease,transform .08s ease,box-shadow .16s ease}
button:hover,select.lang-select:hover{border-color:var(--accent);box-shadow:0 2px 8px rgba(15,118,110,.12)}
button:active{transform:translateY(1px) scale(.985)}
button:focus-visible,select.lang-select:focus-visible,input:focus-visible,summary:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
button[aria-pressed="true"]{background:var(--accent-soft);border-color:var(--accent);color:var(--accent);box-shadow:inset 0 0 0 1px color-mix(in srgb,var(--accent) 26%,transparent)}
input{font:inherit;font-variant-numeric:tabular-nums;width:118px;padding:7px 10px;border:1px solid var(--line);border-radius:9px;background:var(--bg);color:var(--text);transition:border-color .16s ease}
input:hover{border-color:var(--accent)}
.card{position:relative;overflow:hidden;background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:17px;margin-bottom:13px;box-shadow:var(--shadow);transition:border-color .2s cubic-bezier(0.22, 1, 0.36, 1),box-shadow .2s cubic-bezier(0.22, 1, 0.36, 1);animation:cardRise .36s cubic-bezier(0.22, 1, 0.36, 1) both}
.card:nth-of-type(2){animation-delay:.06s}
.card:nth-of-type(3){animation-delay:.12s}
.card:nth-of-type(4){animation-delay:.18s}
.card:hover{border-color:color-mix(in srgb,var(--accent) 26%,var(--line))}
.card::before{content:"";position:absolute;inset-inline:0;top:0;height:2px;background:linear-gradient(90deg,color-mix(in srgb,var(--accent) 45%,transparent),transparent 65%);pointer-events:none}
[dir="rtl"] .card::before{background:linear-gradient(270deg,color-mix(in srgb,var(--accent) 45%,transparent),transparent 65%)}
.hero{border-color:color-mix(in srgb,var(--accent) 32%,var(--line));background:radial-gradient(circle at 92% 8%,rgba(94,234,212,.22),transparent 44%),linear-gradient(135deg,var(--accent-soft),var(--surface) 64%)}
.hero::before{background:linear-gradient(90deg,#14b8a6,#5eead4,transparent 84%)}
[dir="rtl"] .hero::before{background:linear-gradient(270deg,#14b8a6,#5eead4,transparent 84%)}
.prism-watermark{position:absolute;inset-inline-end:-26px;top:-30px;width:190px;height:190px;opacity:.08;pointer-events:none;color:var(--accent)}
.kicker{display:flex;align-items:center;gap:7px;font-size:11px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}
.hero .kicker{color:var(--accent)}
.kicker::before{content:"";width:7px;height:7px;border-radius:1.5px;background:var(--accent);transform:rotate(45deg);flex-shrink:0}
.big{font-size:32px;font-weight:750;letter-spacing:-.025em;font-variant-numeric:tabular-nums;margin-top:6px}
.big.quota{font-size:24px}
.metric-updated{animation:metricTick .28s cubic-bezier(0.22, 1, 0.36, 1)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin-top:14px}
.mini{position:relative;overflow:hidden;border:1px solid var(--line);border-radius:11px;padding:10px 12px;background:color-mix(in srgb,var(--surface) 88%,transparent);transition:border-color .16s ease,transform .16s cubic-bezier(0.22, 1, 0.36, 1)}
.mini::before{content:"";position:absolute;inset-inline:0;top:0;height:2px;background:linear-gradient(90deg,var(--accent),transparent 80%);opacity:.65}
[dir="rtl"] .mini::before{background:linear-gradient(270deg,var(--accent),transparent 80%)}
.mini:hover{border-color:color-mix(in srgb,var(--accent) 42%,var(--line));transform:translateY(-1px)}
.mini-lbl{font-size:11px;color:var(--muted)}
.mini-val{font-size:15px;font-weight:700;font-variant-numeric:tabular-nums;margin-top:2px}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:10px}
.muted{color:var(--muted);font-size:12px;font-variant-numeric:tabular-nums}
.err-msg{color:var(--bad);font-size:12px;margin-top:6px;min-height:16px}
.bar{position:relative;height:10px;border-radius:99px;overflow:hidden;margin:10px 0 8px;background:repeating-linear-gradient(90deg,color-mix(in srgb,var(--line) 92%,transparent) 0 8px,color-mix(in srgb,var(--bg) 60%,transparent) 8px 10px)}
.fill{position:relative;height:100%;width:0%;border-radius:99px;overflow:hidden;background:linear-gradient(90deg,#0f766e,#14b8a6,#5eead4);box-shadow:0 0 10px rgba(20,184,166,.35);transition:width .24s cubic-bezier(0.22, 1, 0.36, 1)}
[dir="rtl"] .fill{background:linear-gradient(270deg,#0f766e,#14b8a6,#5eead4)}
.fill::after{content:"";position:absolute;inset:0;width:45%;background:linear-gradient(90deg,transparent,rgba(255,255,255,.45),transparent);opacity:0}
body.mode-saving .fill::after{opacity:1;animation:barFlow 2.6s cubic-bezier(0.22, 1, 0.36, 1) infinite}
[dir="rtl"] body.mode-saving .fill::after{animation-name:barFlowRtl}
.fill.warn{background:linear-gradient(90deg,var(--warn),#f59e0b);box-shadow:0 0 10px rgba(245,158,11,.35)}
.fill.bad{background:linear-gradient(90deg,var(--bad),#f87171);box-shadow:0 0 10px rgba(248,113,113,.35)}
details.card summary{cursor:pointer;list-style:none;display:flex;align-items:center;gap:8px;font-weight:600;color:var(--text)}
details.card summary::-webkit-details-marker{display:none}
details.card summary::before{content:"";width:7px;height:7px;border-right:1.8px solid var(--accent);border-bottom:1.8px solid var(--accent);transform:rotate(-45deg);transition:transform .2s cubic-bezier(0.22, 1, 0.36, 1);flex-shrink:0}
[dir="rtl"] details.card summary::before{transform:rotate(135deg)}
details[open].card summary::before{transform:rotate(45deg)}
.detail-body{margin-top:10px;color:var(--muted);font-size:12px;font-variant-numeric:tabular-nums;line-height:1.6}
</style></head><body><div class="wrap">
<header>
<div class="brand">
<div class="logo" aria-hidden="true"><svg viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg"><defs><linearGradient id="fsGrad" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#14B8A6"/><stop offset="0.52" stop-color="#0D9488"/><stop offset="1" stop-color="#064E4A"/></linearGradient></defs><rect x="2" y="2" width="60" height="60" rx="15" fill="url(#fsGrad)"/><g transform="translate(32 32) rotate(45)"><rect x="-15" y="-15" width="30" height="30" rx="4" stroke="#FFFFFF" stroke-width="5.5"/><rect x="-5.5" y="-5.5" width="11" height="11" rx="2" fill="#99F6E4"/></g></svg></div>
<div><div class="brand-title"><h1>FiberSaver Linux</h1><span id="statusDot" class="status-dot" aria-hidden="true"></span></div><div class="sub" id="sub" aria-live="polite">Saving</div></div>
</div>
<div class="controls"><select id="langSelect" class="lang-select" aria-label="Language"><option value="en">English</option><option value="ar-eg">العربية · مصر</option><option value="ar-msa">العربية · فصحى</option><option value="ar-gulf">العربية · خليجي</option><option value="ar-lev">العربية · شامي</option><option value="ar-mag">العربية · مغاربي</option></select><button id="pauseBtn" type="button" aria-pressed="false">Pause for Games</button></div>
</header>
<section class="card hero" aria-labelledby="savLbl">
<svg class="prism-watermark" viewBox="0 0 64 64" fill="none" aria-hidden="true"><g transform="translate(32 32) rotate(45)"><rect x="-22" y="-22" width="44" height="44" rx="6" stroke="currentColor" stroke-width="5"/><rect x="-9" y="-9" width="18" height="18" rx="2.5" fill="currentColor"/></g></svg>
<div class="kicker" id="savLbl">Estimated Saved</div>
<div class="big" id="saved">~0.0 MB</div>
<div class="muted" id="savMeta">-</div>
<div class="tiles">
<div class="mini"><div class="mini-lbl" id="tileAdsLbl">Ads Blocked</div><div class="mini-val" id="tileAds">0</div></div>
<div class="mini"><div class="mini-lbl" id="tileVidLbl">Video Paced</div><div class="mini-val" id="tileVid">0.0 MB</div></div>
<div class="mini"><div class="mini-lbl" id="tileUpdLbl">Updates Slowed</div><div class="mini-val" id="tileUpd">0.0 MB</div></div>
</div>
</section>
<section class="card" aria-labelledby="qLbl">
<div class="kicker" id="qLbl">Monthly Quota</div>
<div class="big quota"><bdi dir="ltr" id="quota">0.00 / 0.0 GB (0.0%)</bdi></div>
<div class="bar" role="progressbar" aria-label="Monthly quota" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0" id="qProg"><div class="fill" id="qFill"></div></div>
<div class="muted" id="budget">-</div>
<div class="row">
<input id="capIn" type="text" inputmode="decimal" placeholder="Cap GB" aria-label="Monthly cap in GB"><button id="capBtn" type="button">Save Cap</button>
<input id="ispIn" type="text" inputmode="decimal" placeholder="ISP GB" aria-label="ISP used GB"><button id="ispBtn" type="button">Sync ISP</button>
</div>
<div class="err-msg" id="inputErr" role="alert"></div>
</section>
<section class="card" aria-labelledby="profLbl">
<div class="kicker" id="profLbl">Profiles</div>
<div class="row">
<button data-p="max-saver" type="button">Max Saver</button><button data-p="we-home" type="button">WE Home</button><button data-p="vodafone-hotspot" type="button">Hotspot</button><button data-p="study" type="button">Study</button><button data-p="balanced" type="button">Balanced</button>
</div>
</section>
<details class="card"><summary id="famSum">Family Wi-Fi &amp; Router</summary><div class="detail-body" id="famTxt">-</div></details>
<details class="card"><summary id="detSum">Details</summary><div class="detail-body" id="detTxt">-</div></details>
</div><script>
let lang='en',last=null,lastSaved=null,errKey='';
const isAr=()=>lang.startsWith('ar');
const T={
en:{sav:'Estimated Saved',q:'Monthly Quota',p:'Profiles',pause:'Pause for Games',resume:'Resume Saving',saving:'Saving',idle:'Idle',paused:'Paused for Games',err:'Needs Attention',fam:'Family Wi-Fi & Router',det:'Details',capBtn:'Save Cap',ispBtn:'Sync ISP',capPh:'Cap GB',ispPh:'ISP GB',ads:'Ads Blocked',vid:'Video Paced',upd:'Updates Slowed',badCap:'Enter a cap from 0.1 to 100000 GB',badIsp:'Enter used GB from 0 to 100000',saveFail:'Could not save right now',meta:'Estimated from blocked ads and paced video (updates slowed tracked separately)'},
'ar-eg':{sav:'وفّرت تقريباً',q:'باقة الشهر',p:'الأوضاع',pause:'وقّف للعب',resume:'كمّل توفير',saving:'بيوفّر',idle:'هادي',paused:'موقوف للعب',err:'محتاج متابعة',fam:'واي فاي البيت والراوتر',det:'تفاصيل فنية',capBtn:'احفظ الباقة',ispBtn:'زامن',capPh:'الباقة GB',ispPh:'مستهلك الشركة',ads:'إعلانات اتمنعت',vid:'فيديو متنظّم',upd:'تحديثات متبطّأة',badCap:'اكتب باقة من 0.1 لـ 100000 جيجا',badIsp:'اكتب رقم من 0 لـ 100000 جيجا',saveFail:'مقدرتش أحفظ دلوقتي',meta:'إعلانات متوقفة وفيديو متنظّم (أرقام تقريبية، والتحديثات منفصلة)'},
'ar-msa':{sav:'التوفير التقديري',q:'الباقة الشهرية',p:'الأوضاع',pause:'إيقاف مؤقت للألعاب',resume:'استئناف التوفير',saving:'يوفر الآن',idle:'خامل',paused:'متوقف للألعاب',err:'يحتاج إلى مراجعة',fam:'واي فاي المنزل والراوتر',det:'تفاصيل فنية',capBtn:'حفظ الحد',ispBtn:'مزامنة',capPh:'حد الباقة GB',ispPh:'استهلاك المزود',ads:'إعلانات محجوبة',vid:'فيديو منظم',upd:'تحديثات مبطّأة',badCap:'أدخل حداً من 0.1 إلى 100000 GB',badIsp:'أدخل قيمة من 0 إلى 100000 GB',saveFail:'تعذّر الحفظ حالياً',meta:'تقدير من الإعلانات المحجوبة والفيديو المنظم (التحديثات منفصلة)'},
'ar-gulf':{sav:'وفّرت تقريباً',q:'الباقة الشهرية',p:'الأوضاع',pause:'وقّف للعب',resume:'كمّل التوفير',saving:'قاعد يوفّر',idle:'هادي',paused:'موقّف للألعاب',err:'يحتاج مراجعة',fam:'واي فاي البيت والراوتر',det:'تفاصيل فنية',capBtn:'احفظ الحد',ispBtn:'زامن',capPh:'حد الباقة GB',ispPh:'صرف الشركة',ads:'إعلانات محجوبة',vid:'فيديو منظّم',upd:'تحديثات مهدّاة',badCap:'اكتب باقة من 0.1 إلى 100000 GB',badIsp:'اكتب رقم من 0 إلى 100000 GB',saveFail:'ما ضبط الحفظ الحين',meta:'تقدير من الإعلانات المحجوبة والفيديو المنظّم (التحديثات لحالها)'},
'ar-lev':{sav:'وفّرت تقريباً',q:'باقة الشهر',p:'الأوضاع',pause:'وقّف للألعاب',resume:'كمّل التوفير',saving:'عم يوفّر',idle:'هادي',paused:'موقف للألعاب',err:'بده مراجعة',fam:'واي فاي البيت والراوتر',det:'تفاصيل فنية',capBtn:'احفظ السعة',ispBtn:'زامن',capPh:'السعة GB',ispPh:'صرف الشركة',ads:'إعلانات ممنوعة',vid:'فيديو منظّم',upd:'تحديثات مهدّاة',badCap:'اكتب سعة من 0.1 لـ 100000 GB',badIsp:'اكتب رقم من 0 لـ 100000 GB',saveFail:'ما زبط الحفظ هلق',meta:'تقدير من الإعلانات الممنوعة والفيديو المنظّم (التحديثات لحالها)'},
'ar-mag':{sav:'وفّرتي تقريباً',q:'باقة الشهر',p:'الأوضاع',pause:'وقّف للعب',resume:'كمّل التوفير',saving:'كيوفّر',idle:'هادي',paused:'متوقف للألعاب',err:'خاصو مراجعة',fam:'واي فاي الدار والروتور',det:'تفاصيل فنية',capBtn:'سجّل الباقة',ispBtn:'زامن',capPh:'الباقة GB',ispPh:'استهلاك الشركة',ads:'إعلانات تمنعات',vid:'فيديو منظّم',upd:'تحديثات مبطّأة',badCap:'كتب حجم من 0.1 حتى 100000 GB',badIsp:'كتب رقم من 0 حتى 100000 GB',saveFail:'ما تسجّلش دابا',meta:'تقدير من الإعلانات الممنوعة والفيديو المنظّم (التحديثات بوحدها)'}
};
try{const sl=localStorage.getItem('fs_lang');if(sl&&T[sl])lang=sl;}catch(_){}
const fmt=b=>b>=1e9?(b/1e9).toFixed(2)+' GB':(b/1e6).toFixed(1)+' MB';
function setDot(mode){const d=document.getElementById('statusDot');if(d)d.className='status-dot'+(mode?' '+mode:'');document.body.classList.toggle('mode-saving',mode==='saving');}
function applyLang(){
  document.documentElement.lang=lang==='ar-eg'?'ar-EG':lang==='ar-msa'?'ar':lang==='ar-gulf'?'ar-SA':lang==='ar-lev'?'ar-LB':lang==='ar-mag'?'ar-MA':'en';
  document.documentElement.dir=isAr()?'rtl':'ltr';
  const d=T[lang]||T.en;
  document.getElementById('savLbl').textContent=d.sav;
  document.getElementById('qLbl').textContent=d.q;
  document.getElementById('profLbl').textContent=d.p;
  document.getElementById('famSum').textContent=d.fam;
  document.getElementById('detSum').textContent=d.det;
  document.getElementById('langSelect').value=lang;
  document.getElementById('capBtn').textContent=d.capBtn;
  document.getElementById('ispBtn').textContent=d.ispBtn;
  document.getElementById('capIn').placeholder=d.capPh;
  document.getElementById('ispIn').placeholder=d.ispPh;
  document.getElementById('tileAdsLbl').textContent=d.ads;
  document.getElementById('tileVidLbl').textContent=d.vid;
  document.getElementById('tileUpdLbl').textContent=d.upd;
  if(errKey)document.getElementById('inputErr').textContent=d[errKey]||'';
}
function showErr(msg,key){errKey=key||'';document.getElementById('inputErr').textContent=key?(T[lang][key]||msg||''):(msg||'');}
async function act(payload){
  showErr('');
  try{
    const r=await fetch('/api/action',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
    if(!r.ok){showErr(T[lang].saveFail);return;}
    const j=await r.json();
    if(!j.ok){showErr(j.error||T[lang].saveFail);return;}
    poll();
  }catch(_){showErr(T[lang].saveFail);}
}
async function poll(){
  const d=T[lang];
  try{
    const r=await fetch('/api/status',{cache:'no-store'});
    if(!r.ok){setDot('error');document.getElementById('sub').textContent=d.err;return;}
    const s=await r.json();last=s;
    const isActive=s.dns_active||s.pac_active;
    const mode=s.pause_for_games?'paused':(isActive?'saving':'idle');
    setDot(mode);
    document.getElementById('sub').textContent=s.pause_for_games?d.paused:(isActive?d.saving:d.idle);
    const pb=document.getElementById('pauseBtn');
    pb.textContent=s.pause_for_games?d.resume:d.pause;
    pb.setAttribute('aria-pressed',s.pause_for_games?'true':'false');
    const savedEl=document.getElementById('saved');
    const nextSaved=Number(s.total_saved_est_bytes||0);
    savedEl.textContent='~'+fmt(nextSaved);
    if(lastSaved!==null&&nextSaved>lastSaved){
      savedEl.classList.remove('metric-updated');void savedEl.offsetWidth;savedEl.classList.add('metric-updated');
    }
    lastSaved=nextSaved;
    document.getElementById('tileAds').textContent=String(s.dns_blocked||0);
    document.getElementById('tileVid').textContent=fmt(s.video_paced_bytes||0);
    document.getElementById('tileUpd').textContent=fmt(s.bulk_paced_bytes||0);
    document.getElementById('savMeta').textContent=d.meta;
    const rawPct=Math.max(0,Number(s.percent_used||0));
    const pct=Math.min(100,rawPct);
    document.getElementById('quota').textContent=(s.used_bytes/1e9).toFixed(2)+' / '+(s.cap_bytes/1e9).toFixed(1)+' GB ('+rawPct.toFixed(1)+'%)';
    const prog=document.getElementById('qProg');
    prog.setAttribute('aria-valuenow',pct.toFixed(0));
    const fill=document.getElementById('qFill');
    fill.style.width=pct+'%';
    fill.className='fill'+(pct>=90?' bad':(pct>=75?' warn':''));
    const budEl=document.getElementById('budget');
    budEl.textContent='';
    const budSpan=document.createElement('bdi');budSpan.dir='ltr';
    budSpan.textContent=s.budget_level+' | '+fmt(s.daily_allowance_bytes)+'/day | '+s.days_left+'d left';
    budEl.appendChild(budSpan);
    const fg=s.family_guard;
    const famEl=document.getElementById('famTxt');
    famEl.textContent='';
    const famSpan=document.createElement('bdi');famSpan.dir='ltr';
    famSpan.textContent='Other home devices: ~'+fmt(fg.other_devices_bytes)+' ('+fg.other_devices_share_pct.toFixed(0)+'%) | Router: '+fg.router_url;
    famEl.appendChild(famSpan);
    const detEl=document.getElementById('detTxt');
    detEl.textContent='';
    const detSpan=document.createElement('bdi');detSpan.dir='ltr';
    detSpan.textContent='v'+s.version+' | DNS '+(s.dns_active?'ON':'OFF')+' | PAC '+(s.pac_active?'ON':'OFF')+' ('+s.video_cap_mbps.toFixed(1)+' Mbps) | Cache hits: '+s.dns_cache_hits;
    detEl.appendChild(detSpan);
    document.querySelectorAll('[data-p]').forEach(b=>b.setAttribute('aria-pressed',b.dataset.p===s.active_profile?'true':'false'));
  }catch(_){setDot('error');document.getElementById('sub').textContent=d.err;}
}
document.getElementById('langSelect').onchange=(ev)=>{if(T[ev.target.value]){lang=ev.target.value;try{localStorage.setItem('fs_lang',lang);}catch(_){}applyLang();poll();}};
document.getElementById('pauseBtn').onclick=()=>act({cmd:'pause_games',value:!(last&&last.pause_for_games)});
const normNum=s=>{let t=String(s||'').trim().replace(/[\u0660-\u0669]/g,c=>String(c.charCodeAt(0)-0x0660)).replace(/[\u06F0-\u06F9]/g,c=>String(c.charCodeAt(0)-0x06F0)).replace(/\u066B/g,'.').replace(/[\u066C\s\u00A0\u202F]/g,'');if(!t)return '';const hc=t.indexOf(',')>=0,hd=t.indexOf('.')>=0;if(hc&&hd){t=t.lastIndexOf(',')>t.lastIndexOf('.')?t.replace(/\./g,'').replace(',','.'):t.replace(/,/g,'');}else if(hc){if(/^\d{1,3}(,\d{3})+$/.test(t)){t=t.replace(/,/g,'');}else if(t.indexOf(',')===t.lastIndexOf(',')){t=t.replace(',','.');}else{return '';}}return /^\d+(\.\d+)?$/.test(t)?t:'';};
document.getElementById('capBtn').onclick=()=>{const v=parseFloat(normNum(document.getElementById('capIn').value));if(!Number.isFinite(v)||v<0.1||v>100000){showErr(T[lang].badCap,'badCap');return;}act({cmd:'cap_gb',cap_gb:v});};
document.getElementById('ispBtn').onclick=()=>{const v=parseFloat(normNum(document.getElementById('ispIn').value));if(!Number.isFinite(v)||v<0||v>100000){showErr(T[lang].badIsp,'badIsp');return;}act({cmd:'isp_used_gb',isp_used_gb:v});};
document.querySelectorAll('[data-p]').forEach(b=>b.onclick=()=>act({cmd:'profile',profile:b.dataset.p}));
applyLang();poll();setInterval(poll,2000);
</script></body></html>"##;
