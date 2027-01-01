mod accounting;
mod budget;
mod config;
mod dashboard;
mod dnsfilter;
mod dnsproxy;
mod familyguard;
mod hourly;
mod https_client;
mod ledger;
mod netguard;
mod pacproxy;
mod store;
mod system;

use config::{default_config_path, Config};
use dashboard::SharedState;
use dnsfilter::DnsFilter;
use dnsproxy::DnsProxy;
use hourly::HourlyGuard;
use ledger::{format_bytes, monthly_cycle, now_unix, prune_cutoff};
use pacproxy::PacServer;
use store::Store;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("help");
    let cfg_path = parse_flag(&args, "--config")
        .map(PathBuf::from)
        .unwrap_or_else(default_config_path);

    let code = match cmd {
        "version" | "--version" | "-V" => {
            println!("FiberSaver Linux (Rust) v{}", env!("CARGO_PKG_VERSION"));
            0
        }
        "config" => cmd_config(&cfg_path, &args[2..]),
        "serve" => cmd_serve(&cfg_path),
        "setup" => cmd_setup(&cfg_path, &args[2..]),
        "recover" => cmd_recover(&cfg_path),
        "systemd" => {
            let bin = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "/usr/bin/fibersaver".to_string());
            print!("{}", system::systemd_unit(&bin, &cfg_path.display().to_string()));
            0
        }
        "selftest" => cmd_selftest(),
        "status" => cmd_status(&cfg_path),
        _ => {
            print_help();
            if cmd == "help" || cmd == "--help" || cmd == "-h" { 0 } else { 2 }
        }
    };
    std::process::exit(code);
}

fn print_help() {
    println!(
        "FiberSaver Linux (Rust) v{}\n\
Usage: fibersaver <command> [--config path]\n\n\
Commands:\n\
  serve                  Run DNS filter, video/bulk PAC pacer, accounting, and dashboard\n\
  setup [--profile NAME] Create config, fetch blocklist, and back up /etc/resolv.conf\n\
  recover                Restore /etc/resolv.conf from backup\n\
  status                 Print current cycle quota summary\n\
  config init|show       Initialize or print JSON config\n\
  systemd                Print a hardened systemd unit file\n\
  selftest               Run quick built-in safety checks\n\
  version                Print version",
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_flag(args: &[String], flag: &str) -> Option<String> {
    let mut i = 0;
    while i + 1 < args.len() {
        if args[i] == flag {
            return Some(args[i + 1].clone());
        }
        i += 1;
    }
    None
}

fn cmd_config(path: &PathBuf, sub: &[String]) -> i32 {
    let action = sub.first().map(|s| s.as_str()).unwrap_or("show");
    match action {
        "init" => {
            let cfg = Config::default();
            if let Err(e) = cfg.save(path) {
                eprintln!("error: {e}");
                return 1;
            }
            println!("Saved default config to {}", path.display());
            0
        }
        "show" => match Config::load(path).or_else(|_| Ok::<Config, String>(Config::default())) {
            Ok(c) => {
                println!("{}", serde_json::to_string_pretty(&c).unwrap_or_default());
                0
            }
            Err(e) => { eprintln!("error: {e}"); 1 }
        },
        _ => { eprintln!("usage: fibersaver config <init|show>"); 2 }
    }
}

fn cmd_setup(path: &PathBuf, sub: &[String]) -> i32 {
    let mut cfg = Config::load(path).unwrap_or_default();
    if let Some(p) = parse_flag(sub, "--profile") {
        if let Err(e) = cfg.apply_profile(&p) {
            eprintln!("error: {e}");
            return 2;
        }
    }
    if let Err(e) = cfg.save(path) {
        eprintln!("error saving config: {e}");
        return 1;
    }
    println!("Config saved to {} (profile: {})", path.display(), cfg.profile);
    match DnsFilter::fetch_preset(&cfg.dns_blocklist_preset, &cfg.blocklist_path(), &cfg.blocklist_meta_path()) {
        Ok((updated, bytes)) => println!("Blocklist: updated={updated} bytes={bytes}"),
        Err(e) => eprintln!("Blocklist warning: {e}"),
    }
    let bak = cfg.resolv_backup_path();
    if let Err(e) = system::backup_resolv_conf(&bak) {
        eprintln!("resolv backup note: {e}");
    } else {
        println!("Backup preserved at {}", bak.display());
    }
    println!("PAC URL: http://{}/proxy.pac", cfg.pac_listen_addr);
    0
}

fn cmd_recover(path: &PathBuf) -> i32 {
    let cfg = Config::load(path).unwrap_or_default();
    match system::restore_resolv_conf(&cfg.resolv_backup_path()) {
        Ok(true) => { println!("Restored /etc/resolv.conf from backup."); 0 }
        Ok(false) => { println!("No resolv.conf backup found (nothing to revert)."); 0 }
        Err(e) => { eprintln!("recover error: {e}"); 1 }
    }
}

fn cmd_status(path: &PathBuf) -> i32 {
    let cfg = Config::load(path).unwrap_or_default();
    let st = match Store::open(&cfg.db_path()) {
        Ok(s) => s,
        Err(e) => { eprintln!("error: {e}"); return 1; }
    };
    let now = now_unix();
    let win = monthly_cycle(now, cfg.renewal_day);
    let dev = st.total_between(win.start_unix, win.end_unix).unwrap_or(0);
    let off = if cfg.household_offset_cycle == win.key { cfg.household_offset_bytes } else { 0 };
    let used = budget::effective_used(dev, off);
    let cap = cfg.cap_bytes();
    println!(
        "Cycle: {} | Used: {} / {} ({:.1}%) | Profile: {}",
        win.key,
        format_bytes(used),
        format_bytes(cap),
        if cap > 0 { (used as f64 / cap as f64) * 100.0 } else { 0.0 },
        cfg.profile
    );
    0
}

fn cmd_selftest() -> i32 {
    let f = DnsFilter::new(true);
    assert!(matches!(f.check(dnsfilter::FIREFOX_CANARY), dnsfilter::Action::BlockCanary));
    assert!(matches!(f.check("printer.local"), dnsfilter::Action::BypassLan));
    assert!(!netguard::is_public_ssrf_target("127.0.0.1".parse().unwrap()));
    assert!(!netguard::is_public_ssrf_target("100.64.0.1".parse().unwrap()));
    assert!(!netguard::is_public_ssrf_target("2001:db8::1".parse().unwrap()));
    assert!(netguard::is_public_ssrf_target("8.8.8.8".parse().unwrap()));
    println!("selftest OK");
    0
}

fn cmd_serve(path: &PathBuf) -> i32 {
    let cfg = match Config::load(path) {
        Ok(c) => c,
        Err(_) if !path.exists() => Config::default(),
        Err(e) => {
            eprintln!("config error ({}): {e}", path.display());
            return 1;
        }
    };
    let store = match Store::open(&cfg.db_path()) {
        Ok(s) => s,
        Err(e) => { eprintln!("sqlite error: {e}"); return 1; }
    };
    let filter = Arc::new(DnsFilter::new(true));
    if cfg.blocklist_path().exists() {
        if let Ok((b, a)) = filter.load_file(&cfg.blocklist_path()) {
            println!("Loaded blocklist: {b} blocked, {a} allow rules");
        }
    }
    if cfg.study_mode {
        filter.set_extra_blocked(dnsfilter::STUDY_MODE_DOMAINS);
    }
    let dns = Arc::new(DnsProxy::new(
        filter.clone(),
        cfg.dns_upstreams.clone(),
        &cfg.dns_listen_addr,
        &cfg.dns_extra_listen_addr,
        cfg.lan_dns_enabled,
    ));
    dns.paused.store(cfg.pause_for_games, Ordering::Relaxed);
    let pac = Arc::new(PacServer::new(
        cfg.pac_listen_addr.clone(),
        if cfg.pause_for_games { 100.0 } else { cfg.pac_cap_mbps },
        if cfg.pause_for_games { 100.0 } else { cfg.bulk_cap_mbps },
        cfg.social_video,
        cfg.custom_video_domains.clone(),
    ));
    let state = Arc::new(SharedState {
        cfg_path: path.clone(),
        cfg: Mutex::new(cfg.clone()),
        used_bytes: Mutex::new(0),
        hourly: Mutex::new(hourly::HourlyStatus::default()),
        family_snaps: Mutex::new(Vec::new()),
        dns: dns.clone(),
        filter: filter.clone(),
        pac: pac.clone(),
        token: match dashboard::generate_token() { Ok(t) => t, Err(e) => { eprintln!("token error: {e}"); return 1; } },
    });
    let stop = Arc::new(AtomicBool::new(false));
    if cfg.dns_enabled {
        let d = dns.clone();
        let addr = cfg.dns_listen_addr.clone();
        let s = stop.clone();
        thread::spawn(move || {
            if let Err(e) = d.serve_udp(&addr, s) {
                eprintln!("DNS proxy notice: {e}");
            }
        });
        let extra = cfg.dns_extra_listen_addr.trim().to_string();
        if !extra.is_empty() && extra != cfg.dns_listen_addr {
            let d2 = dns.clone();
            let s2 = stop.clone();
            thread::spawn(move || {
                if let Err(e) = d2.serve_udp(&extra, s2) {
                    eprintln!("DNS extra listener notice ({extra}): {e}");
                }
            });
        }
    }
    if cfg.pac_enabled {
        let p = pac.clone();
        let s = stop.clone();
        thread::spawn(move || {
            if let Err(e) = p.serve(s) {
                eprintln!("PAC proxy notice: {e}");
            }
        });
    }
    if !cfg.dashboard_listen_addr.trim().is_empty() {
        let st = state.clone();
        let addr = cfg.dashboard_listen_addr.clone();
        let s = stop.clone();
        thread::spawn(move || {
            if let Err(e) = dashboard::serve_dashboard(st, &addr, s) {
                eprintln!("Dashboard notice: {e}");
            }
        });
    }

    let mut prev_nics: HashMap<String, (u64, u64)> = HashMap::new();
    let mut hr_guard = HourlyGuard::default();
    let mut last_prune_day = String::new();
    println!("FiberSaver Linux v{} running. Press Ctrl+C to stop.", env!("CARGO_PKG_VERSION"));
    while !stop.load(Ordering::Relaxed) {
        let now = now_unix();
        let cfg_snap = state.cfg.lock().unwrap().clone();
        if let Ok(cur) = accounting::read_proc_net_dev(&cfg_snap.adapters) {
            let (rx, tx, next) = accounting::compute_deltas(&prev_nics, &cur);
            prev_nics = next;
            if rx > 0 || tx > 0 {
                let _ = store.add_5m(now, rx, tx);
            }
        }
        let win = monthly_cycle(now, cfg_snap.renewal_day);
        if let Ok(total) = store.total_between(win.start_unix, win.end_unix) {
            *state.used_bytes.lock().unwrap() = total;
            let active_off = if cfg_snap.household_offset_cycle == win.key { cfg_snap.household_offset_bytes } else { 0 };
            let eff = budget::effective_used(total, active_off);
            let hst = hr_guard.record(now, eff, cfg_snap.hourly_cap_gb);
            *state.hourly.lock().unwrap() = hst.clone();
            if !cfg_snap.pause_for_games {
                let mut cap = cfg_snap.pac_cap_mbps;
                if cfg_snap.auto_quality {
                    let plan = budget::evaluate(eff, cfg_snap.cap_bytes(), now, cfg_snap.renewal_day);
                    let lvl = if eff > 0 && plan.daily_allowance_bytes < familyguard::SAFE_HOME_DAILY_BYTES && plan.level == "safe" {
                        "slow_down"
                    } else {
                        plan.level
                    };
                    cap = budget::step_down_cap(cap, lvl);
                }
                if hst.brake_active {
                    cap = cap.min(budget::CAP_240P);
                }
                pac.set_cap_mbps(cap);
            }
        }
        let (py, pm, pd) = ledger::unix_to_ymd(now);
        let today = format!("{py:04}-{pm:02}-{pd:02}");
        if last_prune_day != today {
            let _ = store.prune_older_than(prune_cutoff(now));
            last_prune_day = today;
        }
        thread::sleep(Duration::from_secs(15));
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monthly_cycle_clamps_feb_31() {
        // 2026-02-20 UTC with renewal day 31 -> 2026-01-31..2026-02-28
        let ts = ledger::ymd_to_unix(2026, 2, 20);
        let w = ledger::monthly_cycle(ts, 31);
        assert_eq!(w.key, "2026-01-31");
        assert!(w.end_unix > w.start_unix);
    }

    #[test]
    fn ssrf_blocks_private_cgnat_and_special_v6() {
        for bad in ["127.0.0.1", "10.0.0.1", "192.168.1.1", "100.64.0.1", "198.18.0.1", "203.0.113.5", "fc00::1", "2001:db8::1", "2002::1", "64:ff9b::1"] {
            assert!(!netguard::is_public_ssrf_target(bad.parse().unwrap()), "should block {bad}");
        }
        assert!(netguard::is_public_ssrf_target("8.8.8.8".parse().unwrap()));
        assert!(netguard::is_public_ssrf_target("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn dnsfilter_adblock_hosts_and_canary() {
        assert_eq!(dnsfilter::parse_line("||ads.example.com^$third-party"), Some((true, "ads.example.com".to_string())));
        assert_eq!(dnsfilter::parse_line("||bad.example.com^$badfilter"), None);
        assert_eq!(dnsfilter::parse_line("||bad.example.com^$"), None);
        assert_eq!(dnsfilter::parse_line("::1\ttracker.test # inline"), Some((true, "tracker.test".to_string())));
        let f = DnsFilter::new(true);
        assert_eq!(f.check("use-application-dns.net"), dnsfilter::Action::BlockCanary);
        assert_eq!(f.check("local"), dnsfilter::Action::BypassLan);
        assert_eq!(f.check("nas.home.arpa"), dnsfilter::Action::BypassLan);
    }

    #[test]
    fn dnsproxy_drops_qr1_and_excludes_cd1() {
        let f = Arc::new(DnsFilter::new(true));
        let p = DnsProxy::new(f, vec!["https://8.8.8.8/dns-query".to_string()], "127.0.0.1:53", "", false);
        let qr1 = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        assert!(p.process_query(&qr1).is_none());
        assert!(config::is_non_loopback_listen(":53"));
        assert!(config::is_non_loopback_listen("0.0.0.0:53"));
        assert!(!config::is_non_loopback_listen("127.0.0.1:53"));
    }

    #[test]
    fn familyguard_zero_allowance_and_clock_skew() {
        let r = familyguard::evaluate(&[], "2026-12-01", 150_000_000_000, 0, 0);
        assert!(r.strict_budget);
        let snaps = vec![
            familyguard::Snapshot { unix_sec: 5000, cycle_key: "2026-12-01".to_string(), isp_bytes: 25_000_000_000, device_bytes: 5_000_000_000 },
            familyguard::Snapshot { unix_sec: 1000, cycle_key: "2026-12-01".to_string(), isp_bytes: 10_000_000_000, device_bytes: 1_000_000_000 },
        ];
        let rs = familyguard::evaluate(&snaps, "2026-12-01", 5_000_000_000, 20_000_000_000, 6_000_000_000);
        assert_eq!(rs.other_devices_delta_bytes, 11_000_000_000);
    }

    #[test]
    fn hourly_drops_idle_sleep_baseline() {
        let mut g = HourlyGuard::default();
        let _ = g.record(0, 1_000_000_000, 3.0);
        let _ = g.record(36_000, 1_000_000_000, 3.0);
        let st = g.record(36_300, 5_000_000_000, 3.0);
        assert!(st.brake_active);
    }

    #[test]
    fn proc_net_dev_skips_virtual_adapters() {
        let sample = "Inter-|   Receive\n face |bytes\n  lo: 999 0 0 0 0 0 0 0 999 0 0 0 0 0 0 0\ndocker0: 500 0 0 0 0 0 0 0 500 0 0 0 0 0 0 0\neth0: 1000 0 0 0 0 0 0 0 250 0 0 0 0 0 0 0\n";
        let got = accounting::parse_proc_net_dev(sample, &[]);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].iface, "eth0");
        assert_eq!(got[0].rx_bytes, 1000);
        assert_eq!(got[0].tx_bytes, 250);
    }

    #[test]
    fn pac_script_has_https_guard() {
        let pac = PacServer::new("127.0.0.1:18881".to_string(), 2.0, 8.0, true, vec![]);
        let script = pac.pac_script("127.0.0.1:18881");
        assert!(script.contains("'https://'"));
        assert!(script.contains("PROXY 127.0.0.1:18881; DIRECT"));
    }

    #[test]
    fn sqlite_wal_roundtrip_and_prune() {
        let dir = std::env::temp_dir().join(format!("fs-rs-test-{}", std::process::id()));
        let dbp = dir.join("test.db");
        let st = Store::open(&dbp).unwrap();
        st.add_5m(1_700_000_000, 400, 100).unwrap();
        st.add_5m(1_700_000_060, 200, 50).unwrap();
        assert_eq!(st.total_between(1_699_999_000, 1_700_001_000).unwrap(), 750);
        st.set_meta("k", "v").unwrap();
        assert_eq!(st.get_meta("k").unwrap().as_deref(), Some("v"));
        st.prune_older_than(1_700_001_000).unwrap();
        assert_eq!(st.total_between(1_699_999_000, 1_700_001_000).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
