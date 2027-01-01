use serde::{Deserialize, Serialize};

pub const SAFE_HOME_DAILY_BYTES: i64 = 5_000_000_000;
pub const WARN_OTHER_BYTES: i64 = 5_000_000_000;
pub const CRITICAL_OTHER_BYTES: i64 = 10_000_000_000;
pub const MAX_SNAPSHOTS: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub unix_sec: i64,
    pub cycle_key: String,
    pub isp_bytes: i64,
    pub device_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub other_devices_bytes: i64,
    pub other_devices_delta_bytes: i64,
    pub device_delta_bytes: i64,
    pub other_devices_share_pct: f64,
    pub alert_level: String,
    pub strict_budget: bool,
    pub lan_dns_active: bool,
    pub lan_ip: String,
    pub router_url: String,
}

pub fn append_snapshot(mut snaps: Vec<Snapshot>, next: Snapshot) -> Vec<Snapshot> {
    if next.cycle_key.is_empty() || next.isp_bytes < 0 {
        return snaps;
    }
    snaps.retain(|s| s.cycle_key == next.cycle_key);
    snaps.push(Snapshot {
        device_bytes: next.device_bytes.max(0),
        ..next
    });
    snaps.sort_by_key(|s| s.unix_sec);
    if snaps.len() > MAX_SNAPSHOTS {
        let drop_n = snaps.len() - MAX_SNAPSHOTS;
        snaps.drain(0..drop_n);
    }
    snaps
}

pub fn evaluate(
    snaps: &[Snapshot],
    cycle_key: &str,
    device_bytes: i64,
    offset_bytes: i64,
    daily_allowance_bytes: i64,
) -> Report {
    let safe_dev = device_bytes.max(0);
    let other_total = offset_bytes.max(0);
    let eff_total = safe_dev.saturating_add(offset_bytes).max(0);
    let share_pct = if eff_total > 0 && other_total > 0 {
        ((other_total as f64 / eff_total as f64) * 100.0).min(100.0)
    } else {
        0.0
    };
    let strict = eff_total > 0 && (0..SAFE_HOME_DAILY_BYTES).contains(&daily_allowance_bytes);

    let mut cyc: Vec<&Snapshot> = snaps
        .iter()
        .filter(|s| s.cycle_key == cycle_key && s.isp_bytes >= 0)
        .collect();
    cyc.sort_by_key(|s| s.unix_sec);

    let mut other_delta = 0i64;
    let mut dev_delta = 0i64;
    if cyc.len() >= 2 {
        let latest = cyc[cyc.len() - 1];
        let mut baseline = cyc[cyc.len() - 2];
        for s in cyc[..cyc.len() - 1].iter().rev() {
            if latest.unix_sec - s.unix_sec >= 3600 {
                baseline = s;
                break;
            }
        }
        if latest.unix_sec > baseline.unix_sec {
            let isp_delta = latest.isp_bytes - baseline.isp_bytes;
            let raw_dev = (latest.device_bytes - baseline.device_bytes).max(0);
            if isp_delta > 0 {
                dev_delta = raw_dev;
                other_delta = (isp_delta - raw_dev).max(0);
            }
        }
    }

    let alert = if other_delta >= CRITICAL_OTHER_BYTES {
        "critical"
    } else if other_delta >= WARN_OTHER_BYTES {
        "warn"
    } else if other_total >= CRITICAL_OTHER_BYTES && share_pct >= 60.0 {
        "critical"
    } else if other_total >= WARN_OTHER_BYTES && share_pct >= 50.0 {
        "warn"
    } else if strict && other_total >= 2_000_000_000 && share_pct >= 50.0 {
        "warn"
    } else {
        ""
    };

    Report {
        other_devices_bytes: other_total,
        other_devices_delta_bytes: other_delta,
        device_delta_bytes: dev_delta,
        other_devices_share_pct: share_pct,
        alert_level: alert.to_string(),
        strict_budget: strict,
        lan_dns_active: false,
        lan_ip: String::new(),
        router_url: "http://192.168.1.1".to_string(),
    }
}
