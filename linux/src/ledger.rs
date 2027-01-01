use std::time::{SystemTime, UNIX_EPOCH};

pub const NORMAL_PCT: f64 = 75.0;
pub const WARN_PCT: f64 = 90.0;
pub const PRUNE_DAYS: i64 = 90;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CycleWindow {
    pub start_unix: i64,
    pub end_unix: i64,
    pub key: String,
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Converts unix timestamp (seconds) to UTC (year, month 1..12, day 1..31).
pub fn unix_to_ymd(ts: i64) -> (i32, u32, u32) {
    let z = ts.div_euclid(86_400) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year as i32, m as u32, d as u32)
}

pub fn ymd_to_unix(y: i32, m: u32, d: u32) -> i64 {
    let yr = y as i64 - if m <= 2 { 1 } else { 0 };
    let era = if yr >= 0 { yr } else { yr - 399 } / 400;
    let yoe = (yr - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe as i64 - 719_468) * 86_400
}

pub fn days_in_month(y: i32, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

pub fn monthly_cycle(now_ts: i64, renewal_day: u32) -> CycleWindow {
    let day = renewal_day.clamp(1, 31);
    let (y, m, d) = unix_to_ymd(now_ts);
    let clamped_this = day.min(days_in_month(y, m));
    let (sy, sm, sd, ey, em, ed) = if d >= clamped_this {
        let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
        (y, m, clamped_this, ny, nm, day.min(days_in_month(ny, nm)))
    } else {
        let (py, pm) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
        (py, pm, day.min(days_in_month(py, pm)), y, m, clamped_this)
    };
    CycleWindow {
        start_unix: ymd_to_unix(sy, sm, sd),
        end_unix: ymd_to_unix(ey, em, ed),
        key: format!("{sy:04}-{sm:02}-{sd:02}"),
    }
}

pub fn prune_cutoff(now_ts: i64) -> i64 {
    now_ts - PRUNE_DAYS * 86_400
}

pub fn format_bytes(bytes: i64) -> String {
    let b = bytes.max(0) as f64;
    if b >= 1e9 {
        format!("{:.2} GB", b / 1e9)
    } else if b >= 1e6 {
        format!("{:.1} MB", b / 1e6)
    } else if b >= 1e3 {
        format!("{:.1} KB", b / 1e3)
    } else {
        format!("{bytes} B")
    }
}

pub fn threshold_label(used: i64, cap: i64) -> &'static str {
    if cap <= 0 {
        return "normal";
    }
    let pct = (used.max(0) as f64 / cap as f64) * 100.0;
    if pct >= 100.0 {
        "exceeded"
    } else if pct >= WARN_PCT {
        "critical"
    } else if pct >= NORMAL_PCT {
        "warning"
    } else {
        "normal"
    }
}
