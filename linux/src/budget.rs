use crate::ledger::monthly_cycle;

pub const CAP_240P: f64 = 0.5;
pub const CAP_360P: f64 = 1.0;
pub const CAP_480P: f64 = 2.0;
#[allow(dead_code)]
pub const CAP_720P: f64 = 3.5;
#[allow(dead_code)]
pub const CAP_1080P: f64 = 5.5;
#[allow(dead_code)]
pub const CAP_1440P: f64 = 12.0;
#[allow(dead_code)]
pub const CAP_2160P: f64 = 25.0;

#[derive(Debug, Clone)]
pub struct BudgetPlan {
    pub effective_used_bytes: i64,
    pub remaining_bytes: i64,
    pub days_left: i32,
    pub days_until_empty: i32,
    pub runs_out_early_days: i32,
    pub daily_allowance_bytes: i64,
    pub level: &'static str,
}

pub fn effective_used(device_used: i64, offset_bytes: i64) -> i64 {
    let safe_dev = device_used.max(0);
    safe_dev.saturating_add(offset_bytes).max(0)
}

pub fn evaluate(used_bytes: i64, cap_bytes: i64, now_ts: i64, renewal_day: u32) -> BudgetPlan {
    let win = monthly_cycle(now_ts, renewal_day);
    let safe_used = used_bytes.max(0);
    let safe_cap = cap_bytes.max(0);
    let remaining = (safe_cap - safe_used).max(0);
    let total_days = (((win.end_unix - win.start_unix).max(86_400)) / 86_400) as i32;
    let days_elapsed = ((((now_ts - win.start_unix).max(0)) / 86_400) as i32 + 1).clamp(1, total_days);
    let days_left = ((((win.end_unix - now_ts).max(0) + 86_399) / 86_400) as i32).max(1);
    let daily_allow = remaining / (days_left as i64);

    let ideal = (safe_cap as f64 / total_days as f64) * days_elapsed as f64;
    let ratio = if ideal > 0.0 { safe_used as f64 / ideal } else { 0.0 };
    let pct = if safe_cap > 0 { (safe_used as f64 / safe_cap as f64) * 100.0 } else { 0.0 };
    let level = if remaining == 0 || ratio >= 1.25 || pct >= 90.0 {
        "save_hard"
    } else if ratio >= 1.05 || pct >= 75.0 {
        "slow_down"
    } else {
        "safe"
    };

    let avg_daily = safe_used / days_elapsed as i64;
    let (days_until_empty, runs_out_early_days) = if remaining == 0 {
        (0, days_left)
    } else if avg_daily > 0 {
        let d = (remaining / avg_daily).min(i32::MAX as i64).max(1) as i32;
        (d, (days_left - d).max(0))
    } else {
        (days_left, 0)
    };

    BudgetPlan {
        effective_used_bytes: safe_used,
        remaining_bytes: remaining,
        days_left,
        days_until_empty,
        runs_out_early_days,
        daily_allowance_bytes: daily_allow,
        level,
    }
}

pub fn step_down_cap(base_mbps: f64, level: &str) -> f64 {
    let base = if base_mbps.is_finite() && base_mbps > 0.0 { base_mbps } else { CAP_480P };
    match level {
        "save_hard" => base.min(CAP_240P),
        "slow_down" => base.min(CAP_360P),
        _ => base,
    }
}
