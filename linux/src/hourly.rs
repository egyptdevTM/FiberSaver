use std::collections::VecDeque;

pub const WINDOW_SEC: i64 = 3600;
pub const RELEASE_HYSTERESIS: f64 = 0.70;

#[derive(Debug, Clone, Default)]
pub struct HourlyStatus {
    pub hour_bytes: i64,
    pub burn_gb_per_hour: f64,
    pub cap_gb_per_hour: f64,
    pub brake_active: bool,
}

#[derive(Default)]
pub struct HourlyGuard {
    samples: VecDeque<(i64, i64)>,
    brake_active: bool,
}

impl HourlyGuard {
    pub fn record(&mut self, now_sec: i64, cumulative_bytes: i64, cap_gb: f64) -> HourlyStatus {
        let total = cumulative_bytes.max(0);
        if let Some(&(last_t, last_b)) = self.samples.back() {
            if total < last_b || now_sec < last_t {
                self.samples.clear();
                self.brake_active = false;
            }
        }
        self.samples.push_back((now_sec, total));
        let cutoff = now_sec - WINDOW_SEC;
        while self.samples.len() >= 2 && self.samples[1].0 < cutoff {
            self.samples.pop_front();
        }
        // Drop pre-sleep zero-delta baseline so post-wake runaway bursts trip immediately.
        while self.samples.len() >= 3 && self.samples[0].0 < cutoff && (self.samples[1].0 - self.samples[0].0) > WINDOW_SEC && self.samples[1].1 == self.samples[0].1 {
            self.samples.pop_front();
        }
        let mut hour_bytes = 0i64;
        if self.samples.len() >= 2 {
            let (t0, b0) = self.samples[0];
            let (t1, b1) = *self.samples.back().unwrap();
            let raw = b1 - b0;
            if raw > 0 {
                let span = (t1 - t0).max(1);
                if span > WINDOW_SEC {
                    let scaled = (raw as f64) * (WINDOW_SEC as f64 / span as f64);
                    hour_bytes = scaled.min(i64::MAX as f64) as i64;
                } else {
                    hour_bytes = raw;
                }
            }
        }
        let burn_gb = hour_bytes as f64 / 1_000_000_000.0;
        if !cap_gb.is_finite() || cap_gb <= 0.0 {
            self.brake_active = false;
            return HourlyStatus { hour_bytes, burn_gb_per_hour: burn_gb, cap_gb_per_hour: 0.0, brake_active: false };
        }
        let cap_bytes = cap_gb * 1_000_000_000.0;
        if !self.brake_active && hour_bytes as f64 >= cap_bytes {
            self.brake_active = true;
        } else if self.brake_active && (hour_bytes as f64) < cap_bytes * RELEASE_HYSTERESIS {
            self.brake_active = false;
        }
        HourlyStatus {
            hour_bytes,
            burn_gb_per_hour: burn_gb,
            cap_gb_per_hour: cap_gb,
            brake_active: self.brake_active,
        }
    }
}
