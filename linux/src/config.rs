use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

pub const DEFAULT_CAP_GB: f64 = 250.0;
pub const DEFAULT_RENEWAL_DAY: u32 = 1;
pub const DEFAULT_DNS_LISTEN: &str = "127.0.0.1:53";
pub const DEFAULT_PAC_LISTEN: &str = "127.0.0.1:18881";
pub const DEFAULT_DASHBOARD_LISTEN: &str = "127.0.0.1:18882";
pub const MAX_CONFIG_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub version: u32,
    pub data_dir: String,
    pub cap_gb: f64,
    pub renewal_day: u32,
    pub profile: String,
    pub dns_enabled: bool,
    pub dns_listen_addr: String,
    pub dns_extra_listen_addr: String,
    pub dns_upstreams: Vec<String>,
    pub dns_blocklist_preset: String,
    pub lan_dns_enabled: bool,
    pub pac_enabled: bool,
    pub pac_listen_addr: String,
    pub pac_cap_mbps: f64,
    pub bulk_cap_mbps: f64,
    pub social_video: bool,
    pub custom_video_domains: Vec<String>,
    pub auto_quality: bool,
    pub study_mode: bool,
    pub pause_for_games: bool,
    pub hourly_cap_gb: f64,
    pub household_offset_bytes: i64,
    pub household_offset_cycle: String,
    pub dashboard_listen_addr: String,
    pub adapters: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: 1,
            data_dir: default_data_dir().to_string_lossy().to_string(),
            cap_gb: DEFAULT_CAP_GB,
            renewal_day: DEFAULT_RENEWAL_DAY,
            profile: "max-saver".to_string(),
            dns_enabled: true,
            dns_listen_addr: DEFAULT_DNS_LISTEN.to_string(),
            dns_extra_listen_addr: "[::1]:53".to_string(),
            dns_upstreams: vec![
                "https://8.8.8.8/dns-query".to_string(),
                "https://8.8.4.4/dns-query".to_string(),
                "https://1.1.1.1/dns-query".to_string(),
            ],
            dns_blocklist_preset: "hagezi-pro-plus".to_string(),
            lan_dns_enabled: false,
            pac_enabled: true,
            pac_listen_addr: DEFAULT_PAC_LISTEN.to_string(),
            pac_cap_mbps: 2.0,
            bulk_cap_mbps: 8.0,
            social_video: true,
            custom_video_domains: Vec::new(),
            auto_quality: true,
            study_mode: false,
            pause_for_games: false,
            hourly_cap_gb: 3.0,
            household_offset_bytes: 0,
            household_offset_cycle: String::new(),
            dashboard_listen_addr: DEFAULT_DASHBOARD_LISTEN.to_string(),
            adapters: Vec::new(),
        }
    }
}

pub fn default_data_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("fibersaver");
        }
    }
    if is_root() {
        return PathBuf::from("/var/lib/fibersaver");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".local/share/fibersaver");
    }
    PathBuf::from("/tmp/fibersaver")
}

pub fn default_config_path() -> PathBuf {
    if is_root() {
        return PathBuf::from("/etc/fibersaver/config.json");
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("fibersaver/config.json");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".config/fibersaver/config.json");
    }
    default_data_dir().join("config.json")
}

fn is_root() -> bool {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2))
                .and_then(|u| u.parse::<u32>().ok())
        })
        == Some(0)
}

impl Config {
    pub fn db_path(&self) -> PathBuf {
        Path::new(&self.data_dir).join("fibersaver.db")
    }
    pub fn blocklist_path(&self) -> PathBuf {
        Path::new(&self.data_dir).join("lists/blocklist.txt")
    }
    pub fn blocklist_meta_path(&self) -> PathBuf {
        Path::new(&self.data_dir).join("lists/blocklist.meta.json")
    }
    pub fn resolv_backup_path(&self) -> PathBuf {
        Path::new(&self.data_dir).join("backups/resolv.conf.bak")
    }
    pub fn cap_bytes(&self) -> i64 {
        (self.cap_gb * 1_000_000_000.0) as i64
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!("unsupported config version {}", self.version));
        }
        if self.data_dir.trim().is_empty() {
            return Err("data_dir must not be empty".to_string());
        }
        if !self.cap_gb.is_finite() || self.cap_gb < 0.1 || self.cap_gb > 100_000.0 {
            return Err(format!("cap_gb must be 0.1..100000, got {}", self.cap_gb));
        }
        if !(1..=31).contains(&self.renewal_day) {
            return Err(format!("renewal_day must be 1..31, got {}", self.renewal_day));
        }
        if !self.pac_cap_mbps.is_finite() || self.pac_cap_mbps <= 0.0 || self.pac_cap_mbps > 10_000.0 {
            return Err("pac_cap_mbps must be between 0 and 10000".to_string());
        }
        if !self.bulk_cap_mbps.is_finite() || self.bulk_cap_mbps <= 0.0 || self.bulk_cap_mbps > 10_000.0 {
            return Err("bulk_cap_mbps must be between 0 and 10000".to_string());
        }
        if !self.hourly_cap_gb.is_finite() || self.hourly_cap_gb < 0.0 || self.hourly_cap_gb > 500.0 {
            return Err("hourly_cap_gb must be 0..500".to_string());
        }
        if self.dns_enabled {
            let sa = parse_addr(&self.dns_listen_addr)?;
            if sa.port() == 0 {
                return Err("dns_listen_addr port must be 1..65535".to_string());
            }
            if self.lan_dns_enabled && sa.ip().is_loopback() {
                return Err("lan_dns_enabled requires non-loopback dns_listen_addr".to_string());
            }
        }
        if self.pac_enabled {
            let sa = parse_addr(&self.pac_listen_addr)?;
            if sa.port() == 0 || !sa.ip().is_loopback() {
                return Err("pac_listen_addr must be a loopback address with port 1..65535".to_string());
            }
        }
        if !self.dashboard_listen_addr.trim().is_empty() {
            let sa = parse_addr(&self.dashboard_listen_addr)?;
            if sa.port() == 0 || !sa.ip().is_loopback() {
                return Err("dashboard_listen_addr must be a loopback address with port 1..65535".to_string());
            }
        }
        if !self.dns_extra_listen_addr.trim().is_empty() {
            let sa = parse_addr(&self.dns_extra_listen_addr)?;
            if sa.port() == 0 {
                return Err("dns_extra_listen_addr port must be 1..65535".to_string());
            }
        }
        for d in &self.custom_video_domains {
            let clean = d.trim().trim_end_matches('.').to_ascii_lowercase();
            let valid = !clean.is_empty()
                && !clean.starts_with('.')
                && !clean.contains("..")
                && clean.contains('.')
                && clean.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                && clean.split('.').all(|lbl| !lbl.is_empty() && !lbl.starts_with('-') && !lbl.ends_with('-'));
            if !valid {
                return Err(format!("invalid custom_video_domains entry '{d}'"));
            }
        }
        if !self.household_offset_cycle.is_empty() && !is_iso_date(&self.household_offset_cycle) {
            return Err(format!(
                "household_offset_cycle must be YYYY-MM-DD, got {}",
                self.household_offset_cycle
            ));
        }
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let meta = fs::symlink_metadata(path).map_err(|e| format!("read config: {e}"))?;
        if !meta.file_type().is_file() || meta.len() > MAX_CONFIG_BYTES {
            return Err("config must be a regular file under 256 KiB".to_string());
        }
        let mut f = fs::File::open(path).map_err(|e| format!("open config: {e}"))?;
        let fmeta = f.metadata().map_err(|e| format!("stat config: {e}"))?;
        if !fmeta.file_type().is_file() || fmeta.len() > MAX_CONFIG_BYTES {
            return Err("config must be a regular file under 256 KiB".to_string());
        }
        let mut buf = Vec::new();
        std::io::Read::by_ref(&mut f)
            .take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("read config: {e}"))?;
        if buf.len() as u64 > MAX_CONFIG_BYTES {
            return Err("config exceeds 256 KiB limit".to_string());
        }
        let slice = buf.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&buf);
        let cfg: Config = serde_json::from_slice(slice).map_err(|e| format!("parse config: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(dir).map_err(|e| format!("create config dir: {e}"))?;
        let mut data = serde_json::to_vec_pretty(self).map_err(|e| format!("marshal config: {e}"))?;
        data.push(b'\n');
        let tmp = dir.join(format!(".fibersaver-cfg-{}.tmp", std::process::id()));
        {
            let mut f = fs::File::create(&tmp).map_err(|e| format!("create temp config: {e}"))?;
            f.write_all(&data).map_err(|e| {
                let _ = fs::remove_file(&tmp);
                format!("write temp config: {e}")
            })?;
            f.sync_all().map_err(|e| {
                let _ = fs::remove_file(&tmp);
                format!("sync temp config: {e}")
            })?;
        }
        fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("commit config: {e}")
        })
    }

    pub fn apply_profile(&mut self, name: &str) -> Result<(), String> {
        let p = name.trim().to_ascii_lowercase();
        match p.as_str() {
            "max-saver" => {
                self.profile = p;
                self.pac_cap_mbps = 2.0;
                self.bulk_cap_mbps = 8.0;
                self.hourly_cap_gb = 3.0;
                self.auto_quality = true;
                self.social_video = true;
                self.study_mode = false;
                self.dns_blocklist_preset = "hagezi-pro-plus".to_string();
            }
            "we-home" => {
                self.profile = p;
                self.pac_cap_mbps = 2.0;
                self.bulk_cap_mbps = 8.0;
                self.hourly_cap_gb = 3.0;
                self.auto_quality = true;
                self.social_video = true;
                self.study_mode = false;
                self.dns_blocklist_preset = "hagezi-pro-plus".to_string();
            }
            "vodafone-hotspot" => {
                self.profile = p;
                self.pac_cap_mbps = 1.0;
                self.bulk_cap_mbps = 3.0;
                self.hourly_cap_gb = 1.5;
                self.auto_quality = true;
                self.social_video = true;
                self.study_mode = false;
            }
            "study" => {
                self.profile = p;
                self.pac_cap_mbps = 0.5;
                self.bulk_cap_mbps = 8.0;
                self.hourly_cap_gb = 1.5;
                self.auto_quality = false;
                self.social_video = true;
                self.study_mode = true;
                self.dns_blocklist_preset = "hagezi-pro-plus".to_string();
            }
            "balanced" => {
                self.profile = p;
                self.pac_cap_mbps = 3.5;
                self.bulk_cap_mbps = 8.0;
                self.hourly_cap_gb = 3.0;
                self.auto_quality = false;
                self.social_video = false;
                self.study_mode = false;
            }
            other => return Err(format!("unknown profile '{other}'")),
        }
        Ok(())
    }
}

fn parse_addr(s: &str) -> Result<SocketAddr, String> {
    let trimmed = s.trim();
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Ok(sa);
    }
    Err(format!("invalid IP:port address '{s}'"))
}

pub fn is_non_loopback_listen(addr: &str) -> bool {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return !sa.ip().is_loopback();
    }
    if let Some((h, _)) = trimmed.rsplit_once(':') {
        let clean = h.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
        if clean.is_empty() {
            return true;
        }
        if let Ok(ip) = clean.parse::<IpAddr>() {
            return !ip.is_loopback();
        }
        return clean != "localhost" && !clean.ends_with(".localhost");
    }
    false
}

fn is_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    if !b.iter().enumerate().all(|(i, &ch)| i == 4 || i == 7 || ch.is_ascii_digit()) {
        return false;
    }
    let y: u32 = s[0..4].parse().unwrap_or(0);
    let m: u32 = s[5..7].parse().unwrap_or(0);
    let d: u32 = s[8..10].parse().unwrap_or(0);
    y >= 1970 && (1..=12).contains(&m) && (1..=31).contains(&d)
}
