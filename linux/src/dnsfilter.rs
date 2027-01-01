use crate::https_client::HttpsClient;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;
use std::path::Path;
use std::sync::RwLock;
use std::time::Duration;

pub const FIREFOX_CANARY: &str = "use-application-dns.net";
pub const MAX_LIST_BYTES: usize = 32 * 1024 * 1024;
pub const STUDY_MODE_DOMAINS: &[&str] = &[
    "tiktok.com", "tiktokcdn.com", "instagram.com", "facebook.com",
    "fb.com", "twitch.tv", "x.com", "twitter.com",
];

pub fn preset_url(preset: &str) -> Result<&'static str, String> {
    match preset.trim().to_ascii_lowercase().as_str() {
        "hagezi-pro" => Ok("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt"),
        "hagezi-pro-plus" | "" => Ok("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt"),
        "hagezi-ultimate" => Ok("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/ultimate.txt"),
        "hagezi-tif" => Ok("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt"),
        "oisd-big" => Ok("https://big.oisd.nl/"),
        other => Err(format!("unknown blocklist preset '{other}'")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Forward,
    BypassLan,
    BlockList,
    BlockCanary,
}

#[derive(Default)]
struct RuleSet {
    blocked: Vec<Box<str>>,
    allowed: Vec<Box<str>>,
    extra: Vec<Box<str>>,
}

impl RuleSet {
    fn contains(list: &[Box<str>], dom: &str) -> bool {
        list.binary_search_by(|s| s.as_ref().cmp(dom)).is_ok()
    }
    fn matches_suffix(list: &[Box<str>], dom: &str) -> bool {
        if list.is_empty() || dom.is_empty() {
            return false;
        }
        let mut cur = dom;
        loop {
            if Self::contains(list, cur) {
                return true;
            }
            match cur.find('.') {
                Some(idx) if cur[idx + 1..].contains('.') => cur = &cur[idx + 1..],
                _ => return false,
            }
        }
    }
}

pub struct DnsFilter {
    rules: RwLock<RuleSet>,
    block_canary: bool,
}

impl DnsFilter {
    pub fn new(block_canary: bool) -> Self {
        Self {
            rules: RwLock::new(RuleSet::default()),
            block_canary,
        }
    }

    pub fn stats(&self) -> (usize, usize) {
        let g = self.rules.read().unwrap();
        (g.blocked.len(), g.allowed.len())
    }

    pub fn set_extra_blocked(&self, domains: &[&str]) {
        let mut v: Vec<Box<str>> = domains
            .iter()
            .filter_map(|d| normalize_domain(d).map(|s| s.into_boxed_str()))
            .collect();
        v.sort();
        v.dedup();
        self.rules.write().unwrap().extra = v;
    }

    pub fn check(&self, raw_domain: &str) -> Action {
        let trimmed = raw_domain.trim().trim_matches('.').to_ascii_lowercase();
        if trimmed == "local" || trimmed == "home.arpa" {
            return Action::BypassLan;
        }
        let dom = match normalize_domain(&trimmed) {
            Some(d) => d,
            None => return Action::Forward,
        };
        if dom.ends_with(".local") || dom.ends_with(".home.arpa") {
            return Action::BypassLan;
        }
        let g = self.rules.read().unwrap();
        if self.block_canary && dom == FIREFOX_CANARY {
            return Action::BlockCanary;
        }
        if RuleSet::matches_suffix(&g.extra, &dom) {
            return Action::BlockList;
        }
        if RuleSet::matches_suffix(&g.allowed, &dom) {
            return Action::Forward;
        }
        if RuleSet::matches_suffix(&g.blocked, &dom) {
            return Action::BlockList;
        }
        Action::Forward
    }

    pub fn load_file(&self, path: &Path) -> Result<(usize, usize), String> {
        let f = fs::File::open(path).map_err(|e| format!("open blocklist: {e}"))?;
        let reader = BufReader::with_capacity(64 * 1024, f);
        let mut raw_block = Vec::new();
        let mut raw_allow = Vec::new();
        for line in reader.lines() {
            let line = line.map_err(|e| format!("read blocklist: {e}"))?;
            if let Some((is_block, dom)) = parse_line(&line) {
                if is_block {
                    raw_block.push(dom.into_boxed_str());
                } else {
                    raw_allow.push(dom.into_boxed_str());
                }
            }
        }
        if raw_block.is_empty() {
            return Ok((0, 0));
        }
        raw_block.sort();
        raw_block.dedup();
        raw_allow.sort();
        raw_allow.dedup();
        let bc = raw_block.len();
        let ac = raw_allow.len();
        let mut g = self.rules.write().unwrap();
        g.blocked = raw_block;
        g.allowed = raw_allow;
        Ok((bc, ac))
    }

    pub fn fetch_preset(preset: &str, dest: &Path, meta_path: &Path) -> Result<(bool, usize), String> {
        let url = preset_url(preset)?;
        let prev: Option<ListMeta> = fs::read_to_string(meta_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok());
        let mut hdrs = Vec::new();
        if let Some(ref m) = prev {
            if m.url == url && dest.exists() {
                if !m.etag.is_empty() {
                    hdrs.push(("If-None-Match", m.etag.as_str()));
                }
                if !m.last_modified.is_empty() {
                    hdrs.push(("If-Modified-Since", m.last_modified.as_str()));
                }
            }
        }
        let client = HttpsClient::new(Duration::from_secs(25))?;
        let resp = client.get(url, &hdrs, MAX_LIST_BYTES, 5)?;
        if resp.status == 304 {
            return Ok((false, dest.metadata().map(|m| m.len() as usize).unwrap_or(0)));
        }
        if resp.status != 200 {
            return Err(format!("blocklist HTTP {}", resp.status));
        }
        if let Some(ct) = resp.headers.get("content-type") {
            let low = ct.to_ascii_lowercase();
            if low.contains("text/html") || low.contains("application/json") {
                return Err(format!("unexpected blocklist content-type '{ct}'"));
            }
        }
        let text = std::str::from_utf8(&resp.body).map_err(|_| "blocklist is not valid UTF-8".to_string())?;
        let has_rule = text.lines().any(|l| matches!(parse_line(l), Some((true, _))));
        if !has_rule {
            return Err("blocklist contained zero valid rules".to_string());
        }
        let dir = dest.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(dir).map_err(|e| format!("create lists dir: {e}"))?;
        let tmp = dir.join(format!(".blocklist-{}.tmp", std::process::id()));
        {
            let mut f = fs::File::create(&tmp).map_err(|e| format!("create temp list: {e}"))?;
            f.write_all(&resp.body).map_err(|e| {
                let _ = fs::remove_file(&tmp);
                format!("write temp list: {e}")
            })?;
            f.sync_all().map_err(|e| {
                let _ = fs::remove_file(&tmp);
                format!("sync temp list: {e}")
            })?;
        }
        fs::rename(&tmp, dest).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("commit list: {e}")
        })?;
        let meta = ListMeta {
            url: url.to_string(),
            etag: resp.headers.get("etag").cloned().unwrap_or_default(),
            last_modified: resp.headers.get("last-modified").cloned().unwrap_or_default(),
        };
        if let Ok(raw) = serde_json::to_vec_pretty(&meta) {
            let _ = fs::write(meta_path, raw);
        }
        Ok((true, resp.body.len()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ListMeta {
    url: String,
    #[serde(default)]
    etag: String,
    #[serde(default)]
    last_modified: String,
}

pub fn parse_line(raw: &str) -> Option<(bool, String)> {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('!') || line.starts_with('#') || line.starts_with('[') {
        return None;
    }
    if let Some(rest) = line.strip_prefix("@@||") {
        return extract_adblock_domain(rest).map(|d| (false, d));
    }
    if let Some(rest) = line.strip_prefix("||") {
        return extract_adblock_domain(rest).map(|d| (true, d));
    }
    if line.starts_with("0.0.0.0 ")
        || line.starts_with("0.0.0.0\t")
        || line.starts_with("127.0.0.1 ")
        || line.starts_with("127.0.0.1\t")
        || line.starts_with(":: ")
        || line.starts_with("::\t")
        || line.starts_with("::1 ")
        || line.starts_with("::1\t")
    {
        let no_comment = line.split('#').next().unwrap_or("");
        let mut parts = no_comment.split_whitespace();
        let _ip = parts.next()?;
        let dom_raw = parts.next()?;
        if dom_raw.parse::<IpAddr>().is_ok() {
            return None;
        }
        let d = normalize_domain(dom_raw)?;
        if d == "localhost" {
            return None;
        }
        return Some((true, d));
    }
    if !line.contains([' ', '/', '\\', '$', '*', '?', '=', ':', ';', '#', '@']) && line.parse::<IpAddr>().is_err() {
        return normalize_domain(line).map(|d| (true, d));
    }
    None
}

fn extract_adblock_domain(rest: &str) -> Option<String> {
    if rest.contains('/') || rest.contains('*') {
        return None;
    }
    let mut dom = rest;
    if let Some(idx) = rest.find('$') {
        let mod_str = rest[idx + 1..].trim().to_ascii_lowercase();
        if mod_str.is_empty() {
            return None;
        }
        for part in mod_str.split(',') {
            match part.trim() {
                "important" | "all" | "third-party" | "3p" | "document" | "doc" => {}
                _ => return None,
            }
        }
        dom = &rest[..idx];
    }
    if let Some(caret) = dom.find('^') {
        if caret != dom.len() - 1 {
            return None;
        }
        dom = &dom[..caret];
    }
    if dom.parse::<IpAddr>().is_ok() {
        return None;
    }
    normalize_domain(dom)
}

pub fn normalize_domain(s: &str) -> Option<String> {
    let low = s.trim().trim_matches('.').to_ascii_lowercase();
    if low.is_empty() || !low.contains('.') || low.contains(char::is_whitespace) || low.contains(':') {
        return None;
    }
    Some(low)
}
