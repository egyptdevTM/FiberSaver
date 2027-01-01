use crate::netguard::is_virtual_iface_name;
use std::collections::HashMap;
use std::fs;

#[derive(Debug, Clone, Default)]
pub struct NicCounter {
    pub iface: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Reads cumulative hardware WAN interface counters from /proc/net/dev.
pub fn read_proc_net_dev(allow_list: &[String]) -> Result<Vec<NicCounter>, String> {
    let text = fs::read_to_string("/proc/net/dev").map_err(|e| format!("read /proc/net/dev: {e}"))?;
    Ok(parse_proc_net_dev(&text, allow_list))
}

pub fn parse_proc_net_dev(text: &str, allow_list: &[String]) -> Vec<NicCounter> {
    let mut out = Vec::new();
    for line in text.lines().skip(2) {
        let Some((name_raw, rest)) = line.split_once(':') else { continue };
        let name = name_raw.trim();
        if name.is_empty() {
            continue;
        }
        if !allow_list.is_empty() {
            if !allow_list.iter().any(|a| a.eq_ignore_ascii_case(name)) {
                continue;
            }
        } else if is_virtual_iface_name(name) {
            continue;
        }
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let rx = cols[0].parse::<u64>().unwrap_or(0);
        let tx = cols[8].parse::<u64>().unwrap_or(0);
        if rx == 0 && tx == 0 && allow_list.is_empty() {
            continue;
        }
        out.push(NicCounter { iface: name.to_string(), rx_bytes: rx, tx_bytes: tx });
    }
    out
}

pub fn compute_deltas(prev: &HashMap<String, (u64, u64)>, cur: &[NicCounter]) -> (i64, i64, HashMap<String, (u64, u64)>) {
    let mut rx_delta = 0u64;
    let mut tx_delta = 0u64;
    let mut next = HashMap::with_capacity(cur.len());
    for c in cur {
        if let Some(&(prx, ptx)) = prev.get(&c.iface) {
            // Handle counter reset on NIC bounce cleanly without negative wrap.
            rx_delta = rx_delta.saturating_add(c.rx_bytes.saturating_sub(prx));
            tx_delta = tx_delta.saturating_add(c.tx_bytes.saturating_sub(ptx));
        }
        next.insert(c.iface.clone(), (c.rx_bytes, c.tx_bytes));
    }
    let rx_i = rx_delta.min(i64::MAX as u64) as i64;
    let tx_i = tx_delta.min(i64::MAX as u64) as i64;
    (rx_i, tx_i, next)
}
