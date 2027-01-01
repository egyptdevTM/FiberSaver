use std::fs;
use std::path::Path;

pub fn systemd_unit(bin_path: &str, cfg_path: &str) -> String {
    format!(
        "[Unit]\n\
Description=FiberSaver Bandwidth Saver (Linux Rust Edition)\n\
After=network-online.target\n\
Wants=network-online.target\n\n\
[Service]\n\
Type=simple\n\
ExecStart=\"{bin_path}\" serve --config \"{cfg_path}\"\n\
ExecStopPost=\"{bin_path}\" recover --config \"{cfg_path}\"\n\
Restart=on-failure\n\
RestartSec=5\n\
MemoryMax=48M\n\
NoNewPrivileges=true\n\
PrivateTmp=true\n\
ProtectHome=read-only\n\
ProtectSystem=strict\n\
ReadWritePaths=/var/lib/fibersaver /etc/fibersaver /etc/resolv.conf\n\
AmbientCapabilities=CAP_NET_BIND_SERVICE\n\
CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n\n\
[Install]\n\
WantedBy=multi-user.target\n"
    )
}

/// Safely backs up /etc/resolv.conf before optional local DNS routing.
pub fn backup_resolv_conf(backup_path: &Path) -> Result<(), String> {
    let src = Path::new("/etc/resolv.conf");
    if backup_path.exists() {
        return Ok(());
    }
    if let Some(dir) = backup_path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("create backup dir: {e}"))?;
    }
    let content = fs::read(src).map_err(|e| format!("read /etc/resolv.conf: {e}"))?;
    fs::write(backup_path, content).map_err(|e| format!("write resolv backup: {e}"))
}

pub fn restore_resolv_conf(backup_path: &Path) -> Result<bool, String> {
    if !backup_path.exists() {
        return Ok(false);
    }
    if let Ok(meta) = fs::symlink_metadata("/etc/resolv.conf") {
        if meta.file_type().is_symlink() {
            let _ = fs::remove_file(backup_path);
            return Err("/etc/resolv.conf is a symlink (likely systemd-resolved); skipped raw overwrite".to_string());
        }
    }
    let data = fs::read(backup_path).map_err(|e| format!("read resolv backup: {e}"))?;
    fs::write("/etc/resolv.conf", data).map_err(|e| format!("restore /etc/resolv.conf: {e}"))?;
    let _ = fs::remove_file(backup_path);
    Ok(true)
}
