#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::net::IpAddr;
#[cfg(target_os = "linux")]
use crate::state::DnsBackup;
#[cfg(target_os = "linux")]
use std::collections::HashSet;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::os::unix::fs::symlink;
#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::Command;

#[cfg(target_os = "linux")]
const RESOLVED_DROPIN_DIR: &str = "/etc/systemd/resolved.conf.d";
#[cfg(target_os = "linux")]
const RESOLVED_DROPIN_FILE: &str = "/etc/systemd/resolved.conf.d/99-ppnet.conf";
#[cfg(target_os = "linux")]
const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";

/// Parses `nameserver <ip>` lines from a resolv.conf file.
pub fn parse_resolv_conf_ips(content: &str) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("nameserver") {
            let token = rest.split_whitespace().next().unwrap_or("");
            if let Ok(ip) = token.parse::<IpAddr>() {
                ips.push(ip);
            }
        }
    }
    ips
}

/// Parses `resolvectl dns` output into `(link_name, Vec<IpAddr>)` pairs (excluding loopback/virtual container bridges).
/// Example lines:
///   Global:
///   Link 2 (enp0s3): 192.168.1.1 223.5.5.5
///   Link 3 (wlp2s0): 10.0.0.1 fe80::1%wlp2s0
pub fn parse_resolvectl_dns(output: &str) -> Vec<(String, Vec<IpAddr>)> {
    let mut result = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Link ") {
            if let Some(open) = rest.find('(') {
                if let Some(close) = rest[open + 1..].find(')') {
                    let link_name = rest[open + 1..open + 1 + close].trim();
                    if should_skip_link(link_name) {
                        continue;
                    }
                    let after_colon = rest[open + 1 + close + 1..]
                        .split_once(':')
                        .map(|(_, rhs)| rhs)
                        .unwrap_or("");
                    let mut ips = Vec::new();
                    for tok in after_colon.split_whitespace() {
                        // Strip optional systemd-resolved `#sni` or `%scope`
                        let clean = tok.split('#').next().unwrap_or(tok);
                        if let Ok(ip) = clean.parse::<IpAddr>() {
                            ips.push(ip);
                        }
                    }
                    result.push((link_name.to_string(), ips));
                }
            }
        }
    }
    result
}

fn should_skip_link(name: &str) -> bool {
    name.is_empty()
        || name == "lo"
        || name.starts_with("docker")
        || name.starts_with("veth")
        || name.starts_with("br-")
        || name.starts_with("virbr")
}

#[cfg(target_os = "linux")]
pub fn is_systemd_resolved_active() -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", "systemd-resolved"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
pub fn detect_upstream_dns(fallback: &[IpAddr]) -> Vec<IpAddr> {
    let mut upstreams = Vec::new();
    let mut seen = HashSet::new();

    // 1. Real upstream resolv.conf maintained by systemd-resolved (Ubuntu 20.04/22.04/24.04)
    if let Ok(content) = fs::read_to_string("/run/systemd/resolve/resolv.conf") {
        for ip in parse_resolv_conf_ips(&content) {
            if !ip.is_loopback() && !ip.is_unspecified() && seen.insert(ip) {
                upstreams.push(ip);
            }
        }
    }

    // 2. resolvectl dns per-link servers
    if let Ok(out) = Command::new("resolvectl").arg("dns").output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for (_, ips) in parse_resolvectl_dns(&text) {
                for ip in ips {
                    if !ip.is_loopback() && !ip.is_unspecified() && seen.insert(ip) {
                        upstreams.push(ip);
                    }
                }
            }
        }
    }

    // 3. /etc/resolv.conf fallback
    if upstreams.is_empty() {
        if let Ok(content) = fs::read_to_string(RESOLV_CONF_PATH) {
            for ip in parse_resolv_conf_ips(&content) {
                if !ip.is_loopback() && !ip.is_unspecified() && seen.insert(ip) {
                    upstreams.push(ip);
                }
            }
        }
    }

    for &fb in fallback {
        if !fb.is_loopback() && !fb.is_unspecified() && seen.insert(fb) {
            upstreams.push(fb);
        }
    }

    upstreams
}

#[cfg(target_os = "linux")]
pub fn snapshot_all_dns() -> Result<Vec<DnsBackup>, String> {
    let mut backups = Vec::new();

    if is_systemd_resolved_active() {
        let out = Command::new("resolvectl")
            .arg("dns")
            .output()
            .map_err(|e| format!("执行 resolvectl dns 失败: {}", e))?;
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for (link, ips) in parse_resolvectl_dns(&text) {
                let servers = if ips.is_empty() {
                    None
                } else {
                    Some(ips.into_iter().map(|ip| ip.to_string()).collect())
                };
                backups.push(DnsBackup {
                    service: format!("resolved:{}", link),
                    servers,
                });
            }
        }
        // Always record resolved global drop-in marker even if no active link had DNS yet
        if backups.is_empty() {
            backups.push(DnsBackup {
                service: "resolved:__global__".to_string(),
                servers: None,
            });
        }

        // If /etc/resolv.conf is customized (not pointing to 127.0.0.53 or 127.0.0.1), back it up too
        if let Ok(content) = fs::read_to_string(RESOLV_CONF_PATH) {
            let ips = parse_resolv_conf_ips(&content);
            let uses_local_stub = ips.iter().any(|ip| ip.is_loopback());
            if !uses_local_stub {
                if let Some(rc_backup) = snapshot_resolv_conf() {
                    backups.push(rc_backup);
                }
            }
        }
        return Ok(backups);
    }

    if let Some(rc_backup) = snapshot_resolv_conf() {
        backups.push(rc_backup);
    } else {
        backups.push(DnsBackup {
            service: "resolv.conf:empty".to_string(),
            servers: None,
        });
    }
    Ok(backups)
}

#[cfg(target_os = "linux")]
fn snapshot_resolv_conf() -> Option<DnsBackup> {
    let path = Path::new(RESOLV_CONF_PATH);
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        let target = fs::read_link(path).ok()?;
        Some(DnsBackup {
            service: "resolv.conf:symlink".to_string(),
            servers: Some(vec![target.to_string_lossy().to_string()]),
        })
    } else {
        let content = fs::read_to_string(path).ok()?;
        let lines: Vec<String> = content.lines().map(|l| l.to_string()).collect();
        Some(DnsBackup {
            service: "resolv.conf:file".to_string(),
            servers: Some(lines),
        })
    }
}

#[cfg(target_os = "linux")]
pub fn switch_all_dns_to_local(backups: &[DnsBackup], local_dns_ip: &str) -> Result<(), String> {
    let has_resolved = backups.iter().any(|b| b.service.starts_with("resolved:"));
    let has_resolv_conf = backups.iter().any(|b| b.service.starts_with("resolv.conf:"));

    if has_resolved {
        fs::create_dir_all(RESOLVED_DROPIN_DIR)
            .map_err(|e| format!("创建 {} 失败: {}", RESOLVED_DROPIN_DIR, e))?;
        let dropin = format!(
            "# Managed by ppnet - do not edit manually\n[Resolve]\nDNS={}\nFallbackDNS=\nDNSSEC=no\nDNSOverTLS=no\n",
            local_dns_ip
        );
        fs::write(RESOLVED_DROPIN_FILE, dropin)
            .map_err(|e| format!("写入 {} 失败: {}", RESOLVED_DROPIN_FILE, e))?;

        let _ = Command::new("systemctl")
            .args(["reload-or-restart", "systemd-resolved"])
            .output();

        for b in backups {
            if let Some(link) = b.service.strip_prefix("resolved:") {
                if link == "__global__" {
                    continue;
                }
                let dns_out = Command::new("resolvectl")
                    .args(["dns", link, local_dns_ip])
                    .output();
                if let Ok(o) = dns_out {
                    if !o.status.success() {
                        eprintln!(
                            "[ppnet] WARN resolvectl dns {} {} 失败: {}",
                            link,
                            local_dns_ip,
                            String::from_utf8_lossy(&o.stderr).trim()
                        );
                    }
                }
                let _ = Command::new("resolvectl")
                    .args(["domain", link, "~."])
                    .output();
            }
        }
    }

    if has_resolv_conf {
        write_local_resolv_conf(local_dns_ip)?;
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn write_local_resolv_conf(local_dns_ip: &str) -> Result<(), String> {
    let path = Path::new(RESOLV_CONF_PATH);
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            let _ = fs::remove_file(path);
        }
    }
    let content = format!(
        "# Managed by ppnet - do not edit manually\nnameserver {}\n",
        local_dns_ip
    );
    fs::write(path, content)
        .map_err(|e| format!("写入 {} 失败: {}", RESOLV_CONF_PATH, e))?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn restore_all_dns(backups: &[DnsBackup]) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut touched_resolved = false;

    if Path::new(RESOLVED_DROPIN_FILE).exists() {
        if let Err(e) = fs::remove_file(RESOLVED_DROPIN_FILE) {
            warnings.push(format!("删除 {} 失败: {}", RESOLVED_DROPIN_FILE, e));
        }
        touched_resolved = true;
    }

    for b in backups {
        if let Some(link) = b.service.strip_prefix("resolved:") {
            touched_resolved = true;
            if link == "__global__" {
                continue;
            }
            let rev = Command::new("resolvectl").args(["revert", link]).output();
            let reverted_ok = rev.map(|o| o.status.success()).unwrap_or(false);
            if !reverted_ok {
                if let Some(ref servers) = b.servers {
                    if !servers.is_empty() {
                        let mut cmd = Command::new("resolvectl");
                        cmd.args(["dns", link]);
                        cmd.args(servers);
                        let _ = cmd.output();
                    }
                }
            }
        } else if b.service == "resolv.conf:symlink" {
            if let Some(target) = b.servers.as_ref().and_then(|v| v.first()) {
                let _ = fs::remove_file(RESOLV_CONF_PATH);
                if let Err(e) = symlink(target, RESOLV_CONF_PATH) {
                    warnings.push(format!("恢复 /etc/resolv.conf 符号链接失败: {}", e));
                }
            }
        } else if b.service == "resolv.conf:file" {
            if let Some(ref lines) = b.servers {
                let mut text = lines.join("\n");
                if !text.ends_with('\n') && !text.is_empty() {
                    text.push('\n');
                }
                if let Err(e) = fs::write(RESOLV_CONF_PATH, text) {
                    warnings.push(format!("恢复 /etc/resolv.conf 失败: {}", e));
                }
            }
        }
    }

    if touched_resolved {
        let _ = Command::new("systemctl")
            .args(["reload-or-restart", "systemd-resolved"])
            .output();
    }

    warnings
}

#[cfg(target_os = "linux")]
pub fn emergency_reset_dns() -> Vec<String> {
    let mut warnings = Vec::new();
    if Path::new(RESOLVED_DROPIN_FILE).exists() {
        if let Err(e) = fs::remove_file(RESOLVED_DROPIN_FILE) {
            warnings.push(format!("删除 {} 失败: {}", RESOLVED_DROPIN_FILE, e));
        }
    }
    if is_systemd_resolved_active() {
        if let Ok(out) = Command::new("resolvectl").arg("dns").output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for (link, _) in parse_resolvectl_dns(&text) {
                    let _ = Command::new("resolvectl").args(["revert", &link]).output();
                }
            }
        }
        let _ = Command::new("systemctl")
            .args(["reload-or-restart", "systemd-resolved"])
            .output();
    } else if let Ok(content) = fs::read_to_string(RESOLV_CONF_PATH) {
        if content.contains("Managed by ppnet") {
            let stub = Path::new("/run/systemd/resolve/stub-resolv.conf");
            if stub.exists() {
                let _ = fs::remove_file(RESOLV_CONF_PATH);
                let _ = symlink("../run/systemd/resolve/stub-resolv.conf", RESOLV_CONF_PATH);
            } else {
                let _ = fs::write(
                    RESOLV_CONF_PATH,
                    "nameserver 223.5.5.5\nnameserver 8.8.8.8\n",
                );
            }
        }
    }
    warnings
}

#[cfg(target_os = "linux")]
pub fn flush_dns_cache() {
    let _ = Command::new("resolvectl").arg("flush-caches").output();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_resolv_conf_and_resolvectl() {
        let rc = "# generated\nnameserver 192.168.10.1\nnameserver 223.5.5.5\nnameserver 127.0.0.53\n";
        let ips = parse_resolv_conf_ips(rc);
        assert_eq!(ips.len(), 3);
        assert_eq!(ips[0], "192.168.10.1".parse::<IpAddr>().unwrap());

        let rctl = r#"
Global:
Link 2 (enp0s3): 192.168.10.1 223.5.5.5
Link 3 (wlp2s0): 10.0.0.1
Link 4 (docker0): 172.17.0.1
Link 1 (lo):
"#;
        let links = parse_resolvectl_dns(rctl);
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].0, "enp0s3");
        assert_eq!(links[0].1.len(), 2);
        assert_eq!(links[1].0, "wlp2s0");
        assert_eq!(links[1].1, vec!["10.0.0.1".parse::<IpAddr>().unwrap()]);
    }
}
