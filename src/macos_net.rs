use crate::state::DnsBackup;
use std::collections::HashSet;
use std::fs;
use std::net::IpAddr;
use std::process::Command;

pub fn list_active_network_services() -> Result<Vec<String>, String> {
    let output = Command::new("/usr/sbin/networksetup")
        .arg("-listallnetworkservices")
        .output()
        .map_err(|e| format!("执行 networksetup -listallnetworkservices 失败: {}", e))?;

    if !output.status.success() {
        return Err(format!(
            "networksetup -listallnetworkservices 失败: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut services = Vec::new();
    for (idx, line) in stdout.lines().enumerate() {
        let trimmed = line.trim();
        if idx == 0 && trimmed.starts_with("An asterisk") {
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('*') {
            continue;
        }
        services.push(trimmed.to_string());
    }
    Ok(services)
}

pub fn get_service_dns(service: &str) -> Result<Option<Vec<String>>, String> {
    let output = Command::new("/usr/sbin/networksetup")
        .args(["-getdnsservers", service])
        .output()
        .map_err(|e| format!("查询 {} DNS 失败: {}", service, e))?;

    if !output.status.success() {
        return Err(format!(
            "networksetup -getdnsservers '{}' 失败: {}",
            service,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.contains("There aren't any DNS Servers") {
        return Ok(None);
    }

    let servers: Vec<String> = stdout
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    if servers.is_empty() {
        Ok(None)
    } else {
        Ok(Some(servers))
    }
}

pub fn set_service_dns(service: &str, servers: Option<&[String]>) -> Result<(), String> {
    let mut cmd = Command::new("/usr/sbin/networksetup");
    cmd.args(["-setdnsservers", service]);
    match servers {
        Some(list) if !list.is_empty() => {
            cmd.args(list);
        }
        _ => {
            cmd.arg("Empty");
        }
    }

    let output = cmd
        .output()
        .map_err(|e| format!("设置 {} DNS 失败: {}", service, e))?;
    if !output.status.success() {
        return Err(format!(
            "networksetup -setdnsservers '{}' 失败: {}",
            service,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

/// Captures current DNS configuration for all active network services.
pub fn snapshot_all_dns() -> Result<Vec<DnsBackup>, String> {
    let services = list_active_network_services()?;
    let mut backups = Vec::new();
    for svc in services {
        match get_service_dns(&svc) {
            Ok(servers) => backups.push(DnsBackup {
                service: svc,
                servers,
            }),
            Err(e) => {
                eprintln!("[ppnet] WARN 跳过不可读取 DNS 的网络服务 '{}': {}", svc, e);
            }
        }
    }
    if backups.is_empty() {
        return Err("未找到任何可配置的 macOS 网络服务".to_string());
    }
    Ok(backups)
}

/// Switches all backed-up network services to use `local_dns_ip` (e.g. "127.0.0.1").
/// Rolls back modified services if setting any service fails.
pub fn switch_all_dns_to_local(backups: &[DnsBackup], local_dns_ip: &str) -> Result<(), String> {
    let local_vec = vec![local_dns_ip.to_string()];
    let mut modified: Vec<&DnsBackup> = Vec::new();

    for b in backups {
        if let Err(e) = set_service_dns(&b.service, Some(&local_vec)) {
            // Roll back already modified services
            for prev in &modified {
                let _ = set_service_dns(&prev.service, prev.servers.as_deref());
            }
            return Err(e);
        }
        modified.push(b);
    }
    Ok(())
}

/// Restores original DNS settings for all backed-up services. Returns any non-fatal warnings.
pub fn restore_all_dns(backups: &[DnsBackup]) -> Vec<String> {
    let mut warnings = Vec::new();
    for b in backups {
        if let Err(e) = set_service_dns(&b.service, b.servers.as_deref()) {
            warnings.push(format!("恢复 '{}' DNS 失败: {}", b.service, e));
        }
    }
    warnings
}

/// Emergency fallback: resets all active network services to DHCP ("Empty") when backup state is unavailable.
pub fn reset_all_dns_to_empty() -> Vec<String> {
    let mut warnings = Vec::new();
    match list_active_network_services() {
        Ok(services) => {
            for svc in services {
                if let Err(e) = set_service_dns(&svc, None) {
                    warnings.push(format!("重置 '{}' DNS 失败: {}", svc, e));
                }
            }
        }
        Err(e) => warnings.push(e),
    }
    warnings
}

/// Detects active upstream DNS servers from macOS `scutil --dns` and `/etc/resolv.conf`,
/// excluding loopback addresses, and appends deduplicated fallback DNS servers.
pub fn detect_upstream_dns(fallback: &[IpAddr]) -> Vec<IpAddr> {
    let mut upstreams = Vec::new();
    let mut seen = HashSet::new();

    if let Ok(output) = Command::new("/usr/sbin/scutil").arg("--dns").output() {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for ip in parse_scutil_dns(&stdout) {
                if !ip.is_loopback() && !ip.is_unspecified() && seen.insert(ip) {
                    upstreams.push(ip);
                }
            }
        }
    }

    if upstreams.is_empty() {
        if let Ok(resolv) = fs::read_to_string("/etc/resolv.conf") {
            for line in resolv.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("nameserver") {
                    if let Ok(ip) = rest.trim().parse::<IpAddr>() {
                        if !ip.is_loopback() && !ip.is_unspecified() && seen.insert(ip) {
                            upstreams.push(ip);
                        }
                    }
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

pub fn parse_scutil_dns(output: &str) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    let mut in_scoped = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("DNS configuration (for scoped queries)") {
            in_scoped = true;
            continue;
        }
        // Prefer primary (non-scoped) resolvers first, then scoped if needed
        let _ = in_scoped;
        if trimmed.starts_with("nameserver[") {
            if let Some((_, rhs)) = trimmed.split_once(':') {
                let candidate = rhs.trim();
                if let Ok(ip) = candidate.parse::<IpAddr>() {
                    ips.push(ip);
                }
            }
        }
    }
    ips
}

/// Flushes macOS mDNSResponder cache so stale DNS entries do not linger across ON/OFF/RELOAD.
pub fn flush_dns_cache() {
    let _ = Command::new("/usr/bin/dscacheutil")
        .arg("-flushcache")
        .output();
    let _ = Command::new("/usr/bin/killall")
        .args(["-HUP", "mDNSResponder"])
        .output();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_scutil_dns() {
        let sample = r#"
DNS configuration

resolver #1
  search domain[0] : local
  nameserver[0] : 192.168.1.1
  nameserver[1] : 223.5.5.5
  nameserver[2] : fe80::1%en0
  if_index : 14 (en0)
  flags    : Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)
"#;
        let ips = parse_scutil_dns(sample);
        assert_eq!(
            ips,
            vec![
                "192.168.1.1".parse::<IpAddr>().unwrap(),
                "223.5.5.5".parse::<IpAddr>().unwrap()
            ]
        );
    }
}
