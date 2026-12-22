#![cfg(target_os = "windows")]

use crate::state::DnsBackup;
use std::collections::HashSet;
use std::net::IpAddr;
use std::process::Command;

fn run_powershell(script: &str) -> Result<String, String> {
    let full = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $ErrorActionPreference = 'Stop'; {}",
        script
    );
    let out = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &full,
        ])
        .output()
        .map_err(|e| format!("执行 PowerShell 失败: {}", e))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Err(if !stderr.is_empty() { stderr } else { stdout });
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn ps_single_quote(s: &str) -> String {
    s.replace('\'', "''")
}

pub fn detect_upstream_dns(fallback: &[IpAddr]) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    let script = r#"
$up = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty ifIndex
if ($up) {
  Get-DnsClientServerAddress -InterfaceIndex $up -AddressFamily IPv4 |
    ForEach-Object { $_.ServerAddresses } |
    ForEach-Object { Write-Output $_ }
}
"#;

    if let Ok(text) = run_powershell(script) {
        for line in text.lines() {
            let trimmed = line.trim();
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                if !ip.is_loopback() && seen.insert(ip) {
                    out.push(ip);
                }
            }
        }
    }

    for &fb in fallback {
        if !fb.is_loopback() && seen.insert(fb) {
            out.push(fb);
        }
    }
    out
}

pub fn snapshot_all_dns() -> Result<Vec<DnsBackup>, String> {
    let script = r#"
Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object {
  $alias = $_.Name
  $guid = $_.InterfaceGuid
  $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid"
  $ns = ''
  if (Test-Path $regPath) {
    $prop = Get-ItemProperty -Path $regPath -Name NameServer -ErrorAction SilentlyContinue
    if ($prop -and $prop.NameServer) {
      $ns = $prop.NameServer.Trim()
    }
  }
  if ([string]::IsNullOrWhiteSpace($ns)) {
    Write-Output "$alias`tDHCP"
  } else {
    Write-Output "$alias`t$ns"
  }
}
"#;

    let text = run_powershell(script).map_err(|e| format!("获取 Windows 网卡 DNS 配置失败: {}", e))?;
    let mut backups = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((alias, val)) = trimmed.split_once('\t') else {
            continue;
        };
        let alias = alias.trim().to_string();
        if alias.is_empty() {
            continue;
        }
        let val = val.trim();
        let servers = if val.eq_ignore_ascii_case("DHCP") || val.is_empty() {
            None
        } else {
            let parsed: Vec<String> = val
                .split(|c: char| c == ',' || c.is_whitespace())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty() && s.parse::<IpAddr>().is_ok())
                .map(|s| s.to_string())
                .collect();
            if parsed.is_empty() {
                None
            } else {
                Some(parsed)
            }
        };
        backups.push(DnsBackup {
            service: alias,
            servers,
        });
    }

    if backups.is_empty() {
        return Err("未检测到任何处于活动状态 (Up) 的网络适配器".to_string());
    }
    Ok(backups)
}

pub fn switch_all_dns_to_local(backups: &[DnsBackup], local_dns_ip: &str) -> Result<(), String> {
    let mut switched = 0usize;
    let mut errors = Vec::new();
    let local_q = ps_single_quote(local_dns_ip);

    for b in backups {
        let alias_q = ps_single_quote(&b.service);
        let script = format!(
            "Set-DnsClientServerAddress -InterfaceAlias '{}' -ServerAddresses @('{}')",
            alias_q, local_q
        );
        match run_powershell(&script) {
            Ok(_) => switched += 1,
            Err(e) => errors.push(format!("{}: {}", b.service, e)),
        }
    }

    if switched == 0 {
        return Err(format!(
            "切换 Windows 网卡 DNS 至 {} 失败: {}",
            local_dns_ip,
            errors.join("; ")
        ));
    }
    Ok(())
}

pub fn restore_all_dns(backups: &[DnsBackup]) -> Vec<String> {
    let mut warnings = Vec::new();
    for b in backups {
        let alias_q = ps_single_quote(&b.service);
        let script = match &b.servers {
            Some(list) if !list.is_empty() => {
                let items: Vec<String> = list
                    .iter()
                    .map(|ip| format!("'{}'", ps_single_quote(ip)))
                    .collect();
                format!(
                    "Set-DnsClientServerAddress -InterfaceAlias '{}' -ServerAddresses @({})",
                    alias_q,
                    items.join(",")
                )
            }
            _ => format!(
                "Set-DnsClientServerAddress -InterfaceAlias '{}' -ResetServerAddresses",
                alias_q
            ),
        };
        if let Err(e) = run_powershell(&script) {
            warnings.push(format!("恢复网卡 '{}' DNS 失败: {}", b.service, e));
        }
    }
    warnings
}

pub fn force_reset_all_dns_to_dhcp() -> Vec<String> {
    let script = r#"
Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object {
  Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses
}
"#;
    match run_powershell(script) {
        Ok(_) => Vec::new(),
        Err(e) => vec![format!("重置网卡 DNS 为 DHCP 失败: {}", e)],
    }
}

pub fn flush_dns_cache() {
    let _ = Command::new("ipconfig").arg("/flushdns").output();
}
