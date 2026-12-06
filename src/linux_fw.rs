#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::config::{BlockPolicy, Settings};
use std::net::IpAddr;
#[cfg(target_os = "linux")]
use std::io::Write;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxFwBackend {
    Nftables,
    Iptables,
}

#[cfg(target_os = "linux")]
impl LinuxFwBackend {
    pub fn as_str(&self) -> &'static str {
        match self {
            LinuxFwBackend::Nftables => "nftables",
            LinuxFwBackend::Iptables => "iptables",
        }
    }
}

/// Splits string entries (IPv4, IPv6, IPv4 CIDR, IPv6 CIDR) into (v4_entries, v6_entries).
pub fn split_v4_v6_entries(entries: &[String]) -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for e in entries {
        let trimmed = e.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ip_part = trimmed.split('/').next().unwrap_or(trimmed);
        match ip_part.parse::<IpAddr>() {
            Ok(IpAddr::V4(_)) => v4.push(trimmed.to_string()),
            Ok(IpAddr::V6(_)) => v6.push(trimmed.to_string()),
            Err(_) => {}
        }
    }
    (v4, v6)
}

/// Renders an atomic nftables ruleset for `table inet ppnet`.
/// Works cleanly across nftables v0.9.3+ (Ubuntu 20.04 through 24.04+).
pub fn render_nft_ruleset(
    settings: &Settings,
    upstreams: &[IpAddr],
    allowed_entries: &[String],
) -> String {
    let mut up_v4 = Vec::new();
    let mut up_v6 = Vec::new();
    for &ip in upstreams {
        match ip {
            IpAddr::V4(_) => up_v4.push(ip.to_string()),
            IpAddr::V6(_) => up_v6.push(ip.to_string()),
        }
    }
    let (allow_v4, allow_v6) = split_v4_v6_entries(allowed_entries);

    let mut out = String::new();
    // Create empty table first so `delete table` succeeds even on first run (nft 0.9.3 compatible)
    out.push_str("table inet ppnet\n");
    out.push_str("delete table inet ppnet\n");
    out.push_str("table inet ppnet {\n");

    // Upstream DNS sets
    out.push_str("  set dns_upstream_v4 {\n");
    out.push_str("    type ipv4_addr\n");
    if !up_v4.is_empty() {
        out.push_str(&format!("    elements = {{ {} }}\n", up_v4.join(", ")));
    }
    out.push_str("  }\n");

    out.push_str("  set dns_upstream_v6 {\n");
    out.push_str("    type ipv6_addr\n");
    if !up_v6.is_empty() {
        out.push_str(&format!("    elements = {{ {} }}\n", up_v6.join(", ")));
    }
    out.push_str("  }\n");

    // Whitelist sets (interval + auto-merge supports both single IPs and CIDRs)
    out.push_str("  set allowed_v4 {\n");
    out.push_str("    type ipv4_addr\n");
    out.push_str("    flags interval\n");
    out.push_str("    auto-merge\n");
    if !allow_v4.is_empty() {
        out.push_str(&format!("    elements = {{ {} }}\n", allow_v4.join(", ")));
    }
    out.push_str("  }\n");

    out.push_str("  set allowed_v6 {\n");
    out.push_str("    type ipv6_addr\n");
    out.push_str("    flags interval\n");
    out.push_str("    auto-merge\n");
    if !allow_v6.is_empty() {
        out.push_str(&format!("    elements = {{ {} }}\n", allow_v6.join(", ")));
    }
    out.push_str("  }\n");

    // Output hook chain (no blanket ct state established accept -> kills pre-existing non-whitelisted flows!)
    out.push_str("  chain output {\n");
    out.push_str("    type filter hook output priority 0; policy accept;\n");
    out.push_str("    oifname \"lo\" accept\n");

    // Allow ONLY root (ppnetd) to query upstream DNS on port 53
    out.push_str("    meta skuid 0 ip daddr @dns_upstream_v4 udp dport 53 accept\n");
    out.push_str("    meta skuid 0 ip daddr @dns_upstream_v4 tcp dport 53 accept\n");
    out.push_str("    meta skuid 0 ip6 daddr @dns_upstream_v6 udp dport 53 accept\n");
    out.push_str("    meta skuid 0 ip6 daddr @dns_upstream_v6 tcp dport 53 accept\n");

    // Block all other outbound port 53
    out.push_str("    udp dport 53 reject\n");
    out.push_str("    tcp dport 53 reject with tcp reset\n");

    // Allow DHCP & IPv6 Neighbor/Router discovery
    out.push_str("    udp sport 68 udp dport 67 accept\n");
    out.push_str("    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept\n");

    // Optional LAN access
    if settings.allow_lan {
        out.push_str("    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 } accept\n");
        out.push_str("    ip6 daddr { fc00::/7, fe80::/10, ff00::/8 } accept\n");
    }

    // Allow whitelisted IPs / CIDRs
    out.push_str("    ip daddr @allowed_v4 accept\n");
    out.push_str("    ip6 daddr @allowed_v6 accept\n");

    // Default block policy for everything else outbound
    match settings.block_policy {
        BlockPolicy::Return => {
            out.push_str("    meta l4proto tcp reject with tcp reset\n");
            out.push_str("    reject\n");
        }
        BlockPolicy::Drop => {
            out.push_str("    drop\n");
        }
    }

    out.push_str("  }\n");
    out.push_str("}\n");
    out
}

#[cfg(target_os = "linux")]
pub fn detect_backend() -> Result<LinuxFwBackend, String> {
    if is_nft_available() {
        return Ok(LinuxFwBackend::Nftables);
    }
    if is_iptables_available() {
        return Ok(LinuxFwBackend::Iptables);
    }
    Err("未找到可用的 Linux 防火墙工具 (nft 或 iptables)，请安装 nftables 或 iptables".to_string())
}

#[cfg(target_os = "linux")]
fn is_nft_available() -> bool {
    Command::new("nft")
        .args(["list", "tables"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn is_iptables_available() -> bool {
    Command::new("iptables")
        .args(["-w", "2", "-L", "OUTPUT", "-n"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
pub fn ensure_ready() -> Result<bool, String> {
    let _ = detect_backend()?;
    Ok(false)
}

#[cfg(target_os = "linux")]
pub fn enable() -> Result<Option<String>, String> {
    let backend = detect_backend()?;
    Ok(Some(backend.as_str().to_string()))
}

#[cfg(target_os = "linux")]
pub fn apply_rules(
    settings: &Settings,
    upstreams: &[IpAddr],
    allowed_entries: &[String],
) -> Result<(), String> {
    match detect_backend()? {
        LinuxFwBackend::Nftables => apply_nft_rules(settings, upstreams, allowed_entries),
        LinuxFwBackend::Iptables => apply_iptables_rules(settings, upstreams, allowed_entries),
    }
}

#[cfg(target_os = "linux")]
pub fn add_allowed_ips(ips: &[IpAddr]) -> Result<(), String> {
    if ips.is_empty() {
        return Ok(());
    }
    match detect_backend()? {
        LinuxFwBackend::Nftables => add_nft_ips(ips),
        LinuxFwBackend::Iptables => add_iptables_ips(ips),
    }
}

#[cfg(target_os = "linux")]
pub fn flush() -> Result<(), String> {
    // Clean up both backends defensively
    if is_nft_available() {
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", "ppnet"])
            .output();
    }
    cleanup_iptables_family("iptables");
    cleanup_iptables_family("ip6tables");
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_nft_rules(
    settings: &Settings,
    upstreams: &[IpAddr],
    allowed_entries: &[String],
) -> Result<(), String> {
    let script = render_nft_ruleset(settings, upstreams, allowed_entries);
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("启动 nft 失败: {}", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|e| format!("写入 nft 规则失败: {}", e))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("等待 nft 执行失败: {}", e))?;
    if !output.status.success() {
        return Err(format!(
            "加载 nftables 规则失败: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn add_nft_ips(ips: &[IpAddr]) -> Result<(), String> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for &ip in ips {
        match ip {
            IpAddr::V4(_) => v4.push(ip.to_string()),
            IpAddr::V6(_) => v6.push(ip.to_string()),
        }
    }

    for chunk in v4.chunks(100) {
        let elem = format!("{{ {} }}", chunk.join(", "));
        let out = Command::new("nft")
            .args(["add", "element", "inet", "ppnet", "allowed_v4", &elem])
            .output()
            .map_err(|e| format!("执行 nft add element 失败: {}", e))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            if !err.contains("File exists") && !err.contains("conflicting intervals") {
                return Err(format!("nft 添加 IPv4 失败: {}", err.trim()));
            }
        }
    }

    for chunk in v6.chunks(100) {
        let elem = format!("{{ {} }}", chunk.join(", "));
        let out = Command::new("nft")
            .args(["add", "element", "inet", "ppnet", "allowed_v6", &elem])
            .output()
            .map_err(|e| format!("执行 nft add element (v6) 失败: {}", e))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            if !err.contains("File exists") && !err.contains("conflicting intervals") {
                return Err(format!("nft 添加 IPv6 失败: {}", err.trim()));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_ipt(bin: &str, args: &[&str]) -> Result<(), String> {
    let out = Command::new(bin)
        .arg("-w")
        .arg("5")
        .args(args)
        .output()
        .map_err(|e| format!("执行 {} {:?} 失败: {}", bin, args, e))?;
    if !out.status.success() {
        return Err(format!(
            "{} {} 失败: {}",
            bin,
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn cleanup_iptables_family(bin: &str) {
    // Remove all jump rules from OUTPUT
    for _ in 0..10 {
        let ok = Command::new(bin)
            .args(["-w", "5", "-D", "OUTPUT", "-j", "PPNET_OUT"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !ok {
            break;
        }
    }
    for chain in ["PPNET_OUT", "PPNET_ALLOWED"] {
        let _ = Command::new(bin).args(["-w", "5", "-F", chain]).output();
        let _ = Command::new(bin).args(["-w", "5", "-X", chain]).output();
    }
}

#[cfg(target_os = "linux")]
fn apply_iptables_rules(
    settings: &Settings,
    upstreams: &[IpAddr],
    allowed_entries: &[String],
) -> Result<(), String> {
    let mut up_v4 = Vec::new();
    let mut up_v6 = Vec::new();
    for &ip in upstreams {
        match ip {
            IpAddr::V4(_) => up_v4.push(ip.to_string()),
            IpAddr::V6(_) => up_v6.push(ip.to_string()),
        }
    }
    let (allow_v4, allow_v6) = split_v4_v6_entries(allowed_entries);

    apply_iptables_family("iptables", false, settings, &up_v4, &allow_v4)?;
    // IPv6 is best-effort (some Linux hosts disable IPv6)
    if let Err(e) = apply_iptables_family("ip6tables", true, settings, &up_v6, &allow_v6) {
        eprintln!("[ppnet] WARN 配置 ip6tables 跳过: {}", e);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_iptables_family(
    bin: &str,
    is_v6: bool,
    settings: &Settings,
    upstreams: &[String],
    allowed: &[String],
) -> Result<(), String> {
    // Prepare clean chains
    let _ = run_ipt(bin, &["-N", "PPNET_OUT"]);
    let _ = run_ipt(bin, &["-N", "PPNET_ALLOWED"]);
    run_ipt(bin, &["-F", "PPNET_OUT"])?;
    run_ipt(bin, &["-F", "PPNET_ALLOWED"])?;

    // 1. Loopback
    run_ipt(bin, &["-A", "PPNET_OUT", "-o", "lo", "-j", "ACCEPT"])?;

    // 2. Allow ONLY root (uid 0) to query upstream DNS port 53
    for up in upstreams {
        run_ipt(
            bin,
            &[
                "-A", "PPNET_OUT", "-d", up, "-p", "udp", "--dport", "53", "-m", "owner",
                "--uid-owner", "0", "-j", "ACCEPT",
            ],
        )?;
        run_ipt(
            bin,
            &[
                "-A", "PPNET_OUT", "-d", up, "-p", "tcp", "--dport", "53", "-m", "owner",
                "--uid-owner", "0", "-j", "ACCEPT",
            ],
        )?;
    }

    // 3. Block all other outbound port 53
    let udp_reject = if is_v6 {
        "icmp6-port-unreachable"
    } else {
        "icmp-port-unreachable"
    };
    run_ipt(
        bin,
        &[
            "-A", "PPNET_OUT", "-p", "udp", "--dport", "53", "-j", "REJECT", "--reject-with",
            udp_reject,
        ],
    )?;
    run_ipt(
        bin,
        &[
            "-A", "PPNET_OUT", "-p", "tcp", "--dport", "53", "-j", "REJECT", "--reject-with",
            "tcp-reset",
        ],
    )?;

    // 4. DHCP / IPv6 neighbor discovery
    if is_v6 {
        for t in [
            "neighbor-solicitation",
            "neighbor-advertisement",
            "router-solicitation",
            "router-advertisement",
        ] {
            let _ = run_ipt(
                bin,
                &["-A", "PPNET_OUT", "-p", "ipv6-icmp", "--icmpv6-type", t, "-j", "ACCEPT"],
            );
        }
    } else {
        run_ipt(
            bin,
            &["-A", "PPNET_OUT", "-p", "udp", "--sport", "68", "--dport", "67", "-j", "ACCEPT"],
        )?;
    }

    // 5. Optional LAN
    if settings.allow_lan {
        let lan_cidrs: &[&str] = if is_v6 {
            &["fc00::/7", "fe80::/10", "ff00::/8"]
        } else {
            &[
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "224.0.0.0/4",
            ]
        };
        for cidr in lan_cidrs {
            run_ipt(bin, &["-A", "PPNET_OUT", "-d", cidr, "-j", "ACCEPT"])?;
        }
    }

    // 6. Allowed IPs/CIDRs sub-chain
    for entry in allowed {
        run_ipt(bin, &["-A", "PPNET_ALLOWED", "-d", entry, "-j", "ACCEPT"])?;
    }
    run_ipt(bin, &["-A", "PPNET_OUT", "-j", "PPNET_ALLOWED"])?;

    // 7. Catch-all block policy
    match settings.block_policy {
        BlockPolicy::Return => {
            run_ipt(
                bin,
                &["-A", "PPNET_OUT", "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"],
            )?;
            run_ipt(
                bin,
                &["-A", "PPNET_OUT", "-j", "REJECT", "--reject-with", udp_reject],
            )?;
        }
        BlockPolicy::Drop => {
            run_ipt(bin, &["-A", "PPNET_OUT", "-j", "DROP"])?;
        }
    }

    // Attach jump rule at OUTPUT 1 if not already present
    let exists = Command::new(bin)
        .args(["-w", "5", "-C", "OUTPUT", "-j", "PPNET_OUT"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !exists {
        run_ipt(bin, &["-I", "OUTPUT", "1", "-j", "PPNET_OUT"])?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn add_iptables_ips(ips: &[IpAddr]) -> Result<(), String> {
    for &ip in ips {
        let s = ip.to_string();
        let bin = match ip {
            IpAddr::V4(_) => "iptables",
            IpAddr::V6(_) => "ip6tables",
        };
        let exists = Command::new(bin)
            .args(["-w", "5", "-C", "PPNET_ALLOWED", "-d", &s, "-j", "ACCEPT"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !exists {
            if let Err(e) = run_ipt(bin, &["-A", "PPNET_ALLOWED", "-d", &s, "-j", "ACCEPT"]) {
                if matches!(ip, IpAddr::V4(_)) {
                    return Err(e);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_nft_ruleset_return_and_drop() {
        let settings = Settings::default();
        let upstreams = vec![
            "223.5.5.5".parse::<IpAddr>().unwrap(),
            "2400:3200::1".parse::<IpAddr>().unwrap(),
        ];
        let allowed = vec![
            "140.82.114.4".to_string(),
            "140.82.112.0/20".to_string(),
            "2606:4700::/32".to_string(),
        ];

        let nft = render_nft_ruleset(&settings, &upstreams, &allowed);
        assert!(nft.contains("table inet ppnet\ndelete table inet ppnet\n"));
        assert!(nft.contains("elements = { 223.5.5.5 }"));
        assert!(nft.contains("elements = { 2400:3200::1 }"));
        assert!(nft.contains("elements = { 140.82.114.4, 140.82.112.0/20 }"));
        assert!(nft.contains("elements = { 2606:4700::/32 }"));
        assert!(nft.contains("meta skuid 0 ip daddr @dns_upstream_v4 udp dport 53 accept"));
        assert!(nft.contains("meta l4proto tcp reject with tcp reset"));

        let mut drop_cfg = Settings::default();
        drop_cfg.allow_lan = false;
        drop_cfg.block_policy = BlockPolicy::Drop;
        let nft_drop = render_nft_ruleset(&drop_cfg, &[], &[]);
        assert!(!nft_drop.contains("elements ="));
        assert!(!nft_drop.contains("192.168.0.0/16"));
        assert!(nft_drop.contains("    drop\n"));
    }
}
