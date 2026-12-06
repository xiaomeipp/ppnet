use crate::config::{BlockPolicy, Settings};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;

pub const PF_CONF_PATH: &str = "/etc/pf.conf";
pub const PF_CONF_BACKUP_PATH: &str = "/etc/pf.conf.ppnet.bak";
pub const PF_ANCHOR_NAME: &str = "ppnet";
pub const PF_ANCHOR_FILE: &str = "/etc/pf.anchors/ppnet";
pub const PF_TABLE_ALLOWED: &str = "ppnet_allowed";
pub const PF_TABLE_DNS_UPSTREAM: &str = "ppnet_dns_upstream";

const MARKER_START: &str = "# >>> ppnet managed anchor >>>";
const MARKER_END: &str = "# <<< ppnet managed anchor <<<";

pub fn render_anchor_rules(settings: &Settings) -> String {
    let mut rules = String::new();
    rules.push_str("# Managed by ppnet - do not edit manually\n");
    rules.push_str(&format!("table <{}> persist\n", PF_TABLE_ALLOWED));
    rules.push_str(&format!("table <{}> persist\n\n", PF_TABLE_DNS_UPSTREAM));

    // 1. Always allow loopback (localhost, local DNS proxy 127.0.0.1:53, local dev servers)
    rules.push_str("pass quick on lo0 all\n");

    // 2. Allow ONLY root (ppnetd) to query upstream DNS servers on port 53
    rules.push_str(&format!(
        "pass out quick proto {{ udp, tcp }} to <{}> port 53 user root keep state\n",
        PF_TABLE_DNS_UPSTREAM
    ));

    // 3. Block all other outbound port 53 so apps cannot bypass ppnet's DNS proxy
    rules.push_str("block return out quick proto { udp, tcp } to any port 53\n");

    // 4. Allow DHCP and IPv6 neighbor/router discovery so network interfaces stay alive
    rules.push_str("pass out quick proto udp from any port 68 to any port 67\n");
    rules.push_str("pass in quick proto udp from any port 67 to any port 68\n");
    rules.push_str("pass out quick inet6 proto ipv6-icmp icmp6-type { neighbrsol, neighbradv, routersol, routeradv }\n");
    rules.push_str("pass in quick inet6 proto ipv6-icmp icmp6-type { neighbrsol, neighbradv, routersol, routeradv }\n");

    // 5. Optional LAN access
    if settings.allow_lan {
        rules.push_str("pass out quick to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, fc00::/7, fe80::/10, ff00::/8 } keep state\n");
    }

    // 6. Allow outbound connections to whitelisted IPs / CIDRs
    rules.push_str(&format!(
        "pass out quick to <{}> keep state\n",
        PF_TABLE_ALLOWED
    ));

    // 7. Block all remaining outbound traffic
    match settings.block_policy {
        BlockPolicy::Return => rules.push_str("block return out quick all\n"),
        BlockPolicy::Drop => rules.push_str("block drop out quick all\n"),
    }

    rules
}

/// Ensures /etc/pf.conf contains the managed ppnet anchor reference and reloads /etc/pf.conf if modified.
pub fn ensure_pf_conf_anchor() -> Result<bool, String> {
    let anchor_dir = Path::new("/etc/pf.anchors");
    if !anchor_dir.exists() {
        fs::create_dir_all(anchor_dir)
            .map_err(|e| format!("创建 /etc/pf.anchors 失败: {}", e))?;
    }
    if !Path::new(PF_ANCHOR_FILE).exists() {
        fs::write(PF_ANCHOR_FILE, "# ppnet inactive\n")
            .map_err(|e| format!("初始化 {} 失败: {}", PF_ANCHOR_FILE, e))?;
    }

    let content = fs::read_to_string(PF_CONF_PATH)
        .map_err(|e| format!("读取 {} 失败: {}", PF_CONF_PATH, e))?;

    if content.contains(&format!("anchor \"{}\"", PF_ANCHOR_NAME)) {
        return Ok(false);
    }

    if !Path::new(PF_CONF_BACKUP_PATH).exists() {
        fs::write(PF_CONF_BACKUP_PATH, &content)
            .map_err(|e| format!("备份 {} 到 {} 失败: {}", PF_CONF_PATH, PF_CONF_BACKUP_PATH, e))?;
    }

    let mut updated = content;
    if !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push('\n');
    updated.push_str(MARKER_START);
    updated.push('\n');
    updated.push_str(&format!("anchor \"{}\"\n", PF_ANCHOR_NAME));
    updated.push_str(&format!(
        "load anchor \"{}\" from \"{}\"\n",
        PF_ANCHOR_NAME, PF_ANCHOR_FILE
    ));
    updated.push_str(MARKER_END);
    updated.push('\n');

    // Validate before overwriting /etc/pf.conf!
    let tmp_path = "/tmp/ppnet_pf_conf_check.conf";
    fs::write(tmp_path, &updated).map_err(|e| format!("写入校验临时文件失败: {}", e))?;
    let check = run_pfctl(&["-n", "-f", tmp_path]);
    let _ = fs::remove_file(tmp_path);
    check.map_err(|e| format!("pf.conf 语法校验失败，已中止修改: {}", e))?;

    fs::write(PF_CONF_PATH, &updated)
        .map_err(|e| format!("更新 {} 失败: {}", PF_CONF_PATH, e))?;
    run_pfctl(&["-f", PF_CONF_PATH])?;
    Ok(true)
}

/// Removes the managed ppnet anchor block from /etc/pf.conf and removes /etc/pf.anchors/ppnet.
pub fn remove_pf_conf_anchor() -> Result<(), String> {
    let _ = flush_anchor();

    if Path::new(PF_CONF_PATH).exists() {
        let content = fs::read_to_string(PF_CONF_PATH)
            .map_err(|e| format!("读取 {} 失败: {}", PF_CONF_PATH, e))?;
        let cleaned = strip_managed_block(&content);
        if cleaned != content {
            fs::write(PF_CONF_PATH, cleaned)
                .map_err(|e| format!("还原 {} 失败: {}", PF_CONF_PATH, e))?;
            let _ = run_pfctl(&["-f", PF_CONF_PATH]);
        }
    }

    if Path::new(PF_ANCHOR_FILE).exists() {
        let _ = fs::remove_file(PF_ANCHOR_FILE);
    }
    Ok(())
}

fn strip_managed_block(content: &str) -> String {
    let mut out = Vec::new();
    let mut in_block = false;
    for line in content.lines() {
        if line.trim() == MARKER_START {
            in_block = true;
            continue;
        }
        if line.trim() == MARKER_END {
            in_block = false;
            continue;
        }
        if !in_block {
            out.push(line);
        }
    }
    while out.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        out.pop();
    }
    let mut s = out.join("\n");
    if !s.is_empty() {
        s.push('\n');
    }
    s
}

/// Enables PF via reference-counted `pfctl -E` and returns the enable token.
pub fn enable_pf() -> Result<Option<String>, String> {
    let output = Command::new("/sbin/pfctl")
        .arg("-E")
        .output()
        .map_err(|e| format!("执行 pfctl -E 失败: {}", e))?;

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    if !output.status.success() {
        return Err(format!("pfctl -E 返回失败: {}", combined.trim()));
    }

    for line in combined.lines() {
        if let Some(rest) = line.trim().strip_prefix("Token") {
            if let Some((_, tok)) = rest.split_once(':') {
                let token = tok.trim();
                if !token.is_empty() {
                    return Ok(Some(token.to_string()));
                }
            }
        }
    }
    Ok(None)
}

/// Releases a previously obtained PF enable token (`pfctl -X <token>`).
pub fn release_pf_token(token: &str) -> Result<(), String> {
    if token.trim().is_empty() {
        return Ok(());
    }
    run_pfctl(&["-X", token.trim()]).map(|_| ())
}

/// Writes and loads the ppnet anchor ruleset into PF.
pub fn load_anchor_rules(settings: &Settings) -> Result<(), String> {
    let rules = render_anchor_rules(settings);
    fs::write(PF_ANCHOR_FILE, &rules)
        .map_err(|e| format!("写入 {} 失败: {}", PF_ANCHOR_FILE, e))?;
    run_pfctl(&["-a", PF_ANCHOR_NAME, "-f", PF_ANCHOR_FILE])?;
    Ok(())
}

/// Replaces all entries in a PF table under the ppnet anchor.
pub fn replace_table_entries(table: &str, entries: &[String]) -> Result<(), String> {
    if entries.is_empty() {
        let _ = run_pfctl(&["-a", PF_ANCHOR_NAME, "-t", table, "-T", "flush"]);
        return Ok(());
    }

    // Use -T replace for first batch (atomically replaces), then -T add for subsequent batches
    let mut chunks = entries.chunks(200);
    if let Some(first) = chunks.next() {
        let mut args: Vec<&str> = vec!["-a", PF_ANCHOR_NAME, "-t", table, "-T", "replace"];
        args.extend(first.iter().map(|s| s.as_str()));
        run_pfctl(&args)?;
    }
    for chunk in chunks {
        let mut args: Vec<&str> = vec!["-a", PF_ANCHOR_NAME, "-t", table, "-T", "add"];
        args.extend(chunk.iter().map(|s| s.as_str()));
        run_pfctl(&args)?;
    }
    Ok(())
}

/// Adds IP addresses to a PF table under the ppnet anchor.
pub fn add_table_ips(table: &str, ips: &[IpAddr]) -> Result<(), String> {
    if ips.is_empty() {
        return Ok(());
    }
    let strs: Vec<String> = ips.iter().map(|ip| ip.to_string()).collect();
    for chunk in strs.chunks(200) {
        let mut args: Vec<&str> = vec!["-a", PF_ANCHOR_NAME, "-t", table, "-T", "add"];
        args.extend(chunk.iter().map(|s| s.as_str()));
        run_pfctl(&args)?;
    }
    Ok(())
}

/// Flushes all rules and tables in the ppnet anchor and empties /etc/pf.anchors/ppnet.
pub fn flush_anchor() -> Result<(), String> {
    let _ = fs::write(PF_ANCHOR_FILE, "# ppnet inactive\n");
    run_pfctl(&["-a", PF_ANCHOR_NAME, "-F", "all"])?;
    Ok(())
}

/// Kills existing PF connection states so unauthorized already-open connections close immediately.
pub fn flush_states() -> Result<(), String> {
    run_pfctl(&["-F", "states"])?;
    Ok(())
}

fn run_pfctl(args: &[&str]) -> Result<String, String> {
    let output = Command::new("/sbin/pfctl")
        .args(args)
        .output()
        .map_err(|e| format!("执行 pfctl {:?} 失败: {}", args, e))?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    if !output.status.success() {
        return Err(format!(
            "pfctl {} 执行失败 (exit {:?}): {}",
            args.join(" "),
            output.status.code(),
            stderr.trim()
        ));
    }
    Ok(stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pf_rules_syntax_valid_on_macos() {
        let settings = Settings::default();
        let rules = render_anchor_rules(&settings);
        let tmp = std::env::temp_dir().join("ppnet_test_anchor.conf");
        fs::write(&tmp, &rules).unwrap();
        let res = run_pfctl(&["-n", "-f", tmp.to_str().unwrap()]);
        let _ = fs::remove_file(&tmp);
        assert!(res.is_ok(), "PF syntax check failed: {:?}", res);

        let mut drop_settings = Settings::default();
        drop_settings.allow_lan = false;
        drop_settings.block_policy = BlockPolicy::Drop;
        let rules2 = render_anchor_rules(&drop_settings);
        let tmp2 = std::env::temp_dir().join("ppnet_test_anchor_drop.conf");
        fs::write(&tmp2, &rules2).unwrap();
        let res2 = run_pfctl(&["-n", "-f", tmp2.to_str().unwrap()]);
        let _ = fs::remove_file(&tmp2);
        assert!(res2.is_ok(), "PF drop syntax check failed: {:?}", res2);
    }

    #[test]
    fn test_strip_managed_block() {
        let sample = "anchor \"com.apple/*\"\n\n# >>> ppnet managed anchor >>>\nanchor \"ppnet\"\nload anchor \"ppnet\" from \"/etc/pf.anchors/ppnet\"\n# <<< ppnet managed anchor <<<\n";
        let cleaned = strip_managed_block(sample);
        assert_eq!(cleaned, "anchor \"com.apple/*\"\n");
    }
}
