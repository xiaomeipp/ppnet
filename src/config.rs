use crate::presets::{available_preset_names, find_preset};
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockPolicy {
    Return,
    Drop,
}

impl BlockPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            BlockPolicy::Return => "return",
            BlockPolicy::Drop => "drop",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsBlockRcode {
    NxDomain,
    Refused,
}

impl DnsBlockRcode {
    pub fn rcode(&self) -> u8 {
        match self {
            DnsBlockRcode::NxDomain => 3,
            DnsBlockRcode::Refused => 5,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            DnsBlockRcode::NxDomain => "nxdomain",
            DnsBlockRcode::Refused => "refused",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub auto_subdomains: bool,
    pub allow_lan: bool,
    pub block_policy: BlockPolicy,
    pub dns_block_rcode: DnsBlockRcode,
    pub dns_listen: SocketAddr,
    pub fallback_dns: Vec<IpAddr>,
    pub refresh_interval_secs: u64,
    pub kill_existing_connections: bool,
    pub persist_on_boot: bool,
    pub update_mirror: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_subdomains: true,
            allow_lan: true,
            block_policy: BlockPolicy::Return,
            dns_block_rcode: DnsBlockRcode::NxDomain,
            dns_listen: SocketAddr::from(([127, 0, 0, 1], 53)),
            fallback_dns: vec![
                IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            ],
            refresh_interval_secs: 60,
            kill_existing_connections: true,
            persist_on_boot: false,
            update_mirror: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(target)) => {
                if self.prefix == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - self.prefix);
                (u32::from(net) & mask) == (u32::from(target) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(target)) => {
                if self.prefix == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - self.prefix);
                (u128::from(net) & mask) == (u128::from(target) & mask)
            }
            _ => false,
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WhitelistRule {
    ExactDomain { raw: String, domain: String },
    WildcardDomain { raw: String, suffix: String },
    Ip { raw: String, ip: IpAddr },
    Cidr { raw: String, cidr: Cidr },
}

impl WhitelistRule {
    pub fn raw(&self) -> &str {
        match self {
            WhitelistRule::ExactDomain { raw, .. }
            | WhitelistRule::WildcardDomain { raw, .. }
            | WhitelistRule::Ip { raw, .. }
            | WhitelistRule::Cidr { raw, .. } => raw,
        }
    }

    pub fn kind_label(&self) -> &'static str {
        match self {
            WhitelistRule::ExactDomain { .. } => "domain",
            WhitelistRule::WildcardDomain { .. } => "wildcard",
            WhitelistRule::Ip { .. } => "ip",
            WhitelistRule::Cidr { .. } => "cidr",
        }
    }

    pub fn normalized_display(&self) -> String {
        match self {
            WhitelistRule::ExactDomain { domain, .. } => domain.clone(),
            WhitelistRule::WildcardDomain { suffix, .. } => format!("*.{}", suffix),
            WhitelistRule::Ip { ip, .. } => ip.to_string(),
            WhitelistRule::Cidr { cidr, .. } => cidr.to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub presets: Vec<String>,
    pub rules: Vec<WhitelistRule>,
    pub settings: Settings,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, String> {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("无法读取配置文件 {}: {}", path.display(), e))?;
        Self::parse_yaml(&content)
    }

    pub fn parse_yaml(content: &str) -> Result<Self, String> {
        let mut raw_presets: Vec<(usize, String)> = Vec::new();
        let mut raw_entries: Vec<(usize, String)> = Vec::new();
        let mut settings = Settings::default();
        let mut fallback_dns_override: Vec<IpAddr> = Vec::new();
        let mut saw_fallback_dns = false;

        let mut section = ParseSection::Root;
        let mut list_indent: usize = 0;

        for (idx, raw_line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let stripped = strip_yaml_comment(raw_line);
            let trimmed = stripped.trim();
            if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
                continue;
            }

            let indent = raw_line.len() - raw_line.trim_start_matches(' ').len();
            if raw_line.starts_with('\t') {
                return Err(format!("配置第 {} 行: YAML 不允许使用 Tab 缩进，请改用空格", line_no));
            }

            // Reset nested section when indentation returns to root level
            if indent == 0 && !trimmed.starts_with('-') {
                section = ParseSection::Root;
            } else if section == ParseSection::FallbackDns && indent < list_indent && !trimmed.starts_with('-') {
                section = ParseSection::Settings;
            }

            // Handle list item: "- value"
            if let Some(rest) = trimmed.strip_prefix('-') {
                if rest.is_empty() || rest.starts_with(' ') {
                    let val = unquote(rest.trim());
                    match section {
                        ParseSection::Root | ParseSection::Whitelist => {
                            if !val.is_empty() {
                                raw_entries.push((line_no, val));
                            }
                        }
                        ParseSection::Presets => {
                            if !val.is_empty() {
                                raw_presets.push((line_no, val));
                            }
                        }
                        ParseSection::FallbackDns => {
                            if !val.is_empty() {
                                let ip = val.parse::<IpAddr>().map_err(|_| {
                                    format!("配置第 {} 行: 无效的 fallback_dns IP 地址 '{}'", line_no, val)
                                })?;
                                fallback_dns_override.push(ip);
                            }
                        }
                        ParseSection::Settings => {
                            return Err(format!("配置第 {} 行: settings 下出现意外列表项", line_no));
                        }
                    }
                    continue;
                }
            }

            // Handle key: value
            if let Some((raw_key, raw_val)) = split_key_value(trimmed) {
                let key = unquote(raw_key.trim()).to_ascii_lowercase();
                let val_trimmed = raw_val.trim();

                if indent == 0 {
                    match key.as_str() {
                        "presets" | "preset" | "apps" => {
                            section = ParseSection::Presets;
                            if !val_trimmed.is_empty() {
                                for item in parse_inline_list(val_trimmed, line_no)? {
                                    raw_presets.push((line_no, item));
                                }
                            }
                            continue;
                        }
                        "whitelist" | "allow" | "allowed" | "domains" | "urls" | "sites" => {
                            section = ParseSection::Whitelist;
                            if !val_trimmed.is_empty() {
                                for item in parse_inline_list(val_trimmed, line_no)? {
                                    raw_entries.push((line_no, item));
                                }
                            }
                            continue;
                        }
                        "settings" | "options" | "config" => {
                            section = ParseSection::Settings;
                            continue;
                        }
                        _ => {
                            // Also allow flat top-level settings keys for convenience
                            if apply_setting(
                                &key,
                                val_trimmed,
                                line_no,
                                &mut settings,
                                &mut saw_fallback_dns,
                                &mut fallback_dns_override,
                                &mut section,
                                &mut list_indent,
                                indent,
                            )? {
                                continue;
                            }
                            return Err(format!("配置第 {} 行: 未知配置项 '{}'", line_no, raw_key.trim()));
                        }
                    }
                } else if section == ParseSection::Settings || section == ParseSection::FallbackDns {
                    if !apply_setting(
                        &key,
                        val_trimmed,
                        line_no,
                        &mut settings,
                        &mut saw_fallback_dns,
                        &mut fallback_dns_override,
                        &mut section,
                        &mut list_indent,
                        indent,
                    )? {
                        return Err(format!(
                            "配置第 {} 行: settings 下存在未知配置项 '{}'",
                            line_no,
                            raw_key.trim()
                        ));
                    }
                    continue;
                }
            }

            return Err(format!("配置第 {} 行: 无法解析的 YAML 语法: {}", line_no, trimmed));
        }

        if saw_fallback_dns && !fallback_dns_override.is_empty() {
            settings.fallback_dns = fallback_dns_override;
        }

        let mut presets = Vec::new();
        let mut seen_presets = HashSet::new();
        for (line_no, raw_name) in raw_presets {
            let def = find_preset(&raw_name).ok_or_else(|| {
                format!(
                    "配置第 {} 行: 未知预设 '{}'（可选预设: {}）",
                    line_no,
                    raw_name,
                    available_preset_names().join(", ")
                )
            })?;
            if seen_presets.insert(def.name) {
                presets.push(def.name.to_string());
            }
        }

        let mut rules = Vec::with_capacity(raw_entries.len());
        let mut seen = HashSet::new();
        for (line_no, raw) in raw_entries {
            let rule = parse_whitelist_entry(&raw)
                .map_err(|e| format!("配置第 {} 行 ('{}'): {}", line_no, raw, e))?;
            let dedup_key = format!("{}:{}", rule.kind_label(), rule.normalized_display());
            if seen.insert(dedup_key) {
                rules.push(rule);
            }
        }

        Ok(Config {
            presets,
            rules,
            settings,
        })
    }

    /// Returns all effective rules: explicit `whitelist` entries plus rules expanded from `presets`.
    pub fn effective_rules(&self) -> Vec<WhitelistRule> {
        let mut out = Vec::with_capacity(self.rules.len() + self.presets.len() * 12);
        let mut seen = HashSet::new();

        for rule in &self.rules {
            let key = format!("{}:{}", rule.kind_label(), rule.normalized_display());
            if seen.insert(key) {
                out.push(rule.clone());
            }
        }

        for preset_name in &self.presets {
            if let Some(def) = find_preset(preset_name) {
                for &entry in def.entries {
                    if let Ok(mut rule) = parse_whitelist_entry(entry) {
                        let key = format!("{}:{}", rule.kind_label(), rule.normalized_display());
                        if seen.insert(key) {
                            let label = format!("{} [preset:{}]", entry, def.name);
                            match &mut rule {
                                WhitelistRule::ExactDomain { raw, .. }
                                | WhitelistRule::WildcardDomain { raw, .. }
                                | WhitelistRule::Ip { raw, .. }
                                | WhitelistRule::Cidr { raw, .. } => *raw = label,
                            }
                            out.push(rule);
                        }
                    }
                }
            }
        }

        out
    }

    pub fn is_effective_empty(&self) -> bool {
        self.effective_rules().is_empty()
    }

    pub fn build_matcher(&self) -> WhitelistMatcher {
        let all = self.effective_rules();
        WhitelistMatcher::new(&all, self.settings.auto_subdomains)
    }

    pub fn static_domains(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for rule in self.effective_rules() {
            match rule {
                WhitelistRule::ExactDomain { domain, .. } => {
                    if seen.insert(domain.clone()) {
                        out.push(domain);
                    }
                }
                WhitelistRule::WildcardDomain { suffix, .. } => {
                    if seen.insert(suffix.clone()) {
                        out.push(suffix);
                    }
                }
                _ => {}
            }
        }
        out
    }

    pub fn static_ips_and_cidrs(&self) -> Vec<String> {
        let mut out = Vec::new();
        for rule in self.effective_rules() {
            match rule {
                WhitelistRule::Ip { ip, .. } => out.push(ip.to_string()),
                WhitelistRule::Cidr { cidr, .. } => out.push(cidr.to_string()),
                _ => {}
            }
        }
        out
    }

    pub fn rule_counts(&self) -> (usize, usize, usize) {
        let mut domains = 0;
        let mut wildcards = 0;
        let mut ips = 0;
        for r in self.effective_rules() {
            match r {
                WhitelistRule::ExactDomain { .. } => domains += 1,
                WhitelistRule::WildcardDomain { .. } => wildcards += 1,
                WhitelistRule::Ip { .. } | WhitelistRule::Cidr { .. } => ips += 1,
            }
        }
        (domains, wildcards, ips)
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_setting<S>(
    key: &str,
    val_trimmed: &str,
    line_no: usize,
    settings: &mut Settings,
    saw_fallback_dns: &mut bool,
    fallback_dns_override: &mut Vec<IpAddr>,
    section: &mut S,
    list_indent: &mut usize,
    indent: usize,
) -> Result<bool, String>
where
    S: FromFallbackMarker,
{
    let val = unquote(val_trimmed);
    match key {
        "auto_subdomains" => {
            settings.auto_subdomains = parse_bool(&val, line_no, key)?;
            Ok(true)
        }
        "allow_lan" => {
            settings.allow_lan = parse_bool(&val, line_no, key)?;
            Ok(true)
        }
        "kill_existing_connections" => {
            settings.kill_existing_connections = parse_bool(&val, line_no, key)?;
            Ok(true)
        }
        "persist_on_boot" => {
            settings.persist_on_boot = parse_bool(&val, line_no, key)?;
            Ok(true)
        }
        "update_mirror" => {
            let trimmed = val.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
                settings.update_mirror = None;
            } else {
                settings.update_mirror = Some(trimmed.to_string());
            }
            Ok(true)
        }
        "block_policy" => {
            settings.block_policy = match val.to_ascii_lowercase().as_str() {
                "return" => BlockPolicy::Return,
                "drop" => BlockPolicy::Drop,
                other => {
                    return Err(format!(
                        "配置第 {} 行: block_policy 仅支持 'return' 或 'drop'，实际为 '{}'",
                        line_no, other
                    ))
                }
            };
            Ok(true)
        }
        "dns_block_rcode" => {
            settings.dns_block_rcode = match val.to_ascii_lowercase().as_str() {
                "nxdomain" => DnsBlockRcode::NxDomain,
                "refused" => DnsBlockRcode::Refused,
                other => {
                    return Err(format!(
                        "配置第 {} 行: dns_block_rcode 仅支持 'nxdomain' 或 'refused'，实际为 '{}'",
                        line_no, other
                    ))
                }
            };
            Ok(true)
        }
        "dns_listen" => {
            settings.dns_listen = val.parse::<SocketAddr>().map_err(|_| {
                format!(
                    "配置第 {} 行: 无效的 dns_listen 地址 '{}' (示例: 127.0.0.1:53)",
                    line_no, val
                )
            })?;
            Ok(true)
        }
        "refresh_interval_secs" => {
            settings.refresh_interval_secs = val.parse::<u64>().map_err(|_| {
                format!("配置第 {} 行: refresh_interval_secs 必须是非负整数", line_no)
            })?;
            Ok(true)
        }
        "fallback_dns" => {
            *saw_fallback_dns = true;
            if val_trimmed.is_empty() {
                *section = S::fallback_dns_section();
                *list_indent = indent + 1;
            } else {
                for item in parse_inline_list(val_trimmed, line_no)? {
                    let ip = item.parse::<IpAddr>().map_err(|_| {
                        format!("配置第 {} 行: 无效的 fallback_dns IP '{}'", line_no, item)
                    })?;
                    fallback_dns_override.push(ip);
                }
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

trait FromFallbackMarker {
    fn fallback_dns_section() -> Self;
}

impl FromFallbackMarker for () {
    fn fallback_dns_section() -> Self {}
}

// Helper for the local enum in parse_yaml via generic impl is cleaner if we move Section to module scope.
// Let's keep Section private at module level.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ParseSection {
    Root,
    Presets,
    Whitelist,
    Settings,
    FallbackDns,
}

impl FromFallbackMarker for ParseSection {
    fn fallback_dns_section() -> Self {
        ParseSection::FallbackDns
    }
}

#[derive(Debug, Clone)]
pub struct WhitelistMatcher {
    exact_domains: Vec<(String, String)>,    // (domain, raw)
    wildcard_domains: Vec<(String, String)>, // (suffix, raw)
    ips: Vec<(IpAddr, String)>,
    cidrs: Vec<(Cidr, String)>,
    auto_subdomains: bool,
}

impl WhitelistMatcher {
    pub fn new(rules: &[WhitelistRule], auto_subdomains: bool) -> Self {
        let mut exact_domains = Vec::new();
        let mut wildcard_domains = Vec::new();
        let mut ips = Vec::new();
        let mut cidrs = Vec::new();

        for r in rules {
            match r {
                WhitelistRule::ExactDomain { raw, domain } => {
                    exact_domains.push((domain.clone(), raw.clone()));
                }
                WhitelistRule::WildcardDomain { raw, suffix } => {
                    wildcard_domains.push((suffix.clone(), raw.clone()));
                }
                WhitelistRule::Ip { raw, ip } => {
                    ips.push((*ip, raw.clone()));
                }
                WhitelistRule::Cidr { raw, cidr } => {
                    cidrs.push((cidr.clone(), raw.clone()));
                }
            }
        }

        Self {
            exact_domains,
            wildcard_domains,
            ips,
            cidrs,
            auto_subdomains,
        }
    }

    /// Returns the matching raw rule string if the domain is allowed.
    pub fn match_domain(&self, query: &str) -> Option<&str> {
        let normalized = normalize_domain_query(query);
        if normalized.is_empty() {
            return None;
        }

        // 1. Check exact domains (and subdomains if auto_subdomains is true)
        for (domain, raw) in &self.exact_domains {
            if normalized == *domain {
                return Some(raw.as_str());
            }
            if self.auto_subdomains && is_subdomain_of(&normalized, domain) {
                return Some(raw.as_str());
            }
        }

        // 2. Check explicit wildcards (*.example.com matches example.com and foo.example.com)
        for (suffix, raw) in &self.wildcard_domains {
            if normalized == *suffix || is_subdomain_of(&normalized, suffix) {
                return Some(raw.as_str());
            }
        }

        None
    }

    pub fn match_ip(&self, ip: IpAddr) -> Option<&str> {
        for (allowed, raw) in &self.ips {
            if *allowed == ip {
                return Some(raw.as_str());
            }
        }
        for (cidr, raw) in &self.cidrs {
            if cidr.contains(ip) {
                return Some(raw.as_str());
            }
        }
        None
    }

    /// Test a user-supplied URL, domain, or IP against this matcher.
    pub fn match_input(&self, input: &str) -> Result<Option<String>, String> {
        let trimmed = input.trim();
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(self.match_ip(ip).map(|s| s.to_string()));
        }
        let host = extract_host_from_input(trimmed)?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(self.match_ip(ip).map(|s| s.to_string()));
        }
        Ok(self.match_domain(&host).map(|s| s.to_string()))
    }
}

pub fn normalize_domain_query(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_subdomain_of(candidate: &str, suffix: &str) -> bool {
    if candidate.len() <= suffix.len() {
        return false;
    }
    if !candidate.ends_with(suffix) {
        return false;
    }
    candidate.as_bytes()[candidate.len() - suffix.len() - 1] == b'.'
}

pub fn parse_whitelist_entry(raw: &str) -> Result<WhitelistRule, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("白名单条目不能为空".to_string());
    }

    // 1. Direct CIDR (e.g., 140.82.112.0/20 or 2606:4700::/32)
    if !trimmed.contains("://") && trimmed.contains('/') {
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            if let Ok(addr) = ip_part.parse::<IpAddr>() {
                let prefix = prefix_part
                    .parse::<u8>()
                    .map_err(|_| format!("无效的 CIDR 前缀长度 '{}'", prefix_part))?;
                let max_prefix = match addr {
                    IpAddr::V4(_) => 32,
                    IpAddr::V6(_) => 128,
                };
                if prefix > max_prefix {
                    return Err(format!("CIDR 前缀长度 {} 超出范围 (0..={})", prefix, max_prefix));
                }
                return Ok(WhitelistRule::Cidr {
                    raw: trimmed.to_string(),
                    cidr: Cidr { addr, prefix },
                });
            }
        }
    }

    // 2. Direct IP
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(WhitelistRule::Ip {
            raw: trimmed.to_string(),
            ip,
        });
    }

    // 3. Extract host from URL or bare domain/wildcard
    let host = extract_host_from_input(trimmed)?;

    // Host extracted from URL might be an IP (e.g., https://1.1.1.1/ or https://[2606:4700::1]/)
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(WhitelistRule::Ip {
            raw: trimmed.to_string(),
            ip,
        });
    }

    // Wildcard forms: *.example.com or .example.com
    if let Some(rest) = host.strip_prefix("*.").or_else(|| host.strip_prefix('.')) {
        let suffix = rest.trim_end_matches('.').to_ascii_lowercase();
        validate_domain(&suffix)?;
        return Ok(WhitelistRule::WildcardDomain {
            raw: trimmed.to_string(),
            suffix,
        });
    }

    let domain = host.trim_end_matches('.').to_ascii_lowercase();
    validate_domain(&domain)?;
    Ok(WhitelistRule::ExactDomain {
        raw: trimmed.to_string(),
        domain,
    })
}

pub fn extract_host_from_input(input: &str) -> Result<String, String> {
    let s = input.trim();
    let without_scheme = if let Some(idx) = s.find("://") {
        &s[idx + 3..]
    } else {
        s
    };

    // Strip path, query, fragment
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();

    if authority.is_empty() {
        return Err("无法从条目中提取主机名".to_string());
    }

    // Strip optional userinfo (user:pass@host)
    let hostport = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };

    // Handle bracketed IPv6: [2606:4700::1]:443
    if let Some(rest) = hostport.strip_prefix('[') {
        if let Some((v6, _)) = rest.split_once(']') {
            return Ok(v6.to_ascii_lowercase());
        }
        return Err("IPv6 地址缺少右括号 ']'".to_string());
    }

    // Strip optional :port (only if there is a single colon, so bare IPv6 isn't broken)
    let host = if hostport.matches(':').count() == 1 {
        hostport.split_once(':').map(|(h, _)| h).unwrap_or(hostport)
    } else {
        hostport
    };

    if host.is_empty() {
        return Err("主机名为空".to_string());
    }
    Ok(host.to_ascii_lowercase())
}

fn validate_domain(domain: &str) -> Result<(), String> {
    if domain.is_empty() || domain.len() > 253 {
        return Err(format!("无效域名长度: '{}'", domain));
    }
    if domain.contains('*') {
        return Err(format!("通配符仅支持前缀形式 '*.example.com': '{}'", domain));
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("无效域名标签: '{}'", domain));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("域名标签不能以 '-' 开头或结尾: '{}'", domain));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("域名包含非法字符: '{}'", domain));
        }
    }
    Ok(())
}

fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && in_double {
            i += 2;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'"' && !in_single {
            in_double = !in_double;
        } else if b == b'#' && !in_single && !in_double {
            if i == 0 || bytes[i - 1].is_ascii_whitespace() {
                return &line[..i];
            }
        }
        i += 1;
    }
    line
}

fn split_key_value(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'"' && !in_single {
            in_double = !in_double;
        } else if b == b':' && !in_single && !in_double {
            let next_ok = i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace();
            if next_ok {
                return Some((&line[..i], &line[i + 1..]));
            }
        }
    }
    None
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_inline_list(val: &str, line_no: usize) -> Result<Vec<String>, String> {
    let t = val.trim();
    if let Some(inner) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let mut items = Vec::new();
        for part in inner.split(',') {
            let item = unquote(part);
            if !item.is_empty() {
                items.push(item);
            }
        }
        Ok(items)
    } else if t.starts_with('[') || t.ends_with(']') {
        Err(format!("配置第 {} 行: 内联列表括号不匹配: {}", line_no, t))
    } else {
        Ok(vec![unquote(t)])
    }
}

fn parse_bool(val: &str, line_no: usize, key: &str) -> Result<bool, String> {
    match val.to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Ok(true),
        "false" | "no" | "off" | "0" => Ok(false),
        other => Err(format!(
            "配置第 {} 行: {} 需要布尔值 (true/false)，实际为 '{}'",
            line_no, key, other
        )),
    }
}

pub fn default_config_path() -> Result<PathBuf, String> {
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        if !home.is_empty() {
            return Ok(PathBuf::from(home).join(".ppnet").join("config.yml"));
        }
    }
    Err("无法确定当前用户 HOME/USERPROFILE 目录，请通过 --config 指定配置文件路径".to_string())
}

pub fn default_config_template() -> &'static str {
    r#"# ppnet 白名单配置文件 (~/.ppnet/config.yml)
#
# 运行 `ppnet on` 后，仅允许以下白名单中的网址/域名/IP 联网访问，其余流量一概拦截。
# 运行 `ppnet off` 后恢复正常联网。
# 修改本文件后，若 ppnet 已开启，可运行 `ppnet reload` 热加载生效。

# 内置应用预设白名单（可选: wechat, qq, todesk；也可用 `ppnet preset on wechat qq` 管理）
# presets:
#   - wechat
#   - qq

whitelist:
  # 支持完整 URL（自动提取域名）、精确域名、通配符域名、IP 或 CIDR
  - https://github.com
  - "*.githubusercontent.com"
  - "*.githubassets.com"
  - docs.rs
  - crates.io
  # - 140.82.112.0/20

settings:
  # 输入 example.com 时，是否自动允许其所有子域名 (*.example.com)，默认 true
  auto_subdomains: true

  # 是否允许访问局域网与本机回环 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 等)，默认 true
  allow_lan: true

  # 拦截策略: return (立即拒绝连接，无超时等待) 或 drop (静默丢包)，默认 return
  block_policy: return

  # DNS 拦截响应码: nxdomain 或 refused，默认 nxdomain
  dns_block_rcode: nxdomain

  # 本地 DNS 代理监听地址，默认 127.0.0.1:53
  dns_listen: 127.0.0.1:53

  # 备用上游 DNS（当自动检测系统原有 DNS 不可用时使用）
  fallback_dns:
    - 223.5.5.5
    - 8.8.8.8
    - 1.1.1.1

  # 定时刷新白名单域名 IP 的间隔秒数（0 表示仅按需实时 DNS 拦截放行），默认 60
  refresh_interval_secs: 60

  # 开启 ppnet 时是否断开已建立的旧连接，确保非白名单长连接立即失效，默认 true
  kill_existing_connections: true

  # 系统重启后是否自动保持开启状态（默认 false，重启后自动恢复正常网络更安全）
  persist_on_boot: false

  # （可选）ppnet update 使用的 GitHub 镜像加速前缀，无代理环境可取消注释或自定义自建镜像
  # 设为 "none" 表示禁用自动镜像回退（仅直连）
  # update_mirror: https://ghfast.top
"#
}

pub fn init_config(path: &Path, force: bool) -> Result<bool, String> {
    if path.exists() && !force {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("无法创建目录 {}: {}", parent.display(), e))?;
    }
    fs::write(path, default_config_template())
        .map_err(|e| format!("无法写入配置 {}: {}", path.display(), e))?;
    Ok(true)
}

pub fn add_entries_to_config(path: &Path, entries: &[String]) -> Result<Vec<String>, String> {
    if !path.exists() {
        init_config(path, false)?;
    }
    // Validate all incoming entries first
    for entry in entries {
        parse_whitelist_entry(entry)
            .map_err(|e| format!("无效白名单条目 '{}': {}", entry, e))?;
    }

    let content = fs::read_to_string(path)
        .map_err(|e| format!("读取配置失败 {}: {}", path.display(), e))?;
    let existing = Config::parse_yaml(&content)?;
    let mut existing_keys: HashSet<String> = existing
        .rules
        .iter()
        .map(|r| format!("{}:{}", r.kind_label(), r.normalized_display()))
        .collect();

    let mut to_add = Vec::new();
    for entry in entries {
        let rule = parse_whitelist_entry(entry)?;
        let key = format!("{}:{}", rule.kind_label(), rule.normalized_display());
        if existing_keys.insert(key) {
            to_add.push(entry.trim().to_string());
        }
    }

    if to_add.is_empty() {
        return Ok(Vec::new());
    }

    let formatted_lines: Vec<String> = to_add
        .iter()
        .map(|item| {
            if item.starts_with('*') || item.contains(':') || item.contains('#') {
                format!("  - \"{}\"", item.replace('"', "\\\""))
            } else {
                format!("  - {}", item)
            }
        })
        .collect();

    let lines: Vec<&str> = content.lines().collect();
    let mut insert_idx = None;
    let mut in_whitelist = false;
    for (i, line) in lines.iter().enumerate() {
        let stripped = strip_yaml_comment(line);
        let trimmed = stripped.trim();
        let indent = line.len() - line.trim_start_matches(' ').len();

        if indent == 0 && !trimmed.is_empty() {
            if let Some((k, _)) = split_key_value(trimmed) {
                let kl = unquote(k.trim()).to_ascii_lowercase();
                if matches!(kl.as_str(), "whitelist" | "allow" | "allowed" | "domains" | "urls" | "sites") {
                    in_whitelist = true;
                    insert_idx = Some(i + 1);
                    continue;
                } else if in_whitelist {
                    break;
                }
            }
        }
        if in_whitelist && trimmed.starts_with('-') {
            insert_idx = Some(i + 1);
        }
    }

    let new_content = if let Some(idx) = insert_idx {
        let mut out: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
        for (offset, l) in formatted_lines.iter().enumerate() {
            out.insert(idx + offset, l.clone());
        }
        let mut joined = out.join("\n");
        if !joined.ends_with('\n') {
            joined.push('\n');
        }
        joined
    } else {
        let mut joined = content;
        if !joined.ends_with('\n') && !joined.is_empty() {
            joined.push('\n');
        }
        joined.push_str("\nwhitelist:\n");
        for l in &formatted_lines {
            joined.push_str(l);
            joined.push('\n');
        }
        joined
    };

    // Sanity check parse before writing
    Config::parse_yaml(&new_content)?;
    fs::write(path, new_content)
        .map_err(|e| format!("写入配置失败 {}: {}", path.display(), e))?;
    Ok(to_add)
}

pub fn remove_entries_from_config(path: &Path, entries: &[String]) -> Result<Vec<String>, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("读取配置失败 {}: {}", path.display(), e))?;
    let existing = Config::parse_yaml(&content)?;

    let mut target_keys = HashSet::new();
    let mut target_raws = HashSet::new();
    for entry in entries {
        let trimmed = entry.trim();
        if let Some(indices) = parse_index_selector(trimmed)? {
            if existing.rules.is_empty() {
                return Err("当前白名单为空，无法按序号删除".to_string());
            }
            for idx in indices {
                if idx == 0 || idx > existing.rules.len() {
                    return Err(format!(
                        "序号 {} 超出白名单范围 (当前共 {} 条，请先运行 `ppnet list` 查看序号)",
                        idx,
                        existing.rules.len()
                    ));
                }
                let rule = &existing.rules[idx - 1];
                target_raws.insert(rule.raw().to_ascii_lowercase());
                target_keys.insert(format!("{}:{}", rule.kind_label(), rule.normalized_display()));
            }
            continue;
        }

        target_raws.insert(trimmed.to_ascii_lowercase());
        if let Ok(rule) = parse_whitelist_entry(trimmed) {
            target_keys.insert(format!("{}:{}", rule.kind_label(), rule.normalized_display()));
        }
    }

    let mut removed = Vec::new();
    let mut out_lines = Vec::new();
    let mut in_whitelist = false;

    for line in content.lines() {
        let stripped = strip_yaml_comment(line);
        let trimmed = stripped.trim();
        let indent = line.len() - line.trim_start_matches(' ').len();

        if indent == 0 && !trimmed.is_empty() && !trimmed.starts_with('-') {
            if let Some((k, _)) = split_key_value(trimmed) {
                let kl = unquote(k.trim()).to_ascii_lowercase();
                in_whitelist = matches!(
                    kl.as_str(),
                    "whitelist" | "allow" | "allowed" | "domains" | "urls" | "sites"
                );
            } else {
                in_whitelist = false;
            }
        }

        let mut should_remove = false;
        if (in_whitelist || indent == 0) && trimmed.starts_with('-') {
            if let Some(rest) = trimmed.strip_prefix('-') {
                let item = unquote(rest.trim());
                if target_raws.contains(&item.to_ascii_lowercase()) {
                    should_remove = true;
                } else if let Ok(rule) = parse_whitelist_entry(&item) {
                    let key = format!("{}:{}", rule.kind_label(), rule.normalized_display());
                    if target_keys.contains(&key) {
                        should_remove = true;
                    }
                }
                if should_remove {
                    removed.push(item);
                }
            }
        }

        if !should_remove {
            out_lines.push(line);
        }
    }

    if !removed.is_empty() {
        let mut new_content = out_lines.join("\n");
        if !new_content.ends_with('\n') {
            new_content.push('\n');
        }
        Config::parse_yaml(&new_content)?;
        fs::write(path, new_content)
            .map_err(|e| format!("写入配置失败 {}: {}", path.display(), e))?;
    }

    Ok(removed)
}

/// Parses 1-based index selectors like "3", "#3", or ranges like "2-4".
/// Returns Ok(None) if the input is not an index selector (e.g. a domain/URL/IP).
fn parse_index_selector(raw: &str) -> Result<Option<Vec<usize>>, String> {
    let s = raw.trim().strip_prefix('#').unwrap_or(raw.trim());
    if s.is_empty() {
        return Ok(None);
    }

    if s.chars().all(|c| c.is_ascii_digit()) {
        let n = s
            .parse::<usize>()
            .map_err(|_| format!("无效序号 '{}'", raw))?;
        return Ok(Some(vec![n]));
    }

    if let Some((left, right)) = s.split_once('-') {
        if !left.is_empty()
            && !right.is_empty()
            && left.chars().all(|c| c.is_ascii_digit())
            && right.chars().all(|c| c.is_ascii_digit())
        {
            let start = left
                .parse::<usize>()
                .map_err(|_| format!("无效序号范围 '{}'", raw))?;
            let end = right
                .parse::<usize>()
                .map_err(|_| format!("无效序号范围 '{}'", raw))?;
            if start == 0 || end < start {
                return Err(format!("无效序号范围 '{}'（起始序号需 >= 1 且 <= 结束序号）", raw));
            }
            return Ok(Some((start..=end).collect()));
        }
    }

    Ok(None)
}

pub fn enable_presets_in_config(path: &Path, names: &[String]) -> Result<Vec<String>, String> {
    if !path.exists() {
        init_config(path, false)?;
    }

    let mut validated = Vec::new();
    for raw in names {
        let def = find_preset(raw).ok_or_else(|| {
            format!(
                "未知预设 '{}'（可选预设: {}）",
                raw,
                available_preset_names().join(", ")
            )
        })?;
        if !validated.contains(&def.name.to_string()) {
            validated.push(def.name.to_string());
        }
    }

    let content = fs::read_to_string(path)
        .map_err(|e| format!("读取配置失败 {}: {}", path.display(), e))?;
    let existing = Config::parse_yaml(&content)?;
    let existing_set: HashSet<String> = existing.presets.iter().cloned().collect();

    let to_add: Vec<String> = validated
        .into_iter()
        .filter(|n| !existing_set.contains(n))
        .collect();
    if to_add.is_empty() {
        return Ok(Vec::new());
    }

    let mut lines: Vec<String> = content.lines().map(|s| s.to_string()).collect();
    let mut presets_header_idx: Option<usize> = None;
    let mut presets_inline_items: Option<Vec<String>> = None;
    let mut insert_idx: Option<usize> = None;
    let mut whitelist_idx: Option<usize> = None;
    let mut in_presets = false;

    for (i, line) in lines.iter().enumerate() {
        let stripped = strip_yaml_comment(line);
        let trimmed = stripped.trim();
        let indent = line.len() - line.trim_start_matches(' ').len();

        if indent == 0 && !trimmed.is_empty() && !trimmed.starts_with('-') {
            if let Some((k, v)) = split_key_value(trimmed) {
                let kl = unquote(k.trim()).to_ascii_lowercase();
                if matches!(kl.as_str(), "presets" | "preset" | "apps") {
                    in_presets = true;
                    presets_header_idx = Some(i);
                    insert_idx = Some(i + 1);
                    let vt = v.trim();
                    if !vt.is_empty() {
                        presets_inline_items = Some(parse_inline_list(vt, i + 1)?);
                    }
                    continue;
                } else {
                    if in_presets {
                        in_presets = false;
                    }
                    if whitelist_idx.is_none()
                        && matches!(
                            kl.as_str(),
                            "whitelist" | "allow" | "allowed" | "domains" | "urls" | "sites"
                        )
                    {
                        whitelist_idx = Some(i);
                    }
                }
            }
        }
        if in_presets && trimmed.starts_with('-') {
            insert_idx = Some(i + 1);
        }
    }

    if let (Some(h_idx), Some(inline_existing)) = (presets_header_idx, presets_inline_items) {
        // Convert inline `presets: [a]` to clean multi-line block
        let mut combined = inline_existing;
        combined.extend(to_add.iter().cloned());
        lines[h_idx] = "presets:".to_string();
        for (offset, item) in combined.iter().enumerate() {
            lines.insert(h_idx + 1 + offset, format!("  - {}", item));
        }
    } else if let Some(idx) = insert_idx {
        for (offset, item) in to_add.iter().enumerate() {
            lines.insert(idx + offset, format!("  - {}", item));
        }
    } else if let Some(w_idx) = whitelist_idx {
        let mut block = vec!["presets:".to_string()];
        for item in &to_add {
            block.push(format!("  - {}", item));
        }
        block.push(String::new());
        for (offset, l) in block.into_iter().enumerate() {
            lines.insert(w_idx + offset, l);
        }
    } else {
        if !lines.is_empty() && !lines.last().unwrap().trim().is_empty() {
            lines.push(String::new());
        }
        lines.push("presets:".to_string());
        for item in &to_add {
            lines.push(format!("  - {}", item));
        }
    }

    let mut new_content = lines.join("\n");
    if !new_content.ends_with('\n') {
        new_content.push('\n');
    }
    Config::parse_yaml(&new_content)?;
    fs::write(path, new_content)
        .map_err(|e| format!("写入配置失败 {}: {}", path.display(), e))?;
    Ok(to_add)
}

pub fn disable_presets_in_config(path: &Path, names: &[String]) -> Result<Vec<String>, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("读取配置失败 {}: {}", path.display(), e))?;
    let targets: HashSet<String> = names.iter().map(|s| s.trim().to_ascii_lowercase()).collect();

    let mut removed = Vec::new();
    let mut out_lines: Vec<String> = Vec::new();
    let mut in_presets = false;
    let mut presets_header_out_idx: Option<usize> = None;
    let mut presets_remaining: usize = 0;

    for line in content.lines() {
        let stripped = strip_yaml_comment(line);
        let trimmed = stripped.trim();
        let indent = line.len() - line.trim_start_matches(' ').len();

        if indent == 0 && !trimmed.is_empty() && !trimmed.starts_with('-') {
            if let Some((k, v)) = split_key_value(trimmed) {
                let kl = unquote(k.trim()).to_ascii_lowercase();
                if matches!(kl.as_str(), "presets" | "preset" | "apps") {
                    in_presets = true;
                    let vt = v.trim();
                    if !vt.is_empty() {
                        // Handle inline `presets: [wechat, qq]`
                        let items = parse_inline_list(vt, 1)?;
                        let mut kept = Vec::new();
                        for item in items {
                            if targets.contains(&item.to_ascii_lowercase()) {
                                removed.push(item);
                            } else {
                                kept.push(item);
                            }
                        }
                        if !kept.is_empty() {
                            out_lines.push("presets:".to_string());
                            for item in kept {
                                out_lines.push(format!("  - {}", item));
                            }
                        }
                        in_presets = false;
                        continue;
                    }
                    presets_header_out_idx = Some(out_lines.len());
                    presets_remaining = 0;
                    out_lines.push(line.to_string());
                    continue;
                } else {
                    if in_presets && presets_remaining == 0 {
                        if let Some(h_idx) = presets_header_out_idx.take() {
                            out_lines.remove(h_idx);
                        }
                    }
                    in_presets = false;
                }
            }
        }

        if in_presets && trimmed.starts_with('-') {
            if let Some(rest) = trimmed.strip_prefix('-') {
                let item = unquote(rest.trim());
                if targets.contains(&item.to_ascii_lowercase()) {
                    removed.push(item);
                    continue;
                } else {
                    presets_remaining += 1;
                }
            }
        }

        out_lines.push(line.to_string());
    }

    if in_presets && presets_remaining == 0 {
        if let Some(h_idx) = presets_header_out_idx {
            if h_idx < out_lines.len() {
                out_lines.remove(h_idx);
            }
        }
    }

    if !removed.is_empty() {
        let mut new_content = out_lines.join("\n");
        if !new_content.ends_with('\n') {
            new_content.push('\n');
        }
        Config::parse_yaml(&new_content)?;
        fs::write(path, new_content)
            .map_err(|e| format!("写入配置失败 {}: {}", path.display(), e))?;
    }

    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_default_template() {
        let cfg = Config::parse_yaml(default_config_template()).expect("default template should parse");
        assert!(cfg.rules.len() >= 4);
        assert!(cfg.settings.auto_subdomains);
        assert!(cfg.settings.allow_lan);
        assert_eq!(cfg.settings.block_policy, BlockPolicy::Return);
        assert_eq!(cfg.settings.dns_block_rcode, DnsBlockRcode::NxDomain);
        assert_eq!(cfg.settings.fallback_dns.len(), 3);
    }

    #[test]
    fn test_url_and_wildcard_and_cidr_matching() {
        let yaml = r#"
whitelist:
  - https://github.com/org/repo?tab=1
  - "*.openai.com"
  - 140.82.112.0/20
  - 1.2.3.4
  - https://[2606:4700:4700::1111]:443/dns
settings:
  auto_subdomains: true
"#;
        let cfg = Config::parse_yaml(yaml).unwrap();
        let m = cfg.build_matcher();
        assert!(m.match_domain("github.com").is_some());
        assert!(m.match_domain("api.github.com.").is_some());
        assert!(m.match_domain("evilgithub.com").is_none());
        assert!(m.match_domain("api.openai.com").is_some());
        assert!(m.match_domain("openai.com").is_some());
        assert!(m.match_domain("google.com").is_none());
        assert!(m.match_ip("140.82.114.5".parse().unwrap()).is_some());
        assert!(m.match_ip("140.82.128.1".parse().unwrap()).is_none());
        assert!(m.match_ip("1.2.3.4".parse().unwrap()).is_some());
        assert!(m.match_ip("2606:4700:4700::1111".parse().unwrap()).is_some());
    }

    #[test]
    fn test_auto_subdomains_false() {
        let yaml = r#"
whitelist:
  - example.com
  - "*.sub.org"
settings:
  auto_subdomains: false
"#;
        let cfg = Config::parse_yaml(yaml).unwrap();
        let m = cfg.build_matcher();
        assert!(m.match_domain("example.com").is_some());
        assert!(m.match_domain("www.example.com").is_none());
        assert!(m.match_domain("a.b.sub.org").is_some());
    }

    #[test]
    fn test_inline_list_and_minimal_list() {
        let yaml = "whitelist: [github.com, \"*.rs\"]\nfallback_dns: [8.8.8.8]\n";
        let cfg = Config::parse_yaml(yaml).unwrap();
        assert_eq!(cfg.rules.len(), 2);
        assert_eq!(cfg.settings.fallback_dns, vec!["8.8.8.8".parse::<IpAddr>().unwrap()]);

        let flat = "- github.com\n- docs.rs\n";
        let cfg2 = Config::parse_yaml(flat).unwrap();
        assert_eq!(cfg2.rules.len(), 2);
    }

    #[test]
    fn test_add_and_remove_entries_preserve_structure() {
        let tmp = std::env::temp_dir().join("ppnet_test_config_edit.yml");
        let _ = fs::remove_file(&tmp);
        assert!(init_config(&tmp, true).unwrap());

        let added = add_entries_to_config(
            &tmp,
            &[
                "https://openai.com/api".to_string(),
                "*.anthropic.com".to_string(),
                "github.com".to_string(), // already exists via https://github.com
            ],
        )
        .unwrap();
        assert_eq!(added.len(), 2);

        let cfg = Config::load(&tmp).unwrap();
        let m = cfg.build_matcher();
        assert!(m.match_domain("api.openai.com").is_some());
        assert!(m.match_domain("claude.anthropic.com").is_some());

        let removed = remove_entries_from_config(&tmp, &["openai.com".to_string()]).unwrap();
        assert_eq!(removed.len(), 1);
        let cfg2 = Config::load(&tmp).unwrap();
        assert!(cfg2.build_matcher().match_domain("openai.com").is_none());
        assert!(cfg2.build_matcher().match_domain("docs.anthropic.com").is_some());

        // Remove by 1-based list index (and multiple indices + range)
        let before_count = cfg2.rules.len();
        let first_raw = cfg2.rules[0].raw().to_string();
        let third_raw = cfg2.rules[2].raw().to_string();
        let removed_by_idx =
            remove_entries_from_config(&tmp, &["1".to_string(), "3".to_string()]).unwrap();
        assert_eq!(removed_by_idx.len(), 2);
        assert!(removed_by_idx.contains(&first_raw));
        assert!(removed_by_idx.contains(&third_raw));

        let cfg3 = Config::load(&tmp).unwrap();
        assert_eq!(cfg3.rules.len(), before_count - 2);

        // Out-of-range index should return an error
        assert!(remove_entries_from_config(&tmp, &["99".to_string()]).is_err());
        assert!(remove_entries_from_config(&tmp, &["0".to_string()]).is_err());

        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn test_presets_wechat_and_qq_matching_and_editing() {
        let yaml = r#"
presets:
  - wechat
  - qq
whitelist:
  - github.com
"#;
        let cfg = Config::parse_yaml(yaml).unwrap();
        assert_eq!(cfg.presets, vec!["wechat", "qq"]);
        let m = cfg.build_matcher();

        // WeChat domains allowed
        assert!(m.match_domain("short.weixin.qq.com").is_some());
        assert!(m.match_domain("mmbiz.qpic.cn").is_some());
        assert!(m.match_domain("res.wx.qq.com").is_some());
        // QQ domains allowed
        assert!(m.match_domain("shortconn.im.qcloud.com").is_some());
        assert!(m.match_domain("short.my-imcloud.com").is_some());
        assert!(m.match_domain("short.im.tencent.cn").is_some());
        assert!(m.match_domain("msfwifi.3g.qq.com").is_some());
        assert!(m.match_domain("multimedia.nt.qq.com.cn").is_some());
        assert!(m.match_domain("ssl.ptlogin2.qq.com").is_some());
        // Entertainment qq.com sites MUST stay blocked!
        assert!(m.match_domain("v.qq.com").is_none());
        assert!(m.match_domain("news.qq.com").is_none());
        assert!(m.match_domain("y.qq.com").is_none());
        assert!(m.match_domain("google.com").is_none());

        // Enable / disable presets in file
        let tmp = std::env::temp_dir().join("ppnet_test_presets.yml");
        let _ = fs::remove_file(&tmp);
        init_config(&tmp, true).unwrap();

        let enabled = enable_presets_in_config(&tmp, &["wechat".to_string(), "qq".to_string()]).unwrap();
        assert_eq!(enabled, vec!["wechat", "qq"]);
        let loaded = Config::load(&tmp).unwrap();
        assert_eq!(loaded.presets, vec!["wechat", "qq"]);

        let disabled = disable_presets_in_config(&tmp, &["qq".to_string()]).unwrap();
        assert_eq!(disabled, vec!["qq"]);
        let loaded2 = Config::load(&tmp).unwrap();
        assert_eq!(loaded2.presets, vec!["wechat"]);
        assert!(loaded2.build_matcher().match_domain("short.weixin.qq.com").is_some());
        assert!(loaded2.build_matcher().match_domain("shortconn.im.qcloud.com").is_none());

        let _ = fs::remove_file(&tmp);
    }
}
