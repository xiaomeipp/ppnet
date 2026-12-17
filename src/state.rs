use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const AUTH_MAX_FAILED_ATTEMPTS: u32 = 3;
pub const AUTH_LOCK_DURATION_SECS: u64 = 3600;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthLockState {
    pub failed_attempts: u32,
    pub locked_until_unix: u64,
}

impl AuthLockState {
    pub fn load(path: &Path) -> Self {
        let Ok(content) = fs::read_to_string(path) else {
            return Self::default();
        };
        let Ok(val) = parse_json(&content) else {
            return Self::default();
        };
        let Some(obj) = val.as_object() else {
            return Self::default();
        };
        Self {
            failed_attempts: obj
                .get("failed_attempts")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32,
            locked_until_unix: obj
                .get("locked_until_unix")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
        }
    }

    pub fn save(&self, path: &Path) {
        if self.failed_attempts == 0 && self.locked_until_unix == 0 {
            let _ = fs::remove_file(path);
            return;
        }
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = path.with_extension("json.tmp");
        let data = format!(
            "{{\n  \"failed_attempts\": {},\n  \"locked_until_unix\": {}\n}}\n",
            self.failed_attempts, self.locked_until_unix
        );
        if fs::write(&tmp, data).is_ok() {
            let _ = fs::rename(&tmp, path);
        }
    }

    pub fn remaining_lock_secs(&self, now_unix: u64) -> Option<u64> {
        if self.locked_until_unix > now_unix {
            Some(self.locked_until_unix - now_unix)
        } else {
            None
        }
    }

    pub fn check_locked_at(&mut self, now_unix: u64) -> Result<(), String> {
        if let Some(rem) = self.remaining_lock_secs(now_unix) {
            return Err(format!(
                "密码连续输错 {} 次，已锁定，请 {} 后再试",
                AUTH_MAX_FAILED_ATTEMPTS,
                format_lock_remaining(rem)
            ));
        }
        if self.locked_until_unix > 0 && self.locked_until_unix <= now_unix {
            self.failed_attempts = 0;
            self.locked_until_unix = 0;
        }
        Ok(())
    }

    pub fn verify_at(
        &mut self,
        password: Option<&str>,
        expected: &str,
        now_unix: u64,
    ) -> Result<(), String> {
        self.check_locked_at(now_unix)?;
        if password == Some(expected) {
            self.failed_attempts = 0;
            self.locked_until_unix = 0;
            return Ok(());
        }
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        if self.failed_attempts >= AUTH_MAX_FAILED_ATTEMPTS {
            self.locked_until_unix = now_unix.saturating_add(AUTH_LOCK_DURATION_SECS);
            self.failed_attempts = 0;
            Err(format!(
                "密码连续输错 {} 次，已锁定 1 小时（{} 后解锁）",
                AUTH_MAX_FAILED_ATTEMPTS,
                format_lock_remaining(AUTH_LOCK_DURATION_SECS)
            ))
        } else {
            let left = AUTH_MAX_FAILED_ATTEMPTS - self.failed_attempts;
            Err(format!(
                "密码错误（连续输错 {}/{} 次，再错 {} 次将锁定 1 小时）",
                self.failed_attempts, AUTH_MAX_FAILED_ATTEMPTS, left
            ))
        }
    }
}

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn format_lock_remaining(secs: u64) -> String {
    let mins = secs / 60;
    let rem = secs % 60;
    if mins > 0 && rem > 0 {
        format!("{} 分 {} 秒", mins, rem)
    } else if mins > 0 {
        format!("{} 分钟", mins)
    } else {
        format!("{} 秒", rem)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsBackup {
    pub service: String,
    /// None means DHCP ("Empty" in networksetup)
    pub servers: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PersistedState {
    pub active: bool,
    pub config_path: String,
    pub pf_token: Option<String>,
    pub persist_on_boot: bool,
    pub dns_backups: Vec<DnsBackup>,
}

impl PersistedState {
    pub fn load(path: &Path) -> Result<Option<Self>, String> {
        if !path.exists() {
            return Ok(None);
        }
        let content = fs::read_to_string(path)
            .map_err(|e| format!("读取状态文件 {} 失败: {}", path.display(), e))?;
        if content.trim().is_empty() {
            return Ok(None);
        }
        Self::from_json(&content).map(Some)
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("创建状态目录 {} 失败: {}", parent.display(), e))?;
        }
        let tmp = path.with_extension("json.tmp");
        let data = self.to_json();
        fs::write(&tmp, data)
            .map_err(|e| format!("写入临时状态文件 {} 失败: {}", tmp.display(), e))?;
        fs::rename(&tmp, path)
            .map_err(|e| format!("原子替换状态文件 {} 失败: {}", path.display(), e))?;
        Ok(())
    }

    pub fn clear(path: &Path) -> Result<(), String> {
        if path.exists() {
            fs::remove_file(path)
                .map_err(|e| format!("删除状态文件 {} 失败: {}", path.display(), e))?;
        }
        Ok(())
    }

    pub fn to_json(&self) -> String {
        let mut out = String::from("{\n");
        out.push_str(&format!("  \"active\": {},\n", self.active));
        out.push_str(&format!(
            "  \"config_path\": \"{}\",\n",
            json_escape(&self.config_path)
        ));
        match &self.pf_token {
            Some(tok) => out.push_str(&format!("  \"pf_token\": \"{}\",\n", json_escape(tok))),
            None => out.push_str("  \"pf_token\": null,\n"),
        }
        out.push_str(&format!("  \"persist_on_boot\": {},\n", self.persist_on_boot));
        out.push_str("  \"dns_backups\": [\n");
        for (i, b) in self.dns_backups.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str(&format!(
                "      \"service\": \"{}\",\n",
                json_escape(&b.service)
            ));
            match &b.servers {
                Some(servers) => {
                    let items: Vec<String> = servers
                        .iter()
                        .map(|s| format!("\"{}\"", json_escape(s)))
                        .collect();
                    out.push_str(&format!("      \"servers\": [{}]\n", items.join(", ")));
                }
                None => {
                    out.push_str("      \"servers\": null\n");
                }
            }
            if i + 1 < self.dns_backups.len() {
                out.push_str("    },\n");
            } else {
                out.push_str("    }\n");
            }
        }
        out.push_str("  ]\n");
        out.push_str("}\n");
        out
    }

    pub fn from_json(s: &str) -> Result<Self, String> {
        let val = parse_json(s)?;
        let obj = val
            .as_object()
            .ok_or_else(|| "状态文件根节点必须是 JSON 对象".to_string())?;

        let active = obj
            .get("active")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let config_path = obj
            .get("config_path")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let pf_token = obj
            .get("pf_token")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let persist_on_boot = obj
            .get("persist_on_boot")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let mut dns_backups = Vec::new();
        if let Some(arr) = obj.get("dns_backups").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(m) = item.as_object() {
                    let service = m
                        .get("service")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if service.is_empty() {
                        continue;
                    }
                    let servers = match m.get("servers") {
                        Some(JsonValue::Array(list)) => {
                            let mut sv = Vec::new();
                            for s in list {
                                if let Some(st) = s.as_str() {
                                    sv.push(st.to_string());
                                }
                            }
                            Some(sv)
                        }
                        _ => None,
                    };
                    dns_backups.push(DnsBackup { service, servers });
                }
            }
        }

        Ok(Self {
            active,
            config_path,
            pf_token,
            persist_on_boot,
            dns_backups,
        })
    }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

// Lightweight reusable JSON parser (also used by ipc.rs)
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Number(n) if *n >= 0.0 => Some(*n as u64),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(m) => Some(m),
            _ => None,
        }
    }
}

pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("JSON 末尾存在多余字符 (pos={})", parser.pos));
    }
    Ok(val)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b't') => self.parse_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonValue::Bool(false)),
            Some(b'n') => self.parse_literal(b"null", JsonValue::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            Some(c) => Err(format!("意外的 JSON 字符 '{}' (pos={})", c as char, self.pos)),
            None => Err("JSON 意外结束".to_string()),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(val)
        } else {
            Err(format!("无效 JSON 字面量 (pos={})", self.pos))
        }
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "无效 UTF-8 数字".to_string())?;
        let n = s
            .parse::<f64>()
            .map_err(|_| format!("无效 JSON 数字 '{}'", s))?;
        Ok(JsonValue::Number(n))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("期望 '\"'".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err("JSON 转义字符截断".to_string());
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err("JSON \\u 转义截断".to_string());
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| "无效 \\u 转义".to_string())?;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| format!("无效 \\u 十六进制 '{}'", hex))?;
                            self.pos += 4;
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                            }
                        }
                        other => return Err(format!("未知 JSON 转义 '\\{}'", other as char)),
                    }
                }
                _ => {
                    // Handle multi-byte UTF-8 sequence
                    let start = self.pos - 1;
                    let char_len = utf8_char_width(b);
                    if start + char_len > self.bytes.len() {
                        return Err("JSON 字符串 UTF-8 截断".to_string());
                    }
                    let s = std::str::from_utf8(&self.bytes[start..start + char_len])
                        .map_err(|_| "JSON 包含无效 UTF-8".to_string())?;
                    out.push_str(s);
                    self.pos = start + char_len;
                }
            }
        }
        Err("JSON 字符串未闭合".to_string())
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // skip '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(format!("JSON 数组缺少 ',' 或 ']' (pos={})", self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // skip '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("JSON 对象缺少 ':' (pos={})", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(format!("JSON 对象缺少 ',' 或 '}}' (pos={})", self.pos)),
            }
        }
    }
}

fn utf8_char_width(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if (first & 0xE0) == 0xC0 {
        2
    } else if (first & 0xF0) == 0xE0 {
        3
    } else {
        4
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_state_roundtrip_json() {
        let state = PersistedState {
            active: true,
            config_path: "/Users/pp/.ppnet/config.yml".to_string(),
            pf_token: Some("1234567890".to_string()),
            persist_on_boot: false,
            dns_backups: vec![
                DnsBackup {
                    service: "Wi-Fi".to_string(),
                    servers: None,
                },
                DnsBackup {
                    service: "USB 10/100/1000 LAN".to_string(),
                    servers: Some(vec!["223.5.5.5".to_string(), "8.8.8.8".to_string()]),
                },
            ],
        };
        let encoded = state.to_json();
        let decoded = PersistedState::from_json(&encoded).unwrap();
        assert_eq!(state, decoded);
    }

    #[test]
    fn test_auth_lock_three_failures_lock_one_hour() {
        let mut st = AuthLockState::default();
        let t0 = 1_700_000_000u64;

        // 1st wrong
        let e1 = st.verify_at(Some("bad1"), "ppnet123", t0).unwrap_err();
        assert!(e1.contains("1/3"));
        assert_eq!(st.failed_attempts, 1);
        assert_eq!(st.locked_until_unix, 0);

        // 2nd wrong
        let e2 = st.verify_at(Some("bad2"), "ppnet123", t0 + 1).unwrap_err();
        assert!(e2.contains("2/3"));
        assert_eq!(st.failed_attempts, 2);
        assert_eq!(st.locked_until_unix, 0);

        // 3rd wrong -> locked for 3600s
        let e3 = st.verify_at(Some("bad3"), "ppnet123", t0 + 2).unwrap_err();
        assert!(e3.contains("锁定 1 小时"));
        assert_eq!(st.locked_until_unix, t0 + 2 + 3600);

        // Even correct password is rejected while locked
        let e_locked = st.verify_at(Some("ppnet123"), "ppnet123", t0 + 100).unwrap_err();
        assert!(e_locked.contains("已锁定"));

        // After 1 hour, correct password succeeds and resets state
        assert!(st.verify_at(Some("ppnet123"), "ppnet123", t0 + 2 + 3600).is_ok());
        assert_eq!(st.failed_attempts, 0);
        assert_eq!(st.locked_until_unix, 0);

        // Wrong twice then right resets consecutive counter
        assert!(st.verify_at(Some("bad"), "ppnet123", t0 + 4000).is_err());
        assert!(st.verify_at(Some("bad"), "ppnet123", t0 + 4001).is_err());
        assert!(st.verify_at(Some("ppnet123"), "ppnet123", t0 + 4002).is_ok());
        assert_eq!(st.failed_attempts, 0);
    }
}
