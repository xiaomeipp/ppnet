use crate::state::{json_escape, parse_json, JsonValue};
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

pub const OFF_PASSWORD: &str = "ppnet123";

#[derive(Debug, Clone)]
pub enum IpcRequest {
    On {
        config_path: Option<String>,
        allow_empty: bool,
    },
    Off {
        password: Option<String>,
    },
    Reload {
        config_path: Option<String>,
        allow_empty: bool,
    },
    Status,
    Ping,
    TempAllow {
        initiator: String,
        domains: Vec<String>,
        ttl_secs: Option<u64>,
    },
    VerifyPassword {
        password: Option<String>,
    },
}

impl IpcRequest {
    pub fn off_internal() -> Self {
        IpcRequest::Off {
            password: Some(OFF_PASSWORD.to_string()),
        }
    }

    pub fn to_json_line(&self) -> String {
        match self {
            IpcRequest::On {
                config_path,
                allow_empty,
            } => {
                let cfg = match config_path {
                    Some(p) => format!("\"{}\"", json_escape(p)),
                    None => "null".to_string(),
                };
                format!(
                    "{{\"cmd\":\"on\",\"config_path\":{},\"allow_empty\":{}}}\n",
                    cfg, allow_empty
                )
            }
            IpcRequest::Off { password } => {
                let pwd = match password {
                    Some(p) => format!("\"{}\"", json_escape(p)),
                    None => "null".to_string(),
                };
                format!("{{\"cmd\":\"off\",\"password\":{}}}\n", pwd)
            }
            IpcRequest::Reload {
                config_path,
                allow_empty,
            } => {
                let cfg = match config_path {
                    Some(p) => format!("\"{}\"", json_escape(p)),
                    None => "null".to_string(),
                };
                format!(
                    "{{\"cmd\":\"reload\",\"config_path\":{},\"allow_empty\":{}}}\n",
                    cfg, allow_empty
                )
            }
            IpcRequest::Status => "{\"cmd\":\"status\"}\n".to_string(),
            IpcRequest::Ping => "{\"cmd\":\"ping\"}\n".to_string(),
            IpcRequest::TempAllow {
                initiator,
                domains,
                ttl_secs,
            } => {
                let doms: Vec<String> = domains
                    .iter()
                    .map(|d| format!("\"{}\"", json_escape(d)))
                    .collect();
                let ttl = match ttl_secs {
                    Some(v) => v.to_string(),
                    None => "null".to_string(),
                };
                format!(
                    "{{\"cmd\":\"temp_allow\",\"initiator\":\"{}\",\"domains\":[{}],\"ttl_secs\":{}}}\n",
                    json_escape(initiator),
                    doms.join(","),
                    ttl
                )
            }
            IpcRequest::VerifyPassword { password } => {
                let pwd = match password {
                    Some(p) => format!("\"{}\"", json_escape(p)),
                    None => "null".to_string(),
                };
                format!("{{\"cmd\":\"verify_password\",\"password\":{}}}\n", pwd)
            }
        }
    }

    pub fn from_json(line: &str) -> Result<Self, String> {
        let val = parse_json(line)?;
        let obj = val
            .as_object()
            .ok_or_else(|| "IPC 请求必须是 JSON 对象".to_string())?;
        let cmd = obj
            .get("cmd")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "IPC 请求缺少 cmd 字段".to_string())?;
        let config_path = obj
            .get("config_path")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let allow_empty = obj
            .get("allow_empty")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        match cmd {
            "on" => Ok(IpcRequest::On {
                config_path,
                allow_empty,
            }),
            "off" => {
                let password = obj
                    .get("password")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                Ok(IpcRequest::Off { password })
            }
            "reload" => Ok(IpcRequest::Reload {
                config_path,
                allow_empty,
            }),
            "status" => Ok(IpcRequest::Status),
            "ping" => Ok(IpcRequest::Ping),
            "temp_allow" => {
                let initiator = obj
                    .get("initiator")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let domains = obj
                    .get("domains")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                let ttl_secs = obj.get("ttl_secs").and_then(|v| v.as_u64());
                Ok(IpcRequest::TempAllow {
                    initiator,
                    domains,
                    ttl_secs,
                })
            }
            "verify_password" => {
                let password = obj
                    .get("password")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                Ok(IpcRequest::VerifyPassword { password })
            }
            other => Err(format!("未知 IPC 命令 '{}'", other)),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DaemonStatus {
    pub active: bool,
    pub pid: u32,
    pub uptime_secs: u64,
    pub config_path: String,
    pub rules_domains: usize,
    pub rules_wildcards: usize,
    pub rules_ips: usize,
    pub allowed_ips_count: usize,
    pub allow_lan: bool,
    pub block_policy: String,
    pub dns_listen: String,
    pub upstreams: Vec<String>,
    pub services: Vec<String>,
    pub dns_total: u64,
    pub dns_allowed: u64,
    pub dns_blocked: u64,
    pub recent_blocked: Vec<String>,
    pub recent_allowed: Vec<String>,
    pub temp_allowed_count: usize,
    pub temp_allowed: Vec<String>,
}

impl DaemonStatus {
    fn to_json(&self) -> String {
        let fmt_str_array = |items: &[String]| -> String {
            let escaped: Vec<String> = items
                .iter()
                .map(|s| format!("\"{}\"", json_escape(s)))
                .collect();
            format!("[{}]", escaped.join(","))
        };

        format!(
            "{{\"active\":{},\"pid\":{},\"uptime_secs\":{},\"config_path\":\"{}\",\"rules_domains\":{},\"rules_wildcards\":{},\"rules_ips\":{},\"allowed_ips_count\":{},\"allow_lan\":{},\"block_policy\":\"{}\",\"dns_listen\":\"{}\",\"upstreams\":{},\"services\":{},\"dns_total\":{},\"dns_allowed\":{},\"dns_blocked\":{},\"recent_blocked\":{},\"recent_allowed\":{},\"temp_allowed_count\":{},\"temp_allowed\":{}}}",
            self.active,
            self.pid,
            self.uptime_secs,
            json_escape(&self.config_path),
            self.rules_domains,
            self.rules_wildcards,
            self.rules_ips,
            self.allowed_ips_count,
            self.allow_lan,
            json_escape(&self.block_policy),
            json_escape(&self.dns_listen),
            fmt_str_array(&self.upstreams),
            fmt_str_array(&self.services),
            self.dns_total,
            self.dns_allowed,
            self.dns_blocked,
            fmt_str_array(&self.recent_blocked),
            fmt_str_array(&self.recent_allowed),
            self.temp_allowed_count,
            fmt_str_array(&self.temp_allowed),
        )
    }

    fn from_json_value(val: &JsonValue) -> Option<Self> {
        let obj = val.as_object()?;
        let read_str_vec = |key: &str| -> Vec<String> {
            obj.get(key)
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default()
        };

        Some(Self {
            active: obj.get("active").and_then(|v| v.as_bool()).unwrap_or(false),
            pid: obj.get("pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            uptime_secs: obj.get("uptime_secs").and_then(|v| v.as_u64()).unwrap_or(0),
            config_path: obj
                .get("config_path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            rules_domains: obj.get("rules_domains").and_then(|v| v.as_u64()).unwrap_or(0) as usize,
            rules_wildcards: obj
                .get("rules_wildcards")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize,
            rules_ips: obj.get("rules_ips").and_then(|v| v.as_u64()).unwrap_or(0) as usize,
            allowed_ips_count: obj
                .get("allowed_ips_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize,
            allow_lan: obj
                .get("allow_lan")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
            block_policy: obj
                .get("block_policy")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            dns_listen: obj
                .get("dns_listen")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            upstreams: read_str_vec("upstreams"),
            services: read_str_vec("services"),
            dns_total: obj.get("dns_total").and_then(|v| v.as_u64()).unwrap_or(0),
            dns_allowed: obj.get("dns_allowed").and_then(|v| v.as_u64()).unwrap_or(0),
            dns_blocked: obj.get("dns_blocked").and_then(|v| v.as_u64()).unwrap_or(0),
            recent_blocked: read_str_vec("recent_blocked"),
            recent_allowed: read_str_vec("recent_allowed"),
            temp_allowed_count: obj
                .get("temp_allowed_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize,
            temp_allowed: read_str_vec("temp_allowed"),
        })
    }
}

#[derive(Debug, Clone)]
pub struct IpcResponse {
    pub ok: bool,
    pub message: String,
    pub status: Option<DaemonStatus>,
}

impl IpcResponse {
    pub fn ok(message: impl Into<String>, status: Option<DaemonStatus>) -> Self {
        Self {
            ok: true,
            message: message.into(),
            status,
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            message: message.into(),
            status: None,
        }
    }

    pub fn to_json_line(&self) -> String {
        let status_json = match &self.status {
            Some(s) => s.to_json(),
            None => "null".to_string(),
        };
        format!(
            "{{\"ok\":{},\"message\":\"{}\",\"status\":{}}}\n",
            self.ok,
            json_escape(&self.message),
            status_json
        )
    }

    pub fn from_json(line: &str) -> Result<Self, String> {
        let val = parse_json(line)?;
        let obj = val
            .as_object()
            .ok_or_else(|| "IPC 响应必须是 JSON 对象".to_string())?;
        let ok = obj.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        let message = obj
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let status = obj.get("status").and_then(DaemonStatus::from_json_value);
        Ok(Self {
            ok,
            message,
            status,
        })
    }
}

#[cfg(unix)]
pub fn send_request(socket_path: &Path, req: &IpcRequest) -> Result<IpcResponse, String> {
    let mut stream = UnixStream::connect(socket_path).map_err(|e| {
        format!(
            "无法连接 ppnet 常驻守护进程 ({}): {}\n提示: 请先运行 `sudo ppnet install` 安装并启动系统常驻服务",
            socket_path.display(),
            e
        )
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let payload = req.to_json_line();
    stream
        .write_all(payload.as_bytes())
        .map_err(|e| format!("发送 IPC 请求失败: {}", e))?;
    let _ = stream.flush();

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("读取守护进程响应失败: {}", e))?;
    if line.trim().is_empty() {
        return Err("守护进程意外关闭了连接".to_string());
    }
    IpcResponse::from_json(&line)
}

#[cfg(windows)]
pub fn send_request(socket_path: &Path, req: &IpcRequest) -> Result<IpcResponse, String> {
    use std::fs::OpenOptions;
    use std::thread;

    let mut last_err = None;
    let mut pipe = None;
    for _ in 0..25 {
        match OpenOptions::new().read(true).write(true).open(socket_path) {
            Ok(f) => {
                pipe = Some(f);
                break;
            }
            Err(e) if e.raw_os_error() == Some(231) => {
                // ERROR_PIPE_BUSY: wait briefly for server to re-create pipe instance
                last_err = Some(e);
                thread::sleep(Duration::from_millis(40));
            }
            Err(e) => {
                last_err = Some(e);
                break;
            }
        }
    }
    let mut stream = pipe.ok_or_else(|| {
        format!(
            "无法连接 ppnet 常驻服务 ({}): {}\n提示: 请以管理员身份运行 `ppnet install` 安装并启动 Windows 服务",
            socket_path.display(),
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "pipe unavailable".to_string())
        )
    })?;

    let payload = req.to_json_line();
    stream
        .write_all(payload.as_bytes())
        .map_err(|e| format!("发送 IPC 请求失败: {}", e))?;
    let _ = stream.flush();

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("读取守护进程响应失败: {}", e))?;
    if line.trim().is_empty() {
        return Err("守护进程意外关闭了连接".to_string());
    }
    IpcResponse::from_json(&line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ipc_roundtrip() {
        let req = IpcRequest::On {
            config_path: Some("/Users/pp/.ppnet/config.yml".to_string()),
            allow_empty: false,
        };
        let parsed = IpcRequest::from_json(&req.to_json_line()).unwrap();
        match parsed {
            IpcRequest::On {
                config_path,
                allow_empty,
            } => {
                assert_eq!(config_path.as_deref(), Some("/Users/pp/.ppnet/config.yml"));
                assert!(!allow_empty);
            }
            _ => panic!("unexpected request variant"),
        }

        let resp = IpcResponse::ok(
            "已开启",
            Some(DaemonStatus {
                active: true,
                pid: 4242,
                uptime_secs: 120,
                config_path: "/Users/pp/.ppnet/config.yml".to_string(),
                rules_domains: 3,
                rules_wildcards: 2,
                rules_ips: 1,
                allowed_ips_count: 10,
                allow_lan: true,
                block_policy: "return".to_string(),
                dns_listen: "127.0.0.1:53".to_string(),
                upstreams: vec!["223.5.5.5".to_string()],
                services: vec!["Wi-Fi".to_string()],
                dns_total: 100,
                dns_allowed: 40,
                dns_blocked: 60,
                recent_blocked: vec!["ads.example.com".to_string()],
                recent_allowed: vec!["github.com".to_string()],
                temp_allowed_count: 1,
                temp_allowed: vec!["xmcdn.oss-cn-shanghai.aliyuncs.com (via acgo.cn, 9m50s)".to_string()],
            }),
        );
        let decoded = IpcResponse::from_json(&resp.to_json_line()).unwrap();
        assert!(decoded.ok);
        assert_eq!(decoded.message, "已开启");
        let st = decoded.status.unwrap();
        assert!(st.active);
        assert_eq!(st.pid, 4242);
        assert_eq!(st.recent_blocked, vec!["ads.example.com".to_string()]);
        assert_eq!(st.temp_allowed_count, 1);

        let ta_req = IpcRequest::TempAllow {
            initiator: "acgo.cn".to_string(),
            domains: vec!["xmcdn.oss-cn-shanghai.aliyuncs.com".to_string()],
            ttl_secs: Some(600),
        };
        let ta_parsed = IpcRequest::from_json(&ta_req.to_json_line()).unwrap();
        match ta_parsed {
            IpcRequest::TempAllow {
                initiator,
                domains,
                ttl_secs,
            } => {
                assert_eq!(initiator, "acgo.cn");
                assert_eq!(domains, vec!["xmcdn.oss-cn-shanghai.aliyuncs.com".to_string()]);
                assert_eq!(ttl_secs, Some(600));
            }
            _ => panic!("unexpected request variant"),
        }

        let off_req = IpcRequest::off_internal();
        let off_parsed = IpcRequest::from_json(&off_req.to_json_line()).unwrap();
        match off_parsed {
            IpcRequest::Off { password } => {
                assert_eq!(password.as_deref(), Some(OFF_PASSWORD));
            }
            _ => panic!("unexpected request variant"),
        }
    }
}
