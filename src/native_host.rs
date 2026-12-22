use crate::ipc::{self, IpcRequest};
use crate::state::{json_escape, parse_json};
use std::env;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub const NATIVE_HOST_NAME: &str = "com.ppnet.bridge";
pub const DEFAULT_CHROME_EXT_ID: &str = "gedoafbgldoidgcioieponifbalbgncd";

const MAX_NATIVE_MSG_LEN: usize = 1024 * 1024;

const EXT_MANIFEST_JSON: &str = include_str!("../chrome-extension/manifest.json");
const EXT_BACKGROUND_JS: &str = include_str!("../chrome-extension/background.js");
const EXT_POPUP_HTML: &str = include_str!("../chrome-extension/popup.html");
const EXT_POPUP_JS: &str = include_str!("../chrome-extension/popup.js");

/// Runs the Chrome Native Messaging host loop over stdin/stdout,
/// forwarding messages to the ppnet daemon Unix socket.
pub fn run_native_host(socket_path: &Path) -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    while let Some(msg_str) = read_native_message(&mut reader)? {
        let resp_json = handle_native_message(&msg_str, socket_path);
        write_native_message(&mut writer, &resp_json)?;
    }
    Ok(())
}

fn read_native_message<R: Read>(reader: &mut R) -> Result<Option<String>, String> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(format!("读取 Native Messaging 长度头失败: {}", e)),
    }
    let msg_len = u32::from_le_bytes(len_buf) as usize;
    if msg_len == 0 || msg_len > MAX_NATIVE_MSG_LEN {
        return Err(format!("非法 Native Messaging 消息长度: {}", msg_len));
    }
    let mut buf = vec![0u8; msg_len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| format!("读取 Native Messaging 消息体失败: {}", e))?;
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| format!("Native Messaging 消息非有效 UTF-8: {}", e))
}

fn write_native_message<W: Write>(writer: &mut W, json: &str) -> Result<(), String> {
    let bytes = json.as_bytes();
    let len = u32::try_from(bytes.len())
        .map_err(|_| "Native Messaging 响应过大".to_string())?;
    writer
        .write_all(&len.to_le_bytes())
        .map_err(|e| format!("写入 Native Messaging 长度头失败: {}", e))?;
    writer
        .write_all(bytes)
        .map_err(|e| format!("写入 Native Messaging 响应失败: {}", e))?;
    writer
        .flush()
        .map_err(|e| format!("刷新 Native Messaging 输出失败: {}", e))?;
    Ok(())
}

fn handle_native_message(raw: &str, socket_path: &Path) -> String {
    let val = match parse_json(raw) {
        Ok(v) => v,
        Err(e) => {
            return format!(
                "{{\"ok\":false,\"message\":\"{}\"}}",
                json_escape(&format!("JSON 解析失败: {}", e))
            );
        }
    };
    let obj = match val.as_object() {
        Some(o) => o,
        None => return "{\"ok\":false,\"message\":\"请求必须是 JSON 对象\"}".to_string(),
    };

    let id_prefix = match obj.get("id").and_then(|v| v.as_u64()) {
        Some(id) => format!("\"id\":{},", id),
        None => String::new(),
    };

    let cmd = obj.get("cmd").and_then(|v| v.as_str()).unwrap_or("");
    match cmd {
        "ping" => match ipc::send_request(socket_path, &IpcRequest::Ping) {
            Ok(resp) => format!(
                "{{{}\"ok\":{},\"message\":\"{}\"}}",
                id_prefix,
                resp.ok,
                json_escape(&resp.message)
            ),
            Err(e) => format!(
                "{{{}\"ok\":false,\"message\":\"{}\"}}",
                id_prefix,
                json_escape(&e)
            ),
        },
        "status" => match ipc::send_request(socket_path, &IpcRequest::Status) {
            Ok(resp) => {
                if let Some(st) = resp.status {
                    format!(
                        "{{{}\"ok\":{},\"active\":{},\"temp_allowed_count\":{},\"message\":\"{}\"}}",
                        id_prefix,
                        resp.ok,
                        st.active,
                        st.temp_allowed_count,
                        json_escape(&resp.message)
                    )
                } else {
                    format!(
                        "{{{}\"ok\":{},\"active\":false,\"temp_allowed_count\":0,\"message\":\"{}\"}}",
                        id_prefix,
                        resp.ok,
                        json_escape(&resp.message)
                    )
                }
            }
            Err(e) => format!(
                "{{{}\"ok\":false,\"active\":false,\"temp_allowed_count\":0,\"message\":\"{}\"}}",
                id_prefix,
                json_escape(&e)
            ),
        },
        "temp_allow" => {
            let initiator = obj
                .get("initiator")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let domains: Vec<String> = obj
                .get("domains")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let ttl_secs = obj.get("ttl_secs").and_then(|v| v.as_u64());

            let req = IpcRequest::TempAllow {
                initiator,
                domains,
                ttl_secs,
            };
            match ipc::send_request(socket_path, &req) {
                Ok(resp) => {
                    let accepted = extract_kv_usize(&resp.message, "accepted=").unwrap_or(0);
                    let newly_added = extract_kv_usize(&resp.message, "newly_added=").unwrap_or(0);
                    format!(
                        "{{{}\"ok\":{},\"accepted\":{},\"newly_added\":{},\"message\":\"{}\"}}",
                        id_prefix,
                        resp.ok,
                        accepted,
                        newly_added,
                        json_escape(&resp.message)
                    )
                }
                Err(e) => format!(
                    "{{{}\"ok\":false,\"accepted\":0,\"newly_added\":0,\"message\":\"{}\"}}",
                    id_prefix,
                    json_escape(&e)
                ),
            }
        }
        other => format!(
            "{{{}\"ok\":false,\"message\":\"{}\"}}",
            id_prefix,
            json_escape(&format!("未知命令 '{}'", other))
        ),
    }
}

fn extract_kv_usize(text: &str, prefix: &str) -> Option<usize> {
    for part in text.split_whitespace() {
        if let Some(rest) = part.strip_prefix(prefix) {
            if let Ok(n) = rest.parse::<usize>() {
                return Some(n);
            }
        }
    }
    None
}

fn home_dir() -> Result<PathBuf, String> {
    env::var("HOME")
        .or_else(|_| env::var("USERPROFILE"))
        .map(PathBuf::from)
        .map_err(|_| "无法获取 HOME/USERPROFILE 环境变量".to_string())
}

pub fn default_extension_dir() -> Result<PathBuf, String> {
    Ok(home_dir()?.join(".ppnet").join("chrome-extension"))
}

fn wrapper_script_path() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        Ok(home_dir()?.join(".ppnet").join("ppnet-native-host.cmd"))
    }
    #[cfg(unix)]
    {
        Ok(home_dir()?.join(".ppnet").join("ppnet-native-host.sh"))
    }
}

fn resolve_ppnet_bin_path() -> PathBuf {
    #[cfg(windows)]
    let installed = PathBuf::from(r"C:\Program Files\ppnet\ppnet.exe");
    #[cfg(unix)]
    let installed = PathBuf::from("/usr/local/bin/ppnet");

    if installed.exists() {
        return installed;
    }
    env::current_exe().unwrap_or(installed)
}

#[cfg(unix)]
fn browser_native_host_dirs(home: &Path) -> Vec<(&'static str, PathBuf, bool)> {
    // (browser_name, NativeMessagingHosts dir, always_create_if_missing)
    #[cfg(target_os = "macos")]
    {
        let app_support = home.join("Library").join("Application Support");
        vec![
            (
                "Google Chrome",
                app_support
                    .join("Google")
                    .join("Chrome")
                    .join("NativeMessagingHosts"),
                true,
            ),
            (
                "Google Chrome Canary",
                app_support
                    .join("Google")
                    .join("Chrome Canary")
                    .join("NativeMessagingHosts"),
                false,
            ),
            (
                "Chromium",
                app_support.join("Chromium").join("NativeMessagingHosts"),
                false,
            ),
            (
                "Microsoft Edge",
                app_support
                    .join("Microsoft Edge")
                    .join("NativeMessagingHosts"),
                false,
            ),
            (
                "Brave Browser",
                app_support
                    .join("BraveSoftware")
                    .join("Brave-Browser")
                    .join("NativeMessagingHosts"),
                false,
            ),
            (
                "Arc",
                app_support
                    .join("Arc")
                    .join("User Data")
                    .join("NativeMessagingHosts"),
                false,
            ),
        ]
    }
    #[cfg(not(target_os = "macos"))]
    {
        let cfg_dir = home.join(".config");
        vec![
            (
                "Google Chrome",
                cfg_dir.join("google-chrome").join("NativeMessagingHosts"),
                true,
            ),
            (
                "Chromium",
                cfg_dir.join("chromium").join("NativeMessagingHosts"),
                false,
            ),
            (
                "Microsoft Edge",
                cfg_dir.join("microsoft-edge").join("NativeMessagingHosts"),
                false,
            ),
            (
                "Brave Browser",
                cfg_dir
                    .join("BraveSoftware")
                    .join("Brave-Browser")
                    .join("NativeMessagingHosts"),
                false,
            ),
        ]
    }
}

pub fn install_extension(ext_dir_override: Option<PathBuf>, ext_id_override: Option<String>) -> Result<(), String> {
    let home = home_dir()?;
    let ext_dir = match ext_dir_override {
        Some(p) => p,
        None => default_extension_dir()?,
    };
    let ext_id = ext_id_override.unwrap_or_else(|| DEFAULT_CHROME_EXT_ID.to_string());
    if ext_id.len() != 32 || !ext_id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
        return Err(format!(
            "无效的 Chrome 扩展 ID '{}'（应为 32 位 a-p 小写字母）",
            ext_id
        ));
    }

    // 1. Export embedded Chrome MV3 extension files
    fs::create_dir_all(&ext_dir)
        .map_err(|e| format!("创建扩展目录 {} 失败: {}", ext_dir.display(), e))?;
    fs::write(ext_dir.join("manifest.json"), EXT_MANIFEST_JSON)
        .map_err(|e| format!("写入 manifest.json 失败: {}", e))?;
    fs::write(ext_dir.join("background.js"), EXT_BACKGROUND_JS)
        .map_err(|e| format!("写入 background.js 失败: {}", e))?;
    fs::write(ext_dir.join("popup.html"), EXT_POPUP_HTML)
        .map_err(|e| format!("写入 popup.html 失败: {}", e))?;
    fs::write(ext_dir.join("popup.js"), EXT_POPUP_JS)
        .map_err(|e| format!("写入 popup.js 失败: {}", e))?;

    // 2. Write executable Native Messaging wrapper script
    let wrapper = wrapper_script_path()?;
    if let Some(parent) = wrapper.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("创建目录 {} 失败: {}", parent.display(), e))?;
    }
    let ppnet_bin = resolve_ppnet_bin_path();
    #[cfg(unix)]
    {
        let script = format!(
            "#!/bin/sh\nexec \"{}\" native-host \"$@\"\n",
            ppnet_bin.to_string_lossy()
        );
        fs::write(&wrapper, script)
            .map_err(|e| format!("写入 native-host 启动脚本 {} 失败: {}", wrapper.display(), e))?;
        let mut perms = fs::metadata(&wrapper)
            .map_err(|e| format!("读取脚本权限失败: {}", e))?
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&wrapper, perms)
            .map_err(|e| format!("设置脚本可执行权限失败: {}", e))?;
    }
    #[cfg(windows)]
    {
        let script = format!(
            "@echo off\r\n\"{}\" native-host %*\r\n",
            ppnet_bin.to_string_lossy()
        );
        fs::write(&wrapper, script)
            .map_err(|e| format!("写入 native-host 启动脚本 {} 失败: {}", wrapper.display(), e))?;
    }

    // 3. Register Native Messaging Host manifest for Chrome & detected Chromium browsers
    let host_manifest = format!(
        "{{\n  \"name\": \"{}\",\n  \"description\": \"ppnet local firewall bridge for dynamic subresource allowlisting\",\n  \"path\": \"{}\",\n  \"type\": \"stdio\",\n  \"allowed_origins\": [\n    \"chrome-extension://{}/\"\n  ]\n}}\n",
        NATIVE_HOST_NAME,
        json_escape(&wrapper.to_string_lossy()),
        json_escape(&ext_id)
    );

    let mut installed_browsers: Vec<(&str, String)> = Vec::new();
    #[cfg(unix)]
    {
        for (name, nm_dir, always_create) in browser_native_host_dirs(&home) {
            let parent_exists = nm_dir.parent().map(|p| p.exists()).unwrap_or(false);
            if !always_create && !parent_exists {
                continue;
            }
            fs::create_dir_all(&nm_dir)
                .map_err(|e| format!("创建 {} NativeMessagingHosts 目录失败: {}", name, e))?;
            let manifest_path = nm_dir.join(format!("{}.json", NATIVE_HOST_NAME));
            fs::write(&manifest_path, &host_manifest)
                .map_err(|e| format!("写入 {} 失败: {}", manifest_path.display(), e))?;
            installed_browsers.push((name, manifest_path.display().to_string()));
        }
    }
    #[cfg(windows)]
    {
        let manifest_path = home
            .join(".ppnet")
            .join(format!("{}.json", NATIVE_HOST_NAME));
        fs::write(&manifest_path, &host_manifest)
            .map_err(|e| format!("写入 {} 失败: {}", manifest_path.display(), e))?;
        let reg_keys = [
            (
                "Google Chrome",
                format!(
                    r"HKCU\Software\Google\Chrome\NativeMessagingHosts\{}",
                    NATIVE_HOST_NAME
                ),
            ),
            (
                "Microsoft Edge",
                format!(
                    r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts\{}",
                    NATIVE_HOST_NAME
                ),
            ),
            (
                "Brave Browser",
                format!(
                    r"HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\{}",
                    NATIVE_HOST_NAME
                ),
            ),
        ];
        for (name, key) in &reg_keys {
            let status = std::process::Command::new("reg.exe")
                .args([
                    "add",
                    key,
                    "/ve",
                    "/t",
                    "REG_SZ",
                    "/d",
                    &manifest_path.to_string_lossy(),
                    "/f",
                ])
                .output();
            if let Ok(o) = status {
                if o.status.success() {
                    installed_browsers.push((name, key.clone()));
                }
            }
        }
    }

    println!("已导出 Chrome 扩展文件至: {}", ext_dir.display());
    println!("已注册 Native Messaging Host (扩展 ID: {}):", ext_id);
    for (name, loc) in &installed_browsers {
        println!("  - {}: {}", name, loc);
    }
    println!();
    println!("接下来在 Chrome 中加载扩展（仅需操作一次）：");
    println!("  1. 打开 chrome://extensions/");
    println!("  2. 打开右上角「开发者模式」");
    println!("  3. 点击「加载已解压的扩展程序」，选择目录：");
    println!("     {}", ext_dir.display());
    println!();
    println!("完成后，开启 `ppnet on` 并打开白名单网页（如 acgo.cn），第三方静态资源将自动临时放行。");
    Ok(())
}

pub fn uninstall_extension() -> Result<(), String> {
    let home = home_dir()?;
    let mut removed = 0usize;

    #[cfg(unix)]
    {
        for (name, nm_dir, _) in browser_native_host_dirs(&home) {
            let manifest_path = nm_dir.join(format!("{}.json", NATIVE_HOST_NAME));
            if manifest_path.exists() {
                fs::remove_file(&manifest_path)
                    .map_err(|e| format!("移除 {} 配置失败: {}", manifest_path.display(), e))?;
                println!("已移除 {} Native Messaging 注册: {}", name, manifest_path.display());
                removed += 1;
            }
        }
    }
    #[cfg(windows)]
    {
        let reg_keys = [
            (
                "Google Chrome",
                format!(
                    r"HKCU\Software\Google\Chrome\NativeMessagingHosts\{}",
                    NATIVE_HOST_NAME
                ),
            ),
            (
                "Microsoft Edge",
                format!(
                    r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts\{}",
                    NATIVE_HOST_NAME
                ),
            ),
            (
                "Brave Browser",
                format!(
                    r"HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\{}",
                    NATIVE_HOST_NAME
                ),
            ),
        ];
        for (name, key) in &reg_keys {
            if let Ok(o) = std::process::Command::new("reg.exe")
                .args(["delete", key, "/f"])
                .output()
            {
                if o.status.success() {
                    println!("已移除 {} Native Messaging 注册: {}", name, key);
                    removed += 1;
                }
            }
        }
        let manifest_path = home
            .join(".ppnet")
            .join(format!("{}.json", NATIVE_HOST_NAME));
        if manifest_path.exists() {
            let _ = fs::remove_file(&manifest_path);
        }
    }

    let wrapper = wrapper_script_path()?;
    if wrapper.exists() {
        let _ = fs::remove_file(&wrapper);
    }

    if removed == 0 {
        println!("未发现已注册的 ppnet Native Messaging Host 配置。");
    } else {
        println!("已卸载 ppnet 浏览器桥接（不影响 ppnet 主程序独立运行）。");
    }
    Ok(())
}

pub fn print_extension_status() -> Result<(), String> {
    let home = home_dir()?;
    let ext_dir = default_extension_dir()?;
    let wrapper = wrapper_script_path()?;

    println!(
        "扩展目录:   {} ({})",
        ext_dir.display(),
        if ext_dir.join("manifest.json").exists() {
            "已导出"
        } else {
            "未导出"
        }
    );
    println!(
        "桥接脚本:   {} ({})",
        wrapper.display(),
        if wrapper.exists() { "存在" } else { "未安装" }
    );
    println!("固定扩展ID: {}", DEFAULT_CHROME_EXT_ID);
    println!("已注册的浏览器 Native Messaging Host:");

    let mut found = 0usize;
    #[cfg(unix)]
    {
        for (name, nm_dir, _) in browser_native_host_dirs(&home) {
            let manifest_path = nm_dir.join(format!("{}.json", NATIVE_HOST_NAME));
            if manifest_path.exists() {
                println!("  - {}: {}", name, manifest_path.display());
                found += 1;
            }
        }
    }
    #[cfg(windows)]
    {
        let _ = &home;
        let reg_keys = [
            (
                "Google Chrome",
                format!(
                    r"HKCU\Software\Google\Chrome\NativeMessagingHosts\{}",
                    NATIVE_HOST_NAME
                ),
            ),
            (
                "Microsoft Edge",
                format!(
                    r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts\{}",
                    NATIVE_HOST_NAME
                ),
            ),
            (
                "Brave Browser",
                format!(
                    r"HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\{}",
                    NATIVE_HOST_NAME
                ),
            ),
        ];
        for (name, key) in &reg_keys {
            if let Ok(o) = std::process::Command::new("reg.exe")
                .args(["query", key])
                .output()
            {
                if o.status.success() {
                    println!("  - {}: {}", name, key);
                    found += 1;
                }
            }
        }
    }
    if found == 0 {
        println!("  (无，可运行 `ppnet ext install` 安装)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_native_message_framing_roundtrip() {
        let mut buf = Vec::new();
        let payload = r#"{"id":1,"cmd":"ping"}"#;
        write_native_message(&mut buf, payload).unwrap();

        let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        assert_eq!(len, payload.len());

        let mut cursor = Cursor::new(buf);
        let decoded = read_native_message(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, payload);

        // EOF returns Ok(None)
        assert!(read_native_message(&mut cursor).unwrap().is_none());
    }

    #[test]
    fn test_extract_kv_usize() {
        assert_eq!(
            extract_kv_usize("accepted=3 newly_added=2 initiator=acgo.cn", "accepted="),
            Some(3)
        );
        assert_eq!(
            extract_kv_usize("accepted=3 newly_added=2 initiator=acgo.cn", "newly_added="),
            Some(2)
        );
        assert_eq!(extract_kv_usize("ppnet 未开启", "accepted="), None);
    }
}
