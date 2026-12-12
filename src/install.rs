use crate::config;
use crate::daemon::{chown_path, current_euid};
use crate::ipc::{self, IpcRequest};
use crate::macos_net;
use crate::pf;
use crate::platform::{DEFAULT_SOCKET_PATH, DEFAULT_STATE_PATH};
use crate::state::PersistedState;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

pub const INSTALL_BIN_PATH: &str = "/usr/local/bin/ppnet";
pub const LAUNCHD_LABEL: &str = "com.ppnet.daemon";
pub const LAUNCHD_PLIST_PATH: &str = "/Library/LaunchDaemons/com.ppnet.daemon.plist";
pub const LOG_FILE_PATH: &str = "/var/log/ppnet.log";

struct TargetUser {
    username: String,
    uid: u32,
    gid: u32,
    home: PathBuf,
}

fn resolve_target_user(explicit_user: Option<&str>) -> Result<TargetUser, String> {
    let username = if let Some(u) = explicit_user {
        u.trim().to_string()
    } else if let Ok(sudo_u) = std::env::var("SUDO_USER") {
        if !sudo_u.trim().is_empty() && sudo_u != "root" {
            sudo_u.trim().to_string()
        } else {
            return Err("请使用 `sudo ppnet install` 或通过 `--user <用户名>` 指定日常使用 ppnet 的用户".to_string());
        }
    } else {
        return Err("请使用 `sudo ppnet install` 或通过 `--user <用户名>` 指定日常使用 ppnet 的用户".to_string());
    };

    let uid = run_id_cmd(&["-u", &username])?;
    let gid = run_id_cmd(&["-g", &username])?;

    let home = resolve_user_home(&username).unwrap_or_else(|| PathBuf::from(format!("/Users/{}", username)));

    Ok(TargetUser {
        username,
        uid,
        gid,
        home,
    })
}

fn run_id_cmd(args: &[&str]) -> Result<u32, String> {
    let out = Command::new("/usr/bin/id")
        .args(args)
        .output()
        .map_err(|e| format!("执行 id {:?} 失败: {}", args, e))?;
    if !out.status.success() {
        return Err(format!(
            "获取用户信息失败 (id {}): {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u32>()
        .map_err(|_| "解析 UID/GID 失败".to_string())
}

pub fn resolve_user_home(username: &str) -> Option<PathBuf> {
    let out = Command::new("/usr/bin/dscl")
        .args([".", "-read", &format!("/Users/{}", username), "NFSHomeDirectory"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let path_str = text.split_once(':')?.1.trim();
    if path_str.is_empty() {
        None
    } else {
        Some(PathBuf::from(path_str))
    }
}

pub fn render_launchd_plist(
    bin_path: &str,
    socket_path: &str,
    state_path: &str,
    default_config: &Path,
    uid: u32,
    gid: u32,
) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{bin}</string>
    <string>daemon</string>
    <string>--socket</string>
    <string>{socket}</string>
    <string>--state</string>
    <string>{state}</string>
    <string>--default-config</string>
    <string>{config}</string>
    <string>--owner-uid</string>
    <string>{uid}</string>
    <string>--owner-gid</string>
    <string>{gid}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>{log}</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
</dict>
</plist>
"#,
        label = xml_escape(LAUNCHD_LABEL),
        bin = xml_escape(bin_path),
        socket = xml_escape(socket_path),
        state = xml_escape(state_path),
        config = xml_escape(&default_config.to_string_lossy()),
        uid = uid,
        gid = gid,
        log = xml_escape(LOG_FILE_PATH),
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn install(explicit_user: Option<&str>) -> Result<(), String> {
    if current_euid() != 0 {
        return Err("安装系统常驻服务需要 root 权限，请运行: sudo ppnet install".to_string());
    }

    let user = resolve_target_user(explicit_user)?;
    println!("正在为用户 '{}' (uid={}, gid={}) 安装 ppnet 系统常驻服务...", user.username, user.uid, user.gid);

    // 1. If an older daemon is running and active, turn it off cleanly and wait for full bootout
    let sock = Path::new(DEFAULT_SOCKET_PATH);
    if sock.exists() {
        let _ = ipc::send_request(sock, &IpcRequest::off_internal());
    }
    bootout_and_wait();

    // 2. Install binary to /usr/local/bin/ppnet
    let current_exe = std::env::current_exe()
        .map_err(|e| format!("无法获取当前可执行文件路径: {}", e))?;
    let target_bin = Path::new(INSTALL_BIN_PATH);
    if let Some(parent) = target_bin.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("创建目录 {} 失败: {}", parent.display(), e))?;
    }
    let same_file = fs::canonicalize(&current_exe).ok() == fs::canonicalize(target_bin).ok();
    if !same_file {
        let tmp_bin = Path::new("/usr/local/bin/.ppnet.tmp");
        fs::copy(&current_exe, tmp_bin)
            .map_err(|e| format!("复制二进制到 {} 失败: {}", INSTALL_BIN_PATH, e))?;
        fs::set_permissions(tmp_bin, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("设置二进制权限失败: {}", e))?;
        fs::rename(tmp_bin, target_bin)
            .map_err(|e| format!("原子安装 {} 失败: {}", INSTALL_BIN_PATH, e))?;
    } else {
        fs::set_permissions(target_bin, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("设置二进制权限失败: {}", e))?;
    }
    println!("  [OK] 已安装命令: {}", INSTALL_BIN_PATH);

    // 3. Initialize user config ~/.ppnet/config.yml if missing
    let config_dir = user.home.join(".ppnet");
    let config_path = config_dir.join("config.yml");
    let created = config::init_config(&config_path, false)?;
    let _ = chown_path(&config_dir, user.uid, user.gid);
    if created {
        let _ = chown_path(&config_path, user.uid, user.gid);
        println!("  [OK] 已生成默认白名单配置: {}", config_path.display());
    } else {
        println!("  [OK] 保留现有白名单配置: {}", config_path.display());
    }

    // 4. Prepare runtime directories and log file
    fs::create_dir_all("/var/run/ppnet")
        .map_err(|e| format!("创建 /var/run/ppnet 失败: {}", e))?;
    fs::create_dir_all("/Library/Application Support/ppnet")
        .map_err(|e| format!("创建 /Library/Application Support/ppnet 失败: {}", e))?;
    if !Path::new(LOG_FILE_PATH).exists() {
        let _ = fs::write(LOG_FILE_PATH, "");
    }
    let _ = fs::set_permissions(LOG_FILE_PATH, fs::Permissions::from_mode(0o644));

    // 5. Wire PF anchor into /etc/pf.conf
    let modified_pf = pf::ensure_pf_conf_anchor()?;
    if modified_pf {
        println!("  [OK] 已在 /etc/pf.conf 挂载 ppnet 防火墙 anchor（备份: {}）", pf::PF_CONF_BACKUP_PATH);
    } else {
        println!("  [OK] /etc/pf.conf 已挂载 ppnet 防火墙 anchor");
    }

    // 6. Write LaunchDaemon plist, enable, bootstrap (with retry), and kickstart
    let plist = render_launchd_plist(
        INSTALL_BIN_PATH,
        DEFAULT_SOCKET_PATH,
        DEFAULT_STATE_PATH,
        &config_path,
        user.uid,
        user.gid,
    );
    fs::write(LAUNCHD_PLIST_PATH, plist)
        .map_err(|e| format!("写入 {} 失败: {}", LAUNCHD_PLIST_PATH, e))?;
    fs::set_permissions(LAUNCHD_PLIST_PATH, fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("设置 plist 权限失败: {}", e))?;

    // Clear any stale disabled override in launchd
    let _ = Command::new("/bin/launchctl")
        .args(["enable", &format!("system/{}", LAUNCHD_LABEL)])
        .output();

    // Retry bootstrap in case launchd is still finishing a prior teardown
    let mut last_boot_err = String::new();
    let mut bootstrapped = false;
    for attempt in 0..5 {
        let boot = Command::new("/bin/launchctl")
            .args(["bootstrap", "system", LAUNCHD_PLIST_PATH])
            .output()
            .map_err(|e| format!("执行 launchctl bootstrap 失败: {}", e))?;
        if boot.status.success() {
            bootstrapped = true;
            break;
        }
        last_boot_err = String::from_utf8_lossy(&boot.stderr).trim().to_string();
        // Check if service is actually loaded already
        if is_launchd_service_loaded() {
            bootstrapped = true;
            break;
        }
        if attempt < 4 {
            thread::sleep(Duration::from_millis(300));
        }
    }

    if !bootstrapped {
        return Err(format!(
            "启动 LaunchDaemon 失败 (launchctl bootstrap): {}",
            last_boot_err
        ));
    }

    let _ = Command::new("/bin/launchctl")
        .args(["kickstart", "-k", &format!("system/{}", LAUNCHD_LABEL)])
        .output();
    println!("  [OK] 已注册并启动 LaunchDaemon: {}", LAUNCHD_LABEL);

    // 7. Wait for daemon socket to become ready (up to 5s)
    let mut ready = false;
    for _ in 0..50 {
        if let Ok(resp) = ipc::send_request(sock, &IpcRequest::Ping) {
            if resp.ok {
                ready = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(100));
    }

    if !ready {
        return Err(format!(
            "LaunchDaemon 已注册，但 5 秒内未响应 {}。请查看日志: {}",
            DEFAULT_SOCKET_PATH, LOG_FILE_PATH
        ));
    }

    println!("\n安装完成！日常使用无需 sudo：");
    println!("  1. 编辑白名单: {}", config_path.display());
    println!("  2. 开启拦截:   ppnet on");
    println!("  3. 查看状态:   ppnet status");
    println!("  4. 恢复网络:   ppnet off");
    Ok(())
}

fn is_launchd_service_loaded() -> bool {
    Command::new("/bin/launchctl")
        .args(["print", &format!("system/{}", LAUNCHD_LABEL)])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn bootout_and_wait() {
    let target = format!("system/{}", LAUNCHD_LABEL);
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", &target])
        .output();
    // Wait up to 3 seconds for launchd to completely unload the previous instance
    for _ in 0..30 {
        if !is_launchd_service_loaded() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    // Brief settle pause so the exiting process finishes unlinking the old socket
    thread::sleep(Duration::from_millis(150));
}

pub fn uninstall() -> Result<(), String> {
    if current_euid() != 0 {
        return Err("卸载系统常驻服务需要 root 权限，请运行: sudo ppnet uninstall".to_string());
    }

    println!("正在卸载 ppnet 系统常驻服务...");

    // 1. Gracefully turn off if currently active
    let sock = Path::new(DEFAULT_SOCKET_PATH);
    if sock.exists() {
        if let Ok(resp) = ipc::send_request(sock, &IpcRequest::off_internal()) {
            println!("  [OK] {}", resp.message);
        }
    }

    // 2. Stop & remove LaunchDaemon
    bootout_and_wait();
    if Path::new(LAUNCHD_PLIST_PATH).exists() {
        let _ = fs::remove_file(LAUNCHD_PLIST_PATH);
        println!("  [OK] 已移除 LaunchDaemon: {}", LAUNCHD_PLIST_PATH);
    }

    // 3. Ensure any remaining state is recovered
    let _ = recover(false);

    // 4. Remove PF anchor from /etc/pf.conf
    pf::remove_pf_conf_anchor()?;
    println!("  [OK] 已清理 /etc/pf.conf 与 /etc/pf.anchors/ppnet");

    // 5. Remove runtime directories and installed binary
    let _ = fs::remove_dir_all("/var/run/ppnet");
    let _ = fs::remove_dir_all("/Library/Application Support/ppnet");
    if Path::new(INSTALL_BIN_PATH).exists() {
        let _ = fs::remove_file(INSTALL_BIN_PATH);
        println!("  [OK] 已移除命令: {}", INSTALL_BIN_PATH);
    }

    println!("卸载完成（已保留您的 ~/.ppnet/config.yml 配置文件）。");
    Ok(())
}

pub fn recover(force_dhcp: bool) -> Result<(), String> {
    if current_euid() != 0 {
        return Err("紧急网络恢复需要 root 权限，请运行: sudo ppnet recover".to_string());
    }

    let state_path = Path::new(DEFAULT_STATE_PATH);
    let mut restored_from_state = false;

    if let Ok(Some(st)) = PersistedState::load(state_path) {
        if !st.dns_backups.is_empty() {
            let warnings = macos_net::restore_all_dns(&st.dns_backups);
            for w in warnings {
                eprintln!("  [WARN] {}", w);
            }
            println!("  [OK] 已从备份恢复 {} 个网络服务的原始 DNS", st.dns_backups.len());
            restored_from_state = true;
        }
        if let Some(tok) = &st.pf_token {
            let _ = pf::release_pf_token(tok);
        }
        let _ = PersistedState::clear(state_path);
    }

    if !restored_from_state {
        if force_dhcp {
            let warnings = macos_net::reset_all_dns_to_empty();
            for w in warnings {
                eprintln!("  [WARN] {}", w);
            }
            println!("  [OK] 已将所有活跃网络服务的 DNS 重置为自动 (DHCP)");
        } else if let Ok(services) = macos_net::list_active_network_services() {
            for svc in services {
                if let Ok(Some(servers)) = macos_net::get_service_dns(&svc) {
                    if servers.len() == 1 && servers[0] == "127.0.0.1" {
                        let _ = macos_net::set_service_dns(&svc, None);
                        println!("  [OK] 检测到 '{}' 仍指向 127.0.0.1，已恢复为自动 (DHCP)", svc);
                    }
                }
            }
        }
    }

    let _ = pf::flush_anchor();
    macos_net::flush_dns_cache();
    println!("  [OK] 已清空 ppnet PF 防火墙规则并刷新系统 DNS 缓存");
    Ok(())
}

pub fn show_logs(lines: &str, follow: bool) -> Result<(), String> {
    let log_path = Path::new(LOG_FILE_PATH);
    if !log_path.exists() {
        return Err(format!(
            "日志文件 {} 尚不存在（守护进程可能尚未安装）",
            log_path.display()
        ));
    }
    let mut cmd = Command::new("/usr/bin/tail");
    cmd.args(["-n", lines]);
    if follow {
        cmd.arg("-f");
    }
    cmd.arg(log_path);

    let status = cmd
        .status()
        .map_err(|e| format!("读取日志失败: {}", e))?;
    if !status.success() {
        return Err("tail 命令执行失败".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_launchd_plist() {
        let plist = render_launchd_plist(
            INSTALL_BIN_PATH,
            DEFAULT_SOCKET_PATH,
            DEFAULT_STATE_PATH,
            Path::new("/Users/pp/.ppnet/config.yml"),
            501,
            20,
        );
        assert!(plist.contains("<string>com.ppnet.daemon</string>"));
        assert!(plist.contains("<string>/usr/local/bin/ppnet</string>"));
        assert!(plist.contains("<string>/Users/pp/.ppnet/config.yml</string>"));
        assert!(plist.contains("<string>501</string>"));
        assert!(plist.contains("<key>KeepAlive</key>"));
    }
}
