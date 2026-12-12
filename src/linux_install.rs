#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::path::Path;
#[cfg(target_os = "linux")]
use crate::config;
#[cfg(target_os = "linux")]
use crate::daemon::{chown_path, current_euid};
#[cfg(target_os = "linux")]
use crate::ipc::{self, IpcRequest};
#[cfg(target_os = "linux")]
use crate::linux_fw;
#[cfg(target_os = "linux")]
use crate::linux_net;
#[cfg(target_os = "linux")]
use crate::platform::{DEFAULT_SOCKET_PATH, DEFAULT_STATE_PATH};
#[cfg(target_os = "linux")]
use crate::state::PersistedState;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::process::Command;
#[cfg(target_os = "linux")]
use std::thread;
#[cfg(target_os = "linux")]
use std::time::Duration;

pub const INSTALL_BIN_PATH: &str = "/usr/local/bin/ppnet";
pub const SYSTEMD_UNIT_NAME: &str = "ppnetd.service";
pub const SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/ppnetd.service";

pub fn render_systemd_unit(
    bin_path: &str,
    socket_path: &str,
    state_path: &str,
    default_config: &Path,
    uid: u32,
    gid: u32,
) -> String {
    format!(
        r#"[Unit]
Description=ppnet system-resident domain whitelist firewall daemon
After=network-online.target systemd-resolved.service
Wants=network-online.target

[Service]
Type=simple
ExecStart={bin} daemon --socket {socket} --state {state} --default-config "{config}" --owner-uid {uid} --owner-gid {gid}
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
"#,
        bin = bin_path,
        socket = socket_path,
        state = state_path,
        config = default_config.to_string_lossy(),
        uid = uid,
        gid = gid,
    )
}

#[cfg(target_os = "linux")]
struct TargetUser {
    username: String,
    uid: u32,
    gid: u32,
    home: PathBuf,
}

#[cfg(target_os = "linux")]
pub fn resolve_user_home(username: &str) -> Option<PathBuf> {
    let out = Command::new("getent")
        .args(["passwd", username])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&out.stdout);
    let fields: Vec<&str> = line.trim().split(':').collect();
    if fields.len() >= 6 && !fields[5].is_empty() {
        Some(PathBuf::from(fields[5]))
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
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
    let home = resolve_user_home(&username)
        .unwrap_or_else(|| PathBuf::from(format!("/home/{}", username)));

    Ok(TargetUser {
        username,
        uid,
        gid,
        home,
    })
}

#[cfg(target_os = "linux")]
fn run_id_cmd(args: &[&str]) -> Result<u32, String> {
    let out = Command::new("id")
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

#[cfg(target_os = "linux")]
pub fn install(explicit_user: Option<&str>) -> Result<(), String> {
    if current_euid() != 0 {
        return Err("安装系统常驻服务需要 root 权限，请运行: sudo ppnet install".to_string());
    }

    let backend = linux_fw::detect_backend()?;
    let user = resolve_target_user(explicit_user)?;
    println!(
        "正在为用户 '{}' (uid={}, gid={}) 安装 ppnet Linux 系统常驻服务 (防火墙后端: {})...",
        user.username,
        user.uid,
        user.gid,
        backend.as_str()
    );

    // 1. Gracefully stop old daemon if running
    let sock = Path::new(DEFAULT_SOCKET_PATH);
    if sock.exists() {
        let _ = ipc::send_request(sock, &IpcRequest::off_internal());
    }
    let _ = Command::new("systemctl")
        .args(["stop", SYSTEMD_UNIT_NAME])
        .output();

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

    // 4. Prepare runtime directories
    fs::create_dir_all("/run/ppnet")
        .map_err(|e| format!("创建 /run/ppnet 失败: {}", e))?;
    fs::create_dir_all("/var/lib/ppnet")
        .map_err(|e| format!("创建 /var/lib/ppnet 失败: {}", e))?;

    // 5. Write systemd unit and start service
    let unit = render_systemd_unit(
        INSTALL_BIN_PATH,
        DEFAULT_SOCKET_PATH,
        DEFAULT_STATE_PATH,
        &config_path,
        user.uid,
        user.gid,
    );
    fs::write(SYSTEMD_UNIT_PATH, unit)
        .map_err(|e| format!("写入 {} 失败: {}", SYSTEMD_UNIT_PATH, e))?;
    fs::set_permissions(SYSTEMD_UNIT_PATH, fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("设置 systemd unit 权限失败: {}", e))?;

    let reload = Command::new("systemctl")
        .arg("daemon-reload")
        .output()
        .map_err(|e| format!("执行 systemctl daemon-reload 失败: {}", e))?;
    if !reload.status.success() {
        return Err(format!(
            "systemctl daemon-reload 失败: {}",
            String::from_utf8_lossy(&reload.stderr).trim()
        ));
    }

    let enable = Command::new("systemctl")
        .args(["enable", "--now", SYSTEMD_UNIT_NAME])
        .output()
        .map_err(|e| format!("执行 systemctl enable --now 失败: {}", e))?;
    if !enable.status.success() {
        return Err(format!(
            "启动 systemd 服务失败: {}",
            String::from_utf8_lossy(&enable.stderr).trim()
        ));
    }
    println!("  [OK] 已注册并启动 systemd 服务: {}", SYSTEMD_UNIT_NAME);

    // 6. Wait for daemon socket readiness (up to 5s)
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
            "systemd 服务已启动，但 5 秒内未响应 {}。请运行 `journalctl -u {} -n 50` 查看日志",
            DEFAULT_SOCKET_PATH, SYSTEMD_UNIT_NAME
        ));
    }

    println!("\n安装完成！日常使用无需 sudo：");
    println!("  1. 编辑白名单: {}", config_path.display());
    println!("  2. 开启拦截:   ppnet on");
    println!("  3. 查看状态:   ppnet status");
    println!("  4. 恢复网络:   ppnet off");
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn uninstall() -> Result<(), String> {
    if current_euid() != 0 {
        return Err("卸载系统常驻服务需要 root 权限，请运行: sudo ppnet uninstall".to_string());
    }

    println!("正在卸载 ppnet Linux 系统常驻服务...");

    let sock = Path::new(DEFAULT_SOCKET_PATH);
    if sock.exists() {
        if let Ok(resp) = ipc::send_request(sock, &IpcRequest::off_internal()) {
            println!("  [OK] {}", resp.message);
        }
    }

    let _ = Command::new("systemctl")
        .args(["disable", "--now", SYSTEMD_UNIT_NAME])
        .output();
    if Path::new(SYSTEMD_UNIT_PATH).exists() {
        let _ = fs::remove_file(SYSTEMD_UNIT_PATH);
        println!("  [OK] 已移除 systemd 服务: {}", SYSTEMD_UNIT_PATH);
    }
    let _ = Command::new("systemctl").arg("daemon-reload").output();

    let _ = recover(false);

    let _ = fs::remove_dir_all("/run/ppnet");
    let _ = fs::remove_dir_all("/var/lib/ppnet");
    if Path::new(INSTALL_BIN_PATH).exists() {
        let _ = fs::remove_file(INSTALL_BIN_PATH);
        println!("  [OK] 已移除命令: {}", INSTALL_BIN_PATH);
    }

    println!("卸载完成（已保留您的 ~/.ppnet/config.yml 配置文件）。");
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn recover(force_dhcp: bool) -> Result<(), String> {
    if current_euid() != 0 {
        return Err("紧急网络恢复需要 root 权限，请运行: sudo ppnet recover".to_string());
    }

    let state_path = Path::new(DEFAULT_STATE_PATH);
    let mut restored_from_state = false;

    if let Ok(Some(st)) = PersistedState::load(state_path) {
        if !st.dns_backups.is_empty() {
            let warnings = linux_net::restore_all_dns(&st.dns_backups);
            for w in warnings {
                eprintln!("  [WARN] {}", w);
            }
            println!("  [OK] 已从备份恢复系统原始 DNS 配置");
            restored_from_state = true;
        }
        let _ = PersistedState::clear(state_path);
    }

    if !restored_from_state || force_dhcp {
        let warnings = linux_net::emergency_reset_dns();
        for w in warnings {
            eprintln!("  [WARN] {}", w);
        }
        println!("  [OK] 已执行系统 DNS 紧急恢复");
    }

    let _ = linux_fw::flush();
    linux_net::flush_dns_cache();
    println!("  [OK] 已清空 ppnet 防火墙规则并刷新 DNS 缓存");
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn show_logs(lines: &str, follow: bool) -> Result<(), String> {
    let mut cmd = Command::new("journalctl");
    cmd.args(["-u", SYSTEMD_UNIT_NAME, "-n", lines, "--no-pager"]);
    if follow {
        cmd.arg("-f");
    }
    let status = cmd
        .status()
        .map_err(|e| format!("执行 journalctl 读取日志失败: {}", e))?;
    if !status.success() {
        return Err("journalctl 执行失败（如提示权限不足请使用 sudo ppnet logs）".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_systemd_unit() {
        let unit = render_systemd_unit(
            INSTALL_BIN_PATH,
            "/run/ppnet/ppnet.sock",
            "/var/lib/ppnet/state.json",
            Path::new("/home/noi/.ppnet/config.yml"),
            1000,
            1000,
        );
        assert!(unit.contains("ExecStart=/usr/local/bin/ppnet daemon"));
        assert!(unit.contains("--socket /run/ppnet/ppnet.sock"));
        assert!(unit.contains("--default-config \"/home/noi/.ppnet/config.yml\""));
        assert!(unit.contains("--owner-uid 1000 --owner-gid 1000"));
        assert!(unit.contains("Restart=always"));
    }
}
