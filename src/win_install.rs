#![cfg(target_os = "windows")]

use crate::config;
use crate::ipc::{self, IpcRequest};
use crate::platform::{DEFAULT_SOCKET_PATH, DEFAULT_STATE_PATH};
use crate::state::PersistedState;
use crate::win_net;
use std::env;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub const SERVICE_NAME: &str = "ppnet";
pub const INSTALL_DIR: &str = r"C:\Program Files\ppnet";
pub const INSTALL_BIN_PATH: &str = r"C:\Program Files\ppnet\ppnet.exe";
pub const PROGRAM_DATA_DIR: &str = r"C:\ProgramData\ppnet";
pub const LOG_PATH: &str = r"C:\ProgramData\ppnet\ppnet.log";

pub fn is_admin() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elev as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

pub fn resolve_user_home(username: &str) -> PathBuf {
    if let Ok(profile) = env::var("USERPROFILE") {
        let p = PathBuf::from(&profile);
        if p.file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case(username))
            .unwrap_or(false)
        {
            return p;
        }
    }
    PathBuf::from(format!(r"C:\Users\{}", username))
}

fn resolve_target_home(explicit_user: Option<&str>) -> Result<PathBuf, String> {
    if let Some(u) = explicit_user {
        let home = resolve_user_home(u);
        if !home.exists() {
            return Err(format!("用户目录不存在: {}", home.display()));
        }
        return Ok(home);
    }
    if let Ok(profile) = env::var("USERPROFILE") {
        if !profile.trim().is_empty() {
            return Ok(PathBuf::from(profile));
        }
    }
    Err("无法确定当前用户目录，请通过 `--user <用户名>` 指定".to_string())
}

fn ensure_machine_path_contains(dir: &str) {
    let script = format!(
        "$p = [Environment]::GetEnvironmentVariable('Path', 'Machine'); \
         $parts = if ($p) {{ $p -split ';' }} else {{ @() }}; \
         if ($parts -notcontains '{dir}') {{ \
           $newp = (($parts | Where-Object {{ $_ -ne '' }}) + '{dir}') -join ';'; \
           [Environment]::SetEnvironmentVariable('Path', $newp, 'Machine') \
         }}",
        dir = dir.replace('\'', "''")
    );
    let _ = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .output();
}

fn stop_service_and_wait() {
    let _ = Command::new("sc.exe").args(["stop", SERVICE_NAME]).output();
    for _ in 0..25 {
        let out = Command::new("sc.exe")
            .args(["query", SERVICE_NAME])
            .output();
        if let Ok(o) = out {
            let text = String::from_utf8_lossy(&o.stdout);
            if text.contains("STOPPED") || text.contains("1060") {
                return;
            }
        }
        thread::sleep(Duration::from_millis(200));
    }
}

pub fn install(explicit_user: Option<&str>) -> Result<(), String> {
    if !is_admin() {
        return Err("安装 Windows 系统服务需要管理员权限，请以「管理员身份运行」终端后再执行 `ppnet install`".to_string());
    }

    let user_home = resolve_target_home(explicit_user)?;
    let default_cfg = user_home.join(".ppnet").join("config.yml");
    println!("正在安装 ppnet Windows 常驻服务 (WFP + Windows Service)...");

    // 1. Gracefully turn off and stop existing service if running
    let pipe = Path::new(DEFAULT_SOCKET_PATH);
    let _ = ipc::send_request(pipe, &IpcRequest::off_internal());
    stop_service_and_wait();

    // 2. Copy binary to C:\Program Files\ppnet\ppnet.exe
    let current_exe = env::current_exe()
        .map_err(|e| format!("无法获取当前可执行文件路径: {}", e))?;
    let target_dir = Path::new(INSTALL_DIR);
    let target_bin = Path::new(INSTALL_BIN_PATH);
    fs::create_dir_all(target_dir)
        .map_err(|e| format!("创建安装目录 {} 失败: {}", target_dir.display(), e))?;

    let same_file = fs::canonicalize(&current_exe)
        .ok()
        .zip(fs::canonicalize(target_bin).ok())
        .map(|(a, b)| a == b)
        .unwrap_or(false);

    if !same_file {
        if target_bin.exists() {
            let old = target_bin.with_extension("exe.old");
            let _ = fs::remove_file(&old);
            let _ = fs::rename(target_bin, &old);
        }
        fs::copy(&current_exe, target_bin)
            .map_err(|e| format!("复制程序到 {} 失败: {}", target_bin.display(), e))?;
        let _ = fs::remove_file(target_bin.with_extension("exe.old"));
    }
    println!("  [OK] 已安装程序至 {}", target_bin.display());

    // 3. Add C:\Program Files\ppnet to System PATH
    ensure_machine_path_contains(INSTALL_DIR);
    println!("  [OK] 已将 {} 加入系统 PATH（新开终端生效）", INSTALL_DIR);

    // 4. Create ProgramData directory & user default config
    fs::create_dir_all(PROGRAM_DATA_DIR)
        .map_err(|e| format!("创建数据目录 {} 失败: {}", PROGRAM_DATA_DIR, e))?;

    if !default_cfg.exists() {
        let _ = config::init_config(&default_cfg, false)?;
        println!("  [OK] 已生成默认白名单配置: {}", default_cfg.display());
    } else {
        println!("  [OK] 保留已有白名单配置: {}", default_cfg.display());
    }

    // 5. Register Windows Service
    let bin_path_arg = format!(
        "\"{}\" daemon --service --socket \"{}\" --state \"{}\" --default-config \"{}\" --log \"{}\"",
        INSTALL_BIN_PATH,
        DEFAULT_SOCKET_PATH,
        DEFAULT_STATE_PATH,
        default_cfg.display(),
        LOG_PATH
    );

    let _ = Command::new("sc.exe").args(["delete", SERVICE_NAME]).output();
    thread::sleep(Duration::from_millis(300));

    let create_out = Command::new("sc.exe")
        .args([
            "create",
            SERVICE_NAME,
            "binPath=",
            &bin_path_arg,
            "start=",
            "auto",
            "DisplayName=",
            "ppnet Whitelist Firewall",
        ])
        .output()
        .map_err(|e| format!("执行 sc.exe create 失败: {}", e))?;

    if !create_out.status.success() {
        return Err(format!(
            "注册 Windows 服务失败: {} {}",
            String::from_utf8_lossy(&create_out.stdout).trim(),
            String::from_utf8_lossy(&create_out.stderr).trim()
        ));
    }
    let _ = Command::new("sc.exe")
        .args([
            "description",
            SERVICE_NAME,
            "System-level domain whitelist firewall (WFP + local DNS proxy)",
        ])
        .output();
    println!("  [OK] 已注册 Windows 服务: {}", SERVICE_NAME);

    // 6. Start Windows Service and wait for Named Pipe readiness
    let start_out = Command::new("sc.exe")
        .args(["start", SERVICE_NAME])
        .output()
        .map_err(|e| format!("启动 Windows 服务失败: {}", e))?;
    if !start_out.status.success() {
        return Err(format!(
            "启动 Windows 服务失败: {} {}",
            String::from_utf8_lossy(&start_out.stdout).trim(),
            String::from_utf8_lossy(&start_out.stderr).trim()
        ));
    }

    let mut ready = false;
    for _ in 0..30 {
        if let Ok(resp) = ipc::send_request(pipe, &IpcRequest::Ping) {
            if resp.ok {
                ready = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(200));
    }
    if !ready {
        return Err(format!(
            "服务已启动但未能在 Named Pipe ({}) 上就绪，请检查日志: {}",
            DEFAULT_SOCKET_PATH, LOG_PATH
        ));
    }

    println!("  [OK] 常驻服务已就绪 ({})", DEFAULT_SOCKET_PATH);
    println!("\n安装完成！之后在普通终端中无需管理员权限即可运行:");
    println!("  ppnet on          # 开启白名单拦截");
    println!("  ppnet status      # 查看状态与拦截统计");
    println!("  ppnet off         # 关闭拦截并恢复网络");
    Ok(())
}

pub fn uninstall() -> Result<(), String> {
    if !is_admin() {
        return Err("卸载 Windows 服务需要管理员权限，请以管理员身份运行终端后再执行 `ppnet uninstall`".to_string());
    }

    println!("正在卸载 ppnet Windows 常驻服务...");
    let pipe = Path::new(DEFAULT_SOCKET_PATH);
    if let Ok(resp) = ipc::send_request(pipe, &IpcRequest::off_internal()) {
        println!("  [OK] {}", resp.message);
    }

    stop_service_and_wait();
    let _ = Command::new("sc.exe").args(["delete", SERVICE_NAME]).output();
    println!("  [OK] 已停止并删除 Windows 服务: {}", SERVICE_NAME);

    let _ = PersistedState::clear(Path::new(DEFAULT_STATE_PATH));
    let _ = fs::remove_file(INSTALL_BIN_PATH);
    println!("  [OK] 已移除安装文件（保留用户目录下的 .ppnet\\config.yml）");
    Ok(())
}

pub fn recover(force_dhcp: bool) -> Result<(), String> {
    if !is_admin() {
        return Err("紧急恢复网络需要管理员权限，请以管理员身份运行终端后再执行 `ppnet recover`".to_string());
    }

    println!("正在执行 Windows 紧急网络恢复...");
    stop_service_and_wait();

    let state_path = Path::new(DEFAULT_STATE_PATH);
    let mut restored = false;
    if let Ok(Some(st)) = PersistedState::load(state_path) {
        if !st.dns_backups.is_empty() && !force_dhcp {
            let warns = win_net::restore_all_dns(&st.dns_backups);
            for w in warns {
                eprintln!("  [WARN] {}", w);
            }
            println!("  [OK] 已按备份恢复 {} 个网卡的原始 DNS", st.dns_backups.len());
            restored = true;
        }
    }

    if force_dhcp || !restored {
        let warns = win_net::force_reset_all_dns_to_dhcp();
        for w in warns {
            eprintln!("  [WARN] {}", w);
        }
        println!("  [OK] 已将所有活动网卡 DNS 重置为自动获取 (DHCP)");
    }

    win_net::flush_dns_cache();
    let _ = PersistedState::clear(state_path);
    println!("  [OK] 已刷新 DNS 缓存并清理状态文件（WFP 动态规则随服务停止已自动清空）");
    Ok(())
}

pub fn show_logs(lines: &str, follow: bool) -> Result<(), String> {
    let n: usize = lines.parse().unwrap_or(50);
    let log_path = Path::new(LOG_PATH);
    if !log_path.exists() {
        println!("日志文件尚不存在: {}", log_path.display());
        return Ok(());
    }

    let content = fs::read_to_string(log_path)
        .map_err(|e| format!("读取日志 {} 失败: {}", log_path.display(), e))?;
    let all_lines: Vec<&str> = content.lines().collect();
    let start = all_lines.len().saturating_sub(n);
    for line in &all_lines[start..] {
        println!("{}", line);
    }

    if !follow {
        return Ok(());
    }

    let mut pos = content.len() as u64;
    let mut buf = Vec::new();
    loop {
        thread::sleep(Duration::from_millis(300));
        if let Ok(mut f) = File::open(log_path) {
            if let Ok(meta) = f.metadata() {
                if meta.len() < pos {
                    pos = 0;
                }
                if meta.len() > pos && f.seek(SeekFrom::Start(pos)).is_ok() {
                    buf.clear();
                    if f.read_to_end(&mut buf).is_ok() && !buf.is_empty() {
                        pos += buf.len() as u64;
                        print!("{}", String::from_utf8_lossy(&buf));
                    }
                }
            }
        }
    }
}
