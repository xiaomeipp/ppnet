mod config;
mod daemon;
mod dns_server;
mod dns_wire;
#[cfg(target_os = "macos")]
mod install;
mod ipc;
#[cfg(unix)]
mod linux_fw;
#[cfg(unix)]
mod linux_install;
#[cfg(unix)]
mod linux_net;
#[cfg(target_os = "macos")]
mod macos_net;
mod native_host;
#[cfg(target_os = "macos")]
mod pf;
mod platform;
mod presets;
mod state;
mod update;
#[cfg(target_os = "windows")]
mod win_fw;
#[cfg(target_os = "windows")]
mod win_install;
#[cfg(target_os = "windows")]
mod win_net;

use crate::config::Config;
use crate::daemon::DaemonOptions;
use crate::ipc::{DaemonStatus, IpcRequest};
use crate::platform::{DEFAULT_SOCKET_PATH, DEFAULT_STATE_PATH};
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
#[cfg(unix)]
use std::process::{Command, Stdio};

#[cfg(unix)]
unsafe extern "C" {
    fn isatty(fd: i32) -> i32;
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_help();
        return ExitCode::SUCCESS;
    }
    if matches!(args[0].as_str(), "-V" | "--version" | "version") {
        println!("ppnet {}", VERSION);
        return ExitCode::SUCCESS;
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];

    let res = match cmd {
        "on" => cmd_on(rest),
        "off" => cmd_off(rest),
        "reload" => cmd_reload(rest),
        "status" => cmd_status(rest),
        "init" => cmd_init(rest),
        "list" | "ls" => cmd_list(rest),
        "add" => cmd_add(rest),
        "remove" | "rm" => cmd_remove(rest),
        "preset" | "presets" => cmd_preset(rest),
        "test" => cmd_test(rest),
        "logs" | "log" => cmd_logs(rest),
        "install" => cmd_install(rest),
        "uninstall" => cmd_uninstall(rest),
        "update" | "upgrade" => cmd_update(rest),
        "recover" => cmd_recover(rest),
        "ext" | "extension" => cmd_ext(rest),
        "native-host" => cmd_native_host(rest),
        "daemon" => cmd_daemon(rest),
        other => Err(format!("未知命令 '{}'\n运行 `ppnet --help` 查看帮助", other)),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("错误: {}", err);
            ExitCode::FAILURE
        }
    }
}

fn print_help() {
    println!(
        r#"ppnet {ver} — 常驻系统级网址白名单防火墙 [{os}]

用法:
  ppnet <命令> [选项]

日常命令 (安装后无需 sudo):
  on      [--config <path>] [--allow-empty]  开启白名单拦截（仅允许 ~/.ppnet/config.yml 中的网址）
  off                                        关闭拦截并恢复原始网络
  reload  [--config <path>]                  热重载 ~/.ppnet/config.yml 白名单
  status                                     查看守护进程状态、拦截统计及最近被拦域名
  list    [--config <path>]                  列出当前白名单规则与序号
  add     <网址/域名/IP...> [--config <p>]   添加条目到白名单（ppnet 为 ON 时自动重载生效）
  rm      <网址/域名/序号...> [--config <p>] 按域名或列表序号移除白名单条目（别名 remove，ON 时自动重载）
  preset  <list|show|on|off> [预设名...]     管理内置应用预设白名单（如 wechat, qq, todesk）
  ext     <install|uninstall|status|path>    安装/管理 Chrome 子资源自动放行扩展（可选，不污染 config.yml）
  test    <网址/域名/IP...> [--config <p>]   测试指定网址/域名是否会被白名单放行
  init    [--config <path>] [--force]        初始化 ~/.ppnet/config.yml 默认配置模板
  logs    [-n <行数>] [-f]                   查看常驻守护进程日志

系统管理命令 (需要 sudo):
  sudo ppnet install   [--user <用户名>]     安装为系统常驻守护进程（仅需执行一次）
  sudo ppnet update    [--mirror <url|none>] [--proxy <url>] [--auto-off] [--force] [--version <tag>]
                                             从 GitHub Releases 自动下载校验并更新（直连失败自动回退镜像）
  sudo ppnet uninstall                       卸载常驻服务并还原系统网络配置（保留 ~/.ppnet/config.yml）
  sudo ppnet recover   [--force-dhcp]        紧急恢复网络（即使守护进程异常也可一键恢复）

配置文件默认路径: ~/.ppnet/config.yml
"#,
        ver = VERSION,
        os = platform::OS_DISPLAY_NAME
    );
}

fn extract_flag_value(args: &[String], flag: &str) -> Result<Option<String>, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            if i + 1 >= args.len() {
                return Err(format!("参数 {} 缺少取值", flag));
            }
            return Ok(Some(args[i + 1].clone()));
        }
        if let Some(val) = args[i].strip_prefix(&format!("{}=", flag)) {
            return Ok(Some(val.to_string()));
        }
        i += 1;
    }
    Ok(None)
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn positional_args(args: &[String], value_flags: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if value_flags.iter().any(|f| arg == f) {
            i += 2;
            continue;
        }
        if value_flags.iter().any(|f| arg.starts_with(&format!("{}=", f))) {
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        out.push(arg.clone());
        i += 1;
    }
    out
}

fn resolve_cli_config_path(args: &[String]) -> Result<PathBuf, String> {
    if let Some(p) = extract_flag_value(args, "--config")? {
        return Ok(PathBuf::from(p));
    }
    config::default_config_path()
}

fn resolve_socket_path(args: &[String]) -> Result<PathBuf, String> {
    if let Some(p) = extract_flag_value(args, "--socket")? {
        return Ok(PathBuf::from(p));
    }
    Ok(PathBuf::from(DEFAULT_SOCKET_PATH))
}

fn cmd_on(args: &[String]) -> Result<(), String> {
    let cfg_path = resolve_cli_config_path(args)?;
    let sock_path = resolve_socket_path(args)?;
    let allow_empty = has_flag(args, "--allow-empty");

    if !cfg_path.exists() {
        return Err(format!(
            "配置文件 {} 不存在！\n请先运行 `ppnet init` 生成模板并编辑白名单。",
            cfg_path.display()
        ));
    }

    // Fail fast on config syntax error on client side
    let cfg = Config::load(&cfg_path)?;
    if cfg.is_effective_empty() && !allow_empty {
        return Err(format!(
            "配置文件 {} 的白名单与预设均为空！请添加至少一个允许访问的网址或启用预设（或使用 --allow-empty）。",
            cfg_path.display()
        ));
    }

    let abs_cfg = fs::canonicalize(&cfg_path).unwrap_or(cfg_path);
    let resp = ipc::send_request(
        &sock_path,
        &IpcRequest::On {
            config_path: Some(abs_cfg.to_string_lossy().to_string()),
            allow_empty,
        },
    )?;

    if !resp.ok {
        return Err(resp.message);
    }
    println!("[ON] {}", resp.message);
    if let Some(st) = resp.status {
        println!("  配置文件: {}", st.config_path);
        println!("  上游 DNS: {}", st.upstreams.join(", "));
        println!("  局域网放行: {}", if st.allow_lan { "是" } else { "否" });
    }
    Ok(())
}

#[cfg(unix)]
fn prompt_password(prompt: &str) -> Result<String, String> {
    struct EchoGuard {
        active: bool,
    }
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            if self.active {
                let _ = Command::new("stty")
                    .arg("echo")
                    .stdin(Stdio::inherit())
                    .status();
            }
        }
    }

    let is_tty = unsafe { isatty(0) } == 1;
    let mut guard = EchoGuard { active: false };
    if is_tty {
        eprint!("{}", prompt);
        let _ = io::stderr().flush();
        if Command::new("stty")
            .arg("-echo")
            .stdin(Stdio::inherit())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            guard.active = true;
        }
    }

    let mut input = String::new();
    let read_res = io::stdin().read_line(&mut input);
    drop(guard);
    if is_tty {
        eprintln!();
    }

    let n = read_res.map_err(|e| format!("读取密码失败: {}", e))?;
    if n == 0 {
        return Err("已取消输入密码".to_string());
    }
    Ok(input.trim_end_matches(&['\r', '\n'][..]).to_string())
}

#[cfg(windows)]
fn prompt_password(prompt: &str) -> Result<String, String> {
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
    };

    struct ConsoleEchoGuard {
        handle: HANDLE,
        orig_mode: u32,
        active: bool,
    }
    impl Drop for ConsoleEchoGuard {
        fn drop(&mut self) {
            if self.active {
                unsafe {
                    let _ = SetConsoleMode(self.handle, self.orig_mode);
                }
            }
        }
    }

    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    let mut orig_mode: u32 = 0;
    let is_console = !handle.is_null()
        && handle != INVALID_HANDLE_VALUE
        && unsafe { GetConsoleMode(handle, &mut orig_mode) } != 0;

    let mut guard = ConsoleEchoGuard {
        handle,
        orig_mode,
        active: false,
    };

    if is_console {
        eprint!("{}", prompt);
        let _ = io::stderr().flush();
        if unsafe { SetConsoleMode(handle, orig_mode & !ENABLE_ECHO_INPUT) } != 0 {
            guard.active = true;
        }
    }

    let mut input = String::new();
    let read_res = io::stdin().read_line(&mut input);
    drop(guard);
    if is_console {
        eprintln!();
    }

    let n = read_res.map_err(|e| format!("读取密码失败: {}", e))?;
    if n == 0 {
        return Err("已取消输入密码".to_string());
    }
    Ok(input.trim_end_matches(&['\r', '\n'][..]).to_string())
}

fn local_auth_lock_path() -> Option<PathBuf> {
    env::var("HOME")
        .or_else(|_| env::var("USERPROFILE"))
        .ok()
        .map(|h| PathBuf::from(h).join(".ppnet").join(".auth_lock"))
}

fn verify_password_for_cli(sock_path: &Path) -> Result<(), String> {
    // 1. Pre-check lock status before prompting
    let daemon_available = match ipc::send_request(
        sock_path,
        &IpcRequest::VerifyPassword { password: None },
    ) {
        Ok(resp) => {
            if !resp.ok {
                return Err(resp.message);
            }
            true
        }
        Err(_) => {
            if let Some(lock_path) = local_auth_lock_path() {
                let mut st = state::AuthLockState::load(&lock_path);
                let res = st.check_locked_at(state::current_unix_secs());
                st.save(&lock_path);
                res?;
            }
            false
        }
    };

    // 2. Prompt password
    let pwd = prompt_password("请输入管理密码: ")?;

    // 3. Verify against daemon (or fallback local lock file when daemon is not running)
    if daemon_available {
        let resp = ipc::send_request(
            sock_path,
            &IpcRequest::VerifyPassword {
                password: Some(pwd),
            },
        )?;
        if !resp.ok {
            return Err(resp.message);
        }
        Ok(())
    } else {
        let now = state::current_unix_secs();
        if let Some(lock_path) = local_auth_lock_path() {
            let mut st = state::AuthLockState::load(&lock_path);
            let res = st.verify_at(Some(&pwd), ipc::OFF_PASSWORD, now);
            st.save(&lock_path);
            res
        } else if pwd == ipc::OFF_PASSWORD {
            Ok(())
        } else {
            Err("密码错误".to_string())
        }
    }
}

fn cmd_off(args: &[String]) -> Result<(), String> {
    let sock_path = resolve_socket_path(args)?;
    let pre = ipc::send_request(
        &sock_path,
        &IpcRequest::VerifyPassword { password: None },
    )?;
    if !pre.ok {
        return Err(pre.message);
    }

    let pwd = prompt_password("请输入管理密码: ")?;
    let resp = ipc::send_request(
        &sock_path,
        &IpcRequest::Off {
            password: Some(pwd),
        },
    )?;
    if !resp.ok {
        return Err(resp.message);
    }
    println!("[OFF] {}", resp.message);
    Ok(())
}

fn cmd_reload(args: &[String]) -> Result<(), String> {
    let cfg_path = resolve_cli_config_path(args)?;
    let sock_path = resolve_socket_path(args)?;
    let allow_empty = has_flag(args, "--allow-empty");

    let _ = Config::load(&cfg_path)?;
    let abs_cfg = fs::canonicalize(&cfg_path).unwrap_or(cfg_path);

    let resp = ipc::send_request(
        &sock_path,
        &IpcRequest::Reload {
            config_path: Some(abs_cfg.to_string_lossy().to_string()),
            allow_empty,
        },
    )?;
    if !resp.ok {
        return Err(resp.message);
    }
    println!("[RELOAD] {}", resp.message);
    Ok(())
}

fn cmd_status(args: &[String]) -> Result<(), String> {
    let sock_path = resolve_socket_path(args)?;
    let resp = ipc::send_request(&sock_path, &IpcRequest::Status)?;
    if !resp.ok {
        return Err(resp.message);
    }
    if let Some(st) = resp.status {
        print_status(&st);
    } else {
        println!("{}", resp.message);
    }
    Ok(())
}

fn print_status(st: &DaemonStatus) {
    let state_str = if st.active {
        "ON  (白名单拦截中)"
    } else {
        "OFF (未开启，正常联网)"
    };
    println!("状态:       {}", state_str);
    println!("守护进程:   运行中 (PID={}, 运行时长={})", st.pid, format_duration(st.uptime_secs));
    if !st.config_path.is_empty() {
        println!("配置文件:   {}", st.config_path);
    }
    if st.active {
        println!(
            "白名单规则: 域名 {} | 通配符 {} | IP/CIDR {}",
            st.rules_domains, st.rules_wildcards, st.rules_ips
        );
        println!("已放行 IP:  {} 个 (含预解析及实时动态放行)", st.allowed_ips_count);
        println!("本地 DNS:   {}  |  上游 DNS: {}", st.dns_listen, st.upstreams.join(", "));
        println!("接管网卡:   {}", st.services.join(", "));
        println!(
            "拦截策略:   {}  |  局域网放行: {}",
            st.block_policy,
            if st.allow_lan { "是" } else { "否" }
        );
        println!(
            "DNS 统计:   总计 {}  |  放行 {}  |  拦截 {}",
            st.dns_total, st.dns_allowed, st.dns_blocked
        );
        if st.temp_allowed_count > 0 {
            println!(
                "临时放行:   {} 个 (浏览器扩展按白名单页面动态授权，不写入 config.yml)",
                st.temp_allowed_count
            );
            for d in &st.temp_allowed {
                println!("  ~ {}", d);
            }
        }
        if !st.recent_blocked.is_empty() {
            println!("\n最近被拦截的域名 (若页面异常可按需加入白名单):");
            for d in &st.recent_blocked {
                println!("  - {}", d);
            }
        }
        if !st.recent_allowed.is_empty() {
            println!("\n最近放行的域名:");
            for d in &st.recent_allowed {
                println!("  + {}", d);
            }
        }
    }
}

fn format_duration(secs: u64) -> String {
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    let rem = secs % 60;
    if days > 0 {
        format!("{}d {}h {}m", days, hours, mins)
    } else if hours > 0 {
        format!("{}h {}m {}s", hours, mins, rem)
    } else if mins > 0 {
        format!("{}m {}s", mins, rem)
    } else {
        format!("{}s", rem)
    }
}

fn cmd_init(args: &[String]) -> Result<(), String> {
    let cfg_path = resolve_cli_config_path(args)?;
    let force = has_flag(args, "--force");
    let created = config::init_config(&cfg_path, force)?;
    if created {
        println!("已生成白名单配置文件: {}", cfg_path.display());
    } else {
        println!(
            "配置文件已存在: {}（如需覆盖请使用 `ppnet init --force`）",
            cfg_path.display()
        );
    }
    Ok(())
}

fn cmd_list(args: &[String]) -> Result<(), String> {
    let cfg_path = resolve_cli_config_path(args)?;
    let cfg = Config::load(&cfg_path)?;
    println!("配置文件: {}", cfg_path.display());
    println!(
        "设置: auto_subdomains={} | allow_lan={} | block_policy={} | dns_block_rcode={} | refresh={}s\n",
        cfg.settings.auto_subdomains,
        cfg.settings.allow_lan,
        cfg.settings.block_policy.as_str(),
        cfg.settings.dns_block_rcode.as_str(),
        cfg.settings.refresh_interval_secs
    );

    if !cfg.presets.is_empty() {
        println!("已启用应用预设 ({} 个):", cfg.presets.len());
        for name in &cfg.presets {
            if let Some(def) = presets::find_preset(name) {
                println!(
                    "  * {:<8} ({} 条域名) — {}",
                    def.name,
                    def.entries.len(),
                    def.description
                );
            }
        }
        println!();
    }

    if cfg.rules.is_empty() {
        println!("(自定义白名单为空)");
        return Ok(());
    }

    println!("自定义白名单条目 ({} 条，可用 `ppnet rm <序号>` 删除):", cfg.rules.len());
    for (idx, r) in cfg.rules.iter().enumerate() {
        let norm = r.normalized_display();
        if norm == r.raw() {
            println!("  {:>2}. [{:<8}] {}", idx + 1, r.kind_label(), norm);
        } else {
            println!(
                "  {:>2}. [{:<8}] {}  (来自: {})",
                idx + 1,
                r.kind_label(),
                norm,
                r.raw()
            );
        }
    }
    Ok(())
}

fn cmd_add(args: &[String]) -> Result<(), String> {
    let cfg_path = resolve_cli_config_path(args)?;
    let sock_path = resolve_socket_path(args)?;
    let entries = positional_args(args, &["--config", "--socket"]);
    if entries.is_empty() {
        return Err("请提供要添加的网址、域名或 IP，例如: ppnet add github.com \"*.openai.com\"".to_string());
    }
    verify_password_for_cli(&sock_path)?;

    let added = config::add_entries_to_config(&cfg_path, &entries)?;
    if added.is_empty() {
        println!("所有条目均已存在于白名单中 ({})", cfg_path.display());
        return Ok(());
    }
    println!("已添加到 {}: {}", cfg_path.display(), added.join(", "));
    auto_reload_if_active(&sock_path, &cfg_path);
    Ok(())
}

fn cmd_remove(args: &[String]) -> Result<(), String> {
    let cfg_path = resolve_cli_config_path(args)?;
    let sock_path = resolve_socket_path(args)?;
    let entries = positional_args(args, &["--config", "--socket"]);
    if entries.is_empty() {
        return Err(
            "请提供要移除的网址、域名、IP 或 `ppnet list` 序号，例如: ppnet rm github.com 或 ppnet rm 2"
                .to_string(),
        );
    }
    verify_password_for_cli(&sock_path)?;

    let removed = config::remove_entries_from_config(&cfg_path, &entries)?;
    if removed.is_empty() {
        println!("未在 {} 中找到匹配的条目", cfg_path.display());
        return Ok(());
    }
    println!("已从 {} 移除: {}", cfg_path.display(), removed.join(", "));
    auto_reload_if_active(&sock_path, &cfg_path);
    Ok(())
}

fn cmd_preset(args: &[String]) -> Result<(), String> {
    let cfg_path = resolve_cli_config_path(args)?;
    let sock_path = resolve_socket_path(args)?;
    let pos = positional_args(args, &["--config", "--socket"]);

    if pos.is_empty() || matches!(pos[0].as_str(), "list" | "ls") {
        let enabled: std::collections::HashSet<String> = Config::load(&cfg_path)
            .map(|c| c.presets.into_iter().collect())
            .unwrap_or_default();
        println!("内置应用预设白名单 (配置: {}):\n", cfg_path.display());
        for def in presets::PRESETS {
            let mark = if enabled.contains(def.name) {
                "[已启用]"
            } else {
                "[未启用]"
            };
            println!(
                "  {} {:<8} ({:>2} 条域名)  {}",
                mark,
                def.name,
                def.entries.len(),
                def.description
            );
        }
        println!("\n用法:");
        println!("  ppnet preset on  wechat qq     # 启用预设（ON 状态下自动重载）");
        println!("  ppnet preset off qq            # 关闭预设（ON 状态下自动重载）");
        println!("  ppnet preset show wechat       # 查看预设包含的全部域名");
        return Ok(());
    }

    let action = pos[0].as_str();
    let names = &pos[1..];

    match action {
        "show" | "info" => {
            if names.is_empty() {
                return Err(format!(
                    "请指定要查看的预设名（可选: {}）",
                    presets::available_preset_names().join(", ")
                ));
            }
            for name in names {
                let def = presets::find_preset(name).ok_or_else(|| {
                    format!(
                        "未知预设 '{}'（可选: {}）",
                        name,
                        presets::available_preset_names().join(", ")
                    )
                })?;
                println!("预设 {} — {} ({} 条):", def.name, def.description, def.entries.len());
                for e in def.entries {
                    println!("  - {}", e);
                }
            }
            Ok(())
        }
        "on" | "enable" | "add" => {
            if names.is_empty() {
                return Err(format!(
                    "请指定要启用的预设名，例如: ppnet preset on wechat qq（可选: {}）",
                    presets::available_preset_names().join(", ")
                ));
            }
            let added = config::enable_presets_in_config(&cfg_path, names)?;
            if added.is_empty() {
                println!("指定预设均已启用 ({})", cfg_path.display());
                return Ok(());
            }
            println!("已启用预设 ({}): {}", cfg_path.display(), added.join(", "));
            auto_reload_if_active(&sock_path, &cfg_path);
            Ok(())
        }
        "off" | "disable" | "rm" | "remove" => {
            if names.is_empty() {
                return Err(format!(
                    "请指定要关闭的预设名，例如: ppnet preset off qq（可选: {}）",
                    presets::available_preset_names().join(", ")
                ));
            }
            let removed = config::disable_presets_in_config(&cfg_path, names)?;
            if removed.is_empty() {
                println!("指定预设当前未启用 ({})", cfg_path.display());
                return Ok(());
            }
            println!("已关闭预设 ({}): {}", cfg_path.display(), removed.join(", "));
            auto_reload_if_active(&sock_path, &cfg_path);
            Ok(())
        }
        other => Err(format!(
            "未知 preset 子命令 '{}'（支持: list, show, on, off）",
            other
        )),
    }
}

fn auto_reload_if_active(sock_path: &Path, cfg_path: &Path) {
    if !sock_path.exists() {
        return;
    }
    if let Ok(st_resp) = ipc::send_request(sock_path, &IpcRequest::Status) {
        if st_resp.ok {
            if st_resp.status.map(|s| s.active).unwrap_or(false) {
                let abs_cfg = fs::canonicalize(cfg_path).unwrap_or_else(|_| cfg_path.to_path_buf());
                match ipc::send_request(
                    sock_path,
                    &IpcRequest::Reload {
                        config_path: Some(abs_cfg.to_string_lossy().to_string()),
                        allow_empty: false,
                    },
                ) {
                    Ok(r) if r.ok => println!("[AUTO-RELOAD] 检测到 ppnet 为 ON 状态，{}", r.message),
                    Ok(r) => eprintln!("[WARN] 检测到 ppnet 为 ON 状态，自动重载失败: {}", r.message),
                    Err(e) => eprintln!("[WARN] 检测到 ppnet 为 ON 状态，自动重载失败: {}", e),
                }
            } else {
                println!("（当前 ppnet 为 OFF 状态，变更将在下次 `ppnet on` 时生效）");
            }
        }
    }
}

fn cmd_test(args: &[String]) -> Result<(), String> {
    let cfg_path = resolve_cli_config_path(args)?;
    let targets = positional_args(args, &["--config"]);
    if targets.is_empty() {
        return Err("请提供要测试的网址、域名或 IP，例如: ppnet test https://api.github.com".to_string());
    }
    let cfg = Config::load(&cfg_path)?;
    let matcher = cfg.build_matcher();

    for t in &targets {
        match matcher.match_input(t) {
            Ok(Some(rule)) => println!("  [ALLOW] {}  (命中规则: {})", t, rule),
            Ok(None) => println!("  [BLOCK] {}", t),
            Err(e) => println!("  [ERROR] {}  ({})", t, e),
        }
    }
    Ok(())
}

fn cmd_logs(args: &[String]) -> Result<(), String> {
    let lines = extract_flag_value(args, "-n")?.unwrap_or_else(|| "50".to_string());
    let follow = has_flag(args, "-f");
    platform::sys::show_logs(&lines, follow)
}

fn cmd_install(args: &[String]) -> Result<(), String> {
    let user = extract_flag_value(args, "--user")?;
    platform::sys::install(user.as_deref())
}

fn cmd_uninstall(_args: &[String]) -> Result<(), String> {
    platform::sys::uninstall()
}

fn cmd_update(args: &[String]) -> Result<(), String> {
    let repo = extract_flag_value(args, "--repo")?
        .or_else(|| env::var("PPNET_REPO").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| update::DEFAULT_REPO.to_string());
    let target_version = extract_flag_value(args, "--version")?;
    let force = has_flag(args, "--force");
    let auto_off = has_flag(args, "--auto-off");
    let mirror = extract_flag_value(args, "--mirror")?
        .or_else(|| env::var("PPNET_MIRROR").ok().filter(|s| !s.trim().is_empty()));
    let proxy = extract_flag_value(args, "--proxy")?;
    let token = extract_flag_value(args, "--token")?
        .or_else(|| env::var("GITHUB_TOKEN").ok().filter(|s| !s.trim().is_empty()));
    let user = extract_flag_value(args, "--user")?;

    update::run_update(update::UpdateOptions {
        repo,
        target_version,
        force,
        auto_off,
        mirror,
        proxy,
        token,
        user,
    })
}

fn cmd_recover(args: &[String]) -> Result<(), String> {
    let force_dhcp = has_flag(args, "--force-dhcp");
    platform::sys::recover(force_dhcp)
}

fn cmd_ext(args: &[String]) -> Result<(), String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        println!(
            r#"用法:
  ppnet ext install [--ext-id <id>] [--dir <path>]  导出 Chrome 扩展并注册 Native Messaging 桥接
  ppnet ext status                                  查看扩展导出与浏览器桥接状态
  ppnet ext path                                    打印扩展目录路径
  ppnet ext uninstall                               卸载浏览器 Native Messaging 注册"#
        );
        return Ok(());
    }
    let sub = args[0].as_str();
    let rest = &args[1..];
    match sub {
        "install" => {
            let ext_id = extract_flag_value(rest, "--ext-id")?;
            let dir = extract_flag_value(rest, "--dir")?.map(PathBuf::from);
            native_host::install_extension(dir, ext_id)
        }
        "uninstall" | "rm" => native_host::uninstall_extension(),
        "status" => native_host::print_extension_status(),
        "path" => {
            let p = native_host::default_extension_dir()?;
            println!("{}", p.display());
            Ok(())
        }
        other => Err(format!(
            "未知 ext 子命令 '{}'，可选: install, uninstall, status, path",
            other
        )),
    }
}

fn cmd_native_host(args: &[String]) -> Result<(), String> {
    let sock_path = resolve_socket_path(args)?;
    native_host::run_native_host(&sock_path)
}

fn cmd_daemon(args: &[String]) -> Result<(), String> {
    let socket_path = extract_flag_value(args, "--socket")?
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH));
    let state_path = extract_flag_value(args, "--state")?
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STATE_PATH));
    let default_config_path = extract_flag_value(args, "--default-config")?.map(PathBuf::from);
    let owner_uid = extract_flag_value(args, "--owner-uid")?
        .map(|s| s.parse::<u32>().map_err(|_| format!("无效 --owner-uid: {}", s)))
        .transpose()?;
    let owner_gid = extract_flag_value(args, "--owner-gid")?
        .map(|s| s.parse::<u32>().map_err(|_| format!("无效 --owner-gid: {}", s)))
        .transpose()?;
    let as_service = has_flag(args, "--service");
    let log_path = extract_flag_value(args, "--log")?.map(PathBuf::from);

    daemon::run_daemon(DaemonOptions {
        socket_path,
        state_path,
        default_config_path,
        owner_uid,
        owner_gid,
        as_service,
        log_path,
    })
}
