use crate::config::Config;
#[cfg(unix)]
use crate::daemon::current_euid;
use crate::ipc::{self, IpcRequest};
use crate::platform::{self, DEFAULT_SOCKET_PATH};
use crate::state::parse_json;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_REPO: &str = "xiaomeipp/ppnet";
const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Built-in GitHub download mirrors used as fallback when direct access fails (no API required).
pub const DEFAULT_FALLBACK_MIRRORS: &[&str] = &[
    "https://ghfast.top",
    "https://gh-proxy.com",
    "https://ghproxy.net",
];

pub struct UpdateOptions {
    pub repo: String,
    pub target_version: Option<String>,
    pub force: bool,
    pub auto_off: bool,
    pub mirror: Option<String>,
    pub proxy: Option<String>,
    pub token: Option<String>,
    pub user: Option<String>,
}

#[derive(Debug, Clone)]
struct ResolvedRelease {
    tag_name: String,
    archive_name: String,
    archive_url: String,
    archive_use_api_octet: bool,
    expected_sha256: Option<String>,
    source_label: String,
}

#[derive(Debug, Clone)]
enum DownloadSource {
    Direct,
    Mirror(String),
}

impl DownloadSource {
    fn label(&self) -> String {
        match self {
            DownloadSource::Direct => "GitHub 直连".to_string(),
            DownloadSource::Mirror(m) => format!("镜像 {}", m),
        }
    }

    fn format_url(&self, raw_github_url: &str) -> String {
        match self {
            DownloadSource::Direct => raw_github_url.to_string(),
            DownloadSource::Mirror(m) => apply_mirror(m, raw_github_url),
        }
    }
}

pub fn apply_mirror(mirror: &str, url: &str) -> String {
    let m = mirror.trim();
    if m.contains("{url}") {
        m.replace("{url}", url)
    } else {
        format!("{}/{}", m.trim_end_matches('/'), url)
    }
}

pub fn run_update(mut opts: UpdateOptions) -> Result<(), String> {
    #[cfg(unix)]
    if current_euid() != 0 {
        return Err("更新系统常驻服务需要 root 权限，请运行: sudo ppnet update".to_string());
    }
    #[cfg(windows)]
    if !crate::win_install::is_admin() {
        return Err("更新 Windows 常驻服务需要管理员权限，请以管理员身份运行终端后再执行 `ppnet update`".to_string());
    }

    let target_user = resolve_update_user(opts.user.as_deref())?;
    let target_triple = current_target_triple()?;

    // If --mirror / PPNET_MIRROR not specified, check target user's ~/.ppnet/config.yml
    if opts.mirror.is_none() {
        let user_cfg = resolve_user_config_path(&target_user);
        if let Ok(cfg) = Config::load(&user_cfg) {
            opts.mirror = cfg.settings.update_mirror;
        }
    }

    // Check if ppnet is currently ON
    let sock = Path::new(DEFAULT_SOCKET_PATH);
    let mut was_active = false;
    let mut prev_config_path: Option<String> = None;

    #[cfg(unix)]
    let can_query_daemon = sock.exists();
    #[cfg(windows)]
    let can_query_daemon = true;

    if can_query_daemon {
        if let Ok(st_resp) = ipc::send_request(sock, &IpcRequest::Status) {
            if let Some(st) = st_resp.status {
                if st.active {
                    was_active = true;
                    if !st.config_path.is_empty() {
                        prev_config_path = Some(st.config_path);
                    }
                    if opts.auto_off {
                        println!("检测到 ppnet 正在拦截网络，按 --auto-off 临时关闭以便下载更新...");
                        let off_resp = ipc::send_request(sock, &IpcRequest::off_internal())?;
                        if !off_resp.ok {
                            return Err(format!("临时关闭 ppnet 失败: {}", off_resp.message));
                        }
                    }
                }
            }
        }
    }

    let result = perform_update(&opts, &target_user, target_triple, was_active && !opts.auto_off);

    // Restore ON state if --auto-off was used
    if opts.auto_off && was_active {
        if result.is_ok() {
            println!("正在恢复 ppnet 开启状态...");
            match ipc::send_request(
                sock,
                &IpcRequest::On {
                    config_path: prev_config_path,
                    allow_empty: false,
                },
            ) {
                Ok(r) if r.ok => println!("[ON] {}", r.message),
                Ok(r) => eprintln!("警告: 更新已完成，但自动恢复开启失败: {}", r.message),
                Err(e) => eprintln!("警告: 更新已完成，但自动恢复开启失败: {}", e),
            }
        } else {
            eprintln!("提示: 由于更新未完成，ppnet 当前保持关闭状态，可手动运行 `ppnet on`。");
        }
    }

    result
}

fn build_source_plan(mirror_opt: Option<&str>, has_token: bool) -> Vec<DownloadSource> {
    if has_token {
        // Private repo tokens must talk to GitHub directly
        return vec![DownloadSource::Direct];
    }

    let mut plan = Vec::new();
    match mirror_opt.map(|s| s.trim()) {
        Some(m) if m.eq_ignore_ascii_case("none") || m.eq_ignore_ascii_case("direct") => {
            plan.push(DownloadSource::Direct);
        }
        Some(m) if !m.is_empty() && !m.eq_ignore_ascii_case("auto") => {
            plan.push(DownloadSource::Mirror(m.to_string()));
            for &fb in DEFAULT_FALLBACK_MIRRORS {
                if fb.trim_end_matches('/') != m.trim_end_matches('/') {
                    plan.push(DownloadSource::Mirror(fb.to_string()));
                }
            }
            plan.push(DownloadSource::Direct);
        }
        _ => {
            // Auto mode: try direct first, then seamlessly fall back to mirrors
            plan.push(DownloadSource::Direct);
            for &fb in DEFAULT_FALLBACK_MIRRORS {
                plan.push(DownloadSource::Mirror(fb.to_string()));
            }
        }
    }
    plan
}

fn perform_update(
    opts: &UpdateOptions,
    target_user: &str,
    target_triple: &str,
    active_without_auto_off: bool,
) -> Result<(), String> {
    println!(
        "正在检查更新 (仓库: {}, 当前版本: v{}, 架构: {})...",
        opts.repo, CURRENT_VERSION, target_triple
    );

    let sources = build_source_plan(opts.mirror.as_deref(), opts.token.is_some());
    let mut errors = Vec::new();
    let mut resolved: Option<ResolvedRelease> = None;

    for src in &sources {
        println!("  尝试来源: {} ...", src.label());
        let attempt = if opts.token.is_some() {
            resolve_via_github_api(
                &opts.repo,
                opts.target_version.as_deref(),
                target_triple,
                opts.token.as_deref(),
                opts.proxy.as_deref(),
            )
        } else {
            resolve_via_checksums(
                &opts.repo,
                opts.target_version.as_deref(),
                target_triple,
                src,
                opts.proxy.as_deref(),
            )
        };

        match attempt {
            Ok(info) => {
                resolved = Some(info);
                break;
            }
            Err(e) => {
                eprintln!("  [跳过] {}: {}", src.label(), e);
                errors.push(format!("{}: {}", src.label(), e));
            }
        }
    }

    let release = match resolved {
        Some(r) => r,
        None => {
            let mut msg = format!("所有下载源均失败:\n  - {}", errors.join("\n  - "));
            if active_without_auto_off {
                msg.push_str("\n提示: 检测到 ppnet 当前处于开启状态，请先 `ppnet off` 或使用 `sudo ppnet update --auto-off`。");
            } else {
                msg.push_str("\n提示: 可通过 `--mirror https://你的镜像地址` 或 `--proxy http://127.0.0.1:7890` 指定更新通道。");
            }
            return Err(msg);
        }
    };

    let remote_ver = normalize_version(&release.tag_name);
    let local_ver = normalize_version(CURRENT_VERSION);

    if !opts.force && remote_ver == local_ver {
        println!(
            "当前已是最新版本 (v{})，无需更新。（如需强制重装请加 --force）",
            local_ver
        );
        return Ok(());
    }

    println!(
        "发现目标版本: {} (当前: v{}, 来源: {})",
        release.tag_name, local_ver, release.source_label
    );

    // Prepare isolated temporary directory
    let tmp_dir = std::env::temp_dir().join(format!("ppnet-update-{}", std::process::id()));
    if tmp_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_dir);
    }
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("创建临时目录 {} 失败: {}", tmp_dir.display(), e))?;

    let work_res = download_verify_and_install(
        &tmp_dir,
        &release,
        opts.token.as_deref(),
        opts.proxy.as_deref(),
        target_user,
    );

    let _ = fs::remove_dir_all(&tmp_dir);

    work_res?;
    println!("\n更新成功: v{} -> {}", local_ver, release.tag_name);
    Ok(())
}

/// Resolves latest (or pinned) release directly via checksums.txt without touching api.github.com.
/// Works identically for both direct GitHub and GitHub download mirrors!
fn resolve_via_checksums(
    repo: &str,
    target_version: Option<&str>,
    target_triple: &str,
    source: &DownloadSource,
    proxy: Option<&str>,
) -> Result<ResolvedRelease, String> {
    let raw_checksums_url = match target_version {
        Some(v) => {
            let tag = normalize_tag(v);
            format!(
                "https://github.com/{}/releases/download/{}/checksums.txt",
                repo, tag
            )
        }
        None => format!(
            "https://github.com/{}/releases/latest/download/checksums.txt",
            repo
        ),
    };

    let fetch_url = source.format_url(&raw_checksums_url);
    let checksums_text = curl_get_text(&fetch_url, None, proxy, 8, 20)?;

    let (tag_name, archive_name, expected_sha256) =
        parse_release_from_checksums(&checksums_text, target_triple, target_version).ok_or_else(
            || {
                format!(
                    "checksums.txt 内容异常或不包含 {} 架构包",
                    target_triple
                )
            },
        )?;

    let raw_archive_url = format!(
        "https://github.com/{}/releases/download/{}/{}",
        repo, tag_name, archive_name
    );

    Ok(ResolvedRelease {
        tag_name,
        archive_name,
        archive_url: source.format_url(&raw_archive_url),
        archive_use_api_octet: false,
        expected_sha256: Some(expected_sha256),
        source_label: source.label(),
    })
}

/// Resolves release via GitHub API (used when GITHUB_TOKEN is provided, supporting private repos).
fn resolve_via_github_api(
    repo: &str,
    target_version: Option<&str>,
    target_triple: &str,
    token: Option<&str>,
    proxy: Option<&str>,
) -> Result<ResolvedRelease, String> {
    let api_url = match target_version {
        Some(v) => format!(
            "https://api.github.com/repos/{}/releases/tags/{}",
            repo,
            normalize_tag(v)
        ),
        None => format!("https://api.github.com/repos/{}/releases/latest", repo),
    };

    let body = curl_get_text(&api_url, token, proxy, 10, 30)?;
    let val = parse_json(&body).map_err(|e| format!("解析 GitHub API 响应失败: {}", e))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "GitHub API 响应根节点不是对象".to_string())?;
    let tag_name = obj
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "GitHub Release 缺少 tag_name".to_string())?
        .to_string();

    let archive_ext = if target_triple.contains("windows") {
        "zip"
    } else {
        "tar.gz"
    };
    let archive_name = format!("ppnet-{}-{}.{}", tag_name, target_triple, archive_ext);
    let assets = obj
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "GitHub Release 缺少 assets 列表".to_string())?;

    let mut archive_url = None;
    let mut checksums_url = None;

    for item in assets {
        if let Some(m) = item.as_object() {
            let name = m.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let api_u = m.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let dl_u = m
                .get("browser_download_url")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let chosen = if token.is_some() && !api_u.is_empty() {
                api_u
            } else {
                dl_u
            };
            if name == archive_name {
                archive_url = Some(chosen.to_string());
            } else if name == "checksums.txt" {
                checksums_url = Some(chosen.to_string());
            }
        }
    }

    let archive_url = archive_url
        .ok_or_else(|| format!("Release {} 中未找到 {}", tag_name, archive_name))?;

    let mut expected_sha256 = None;
    if let Some(cs_u) = checksums_url {
        if let Ok(cs_txt) = curl_get_text_octet(&cs_u, token, proxy, 10, 20) {
            if let Some((_, _, hash)) =
                parse_release_from_checksums(&cs_txt, target_triple, Some(&tag_name))
            {
                expected_sha256 = Some(hash);
            }
        }
    }

    Ok(ResolvedRelease {
        tag_name,
        archive_name,
        archive_url,
        archive_use_api_octet: token.is_some(),
        expected_sha256,
        source_label: "GitHub API".to_string(),
    })
}

fn download_verify_and_install(
    tmp_dir: &Path,
    release: &ResolvedRelease,
    token: Option<&str>,
    proxy: Option<&str>,
    target_user: &str,
) -> Result<(), String> {
    let archive_path = tmp_dir.join(&release.archive_name);
    println!("正在下载 {} ...", release.archive_name);
    curl_download_file(
        &release.archive_url,
        &archive_path,
        token,
        release.archive_use_api_octet,
        proxy,
    )?;

    if let Some(ref expected) = release.expected_sha256 {
        println!("正在校验 SHA256...");
        let actual = compute_sha256(&archive_path)?;
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(format!(
                "SHA256 校验失败！\n  期望: {}\n  实际: {}",
                expected, actual
            ));
        }
        println!("  [OK] SHA256 校验通过");
    }

    let extract_dir = tmp_dir.join("extract");
    fs::create_dir_all(&extract_dir)
        .map_err(|e| format!("创建解压目录失败: {}", e))?;

    #[cfg(unix)]
    {
        let tar_out = Command::new("tar")
            .args([
                "-xzf",
                archive_path.to_str().unwrap_or(""),
                "-C",
                extract_dir.to_str().unwrap_or(""),
            ])
            .output()
            .map_err(|e| format!("执行 tar 解压失败: {}", e))?;
        if !tar_out.status.success() {
            return Err(format!(
                "解压 {} 失败: {}",
                release.archive_name,
                String::from_utf8_lossy(&tar_out.stderr).trim()
            ));
        }
    }
    #[cfg(windows)]
    {
        let ps_cmd = format!(
            "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
            archive_path.to_string_lossy().replace('\'', "''"),
            extract_dir.to_string_lossy().replace('\'', "''")
        );
        let ps_out = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &ps_cmd,
            ])
            .output()
            .map_err(|e| format!("执行 PowerShell 解压失败: {}", e))?;
        if !ps_out.status.success() {
            return Err(format!(
                "解压 {} 失败: {}",
                release.archive_name,
                String::from_utf8_lossy(&ps_out.stderr).trim()
            ));
        }
    }

    let new_bin = find_ppnet_binary(&extract_dir)
        .ok_or_else(|| format!("压缩包 {} 中未找到 ppnet 可执行文件", release.archive_name))?;
    #[cfg(unix)]
    fs::set_permissions(&new_bin, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("设置新版可执行权限失败: {}", e))?;

    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("/usr/bin/xattr")
            .args(["-d", "com.apple.quarantine", new_bin.to_str().unwrap_or("")])
            .output();
    }

    println!("正在交由新版本执行系统安装与守护进程重启...\n");
    let status = Command::new(&new_bin)
        .args(["install", "--user", target_user])
        .status()
        .map_err(|e| format!("运行新版 ppnet install 失败: {}", e))?;

    if !status.success() {
        return Err(format!(
            "新版 ppnet install 执行失败 (exit {:?})",
            status.code()
        ));
    }
    Ok(())
}

fn curl_get_text(
    url: &str,
    token: Option<&str>,
    proxy: Option<&str>,
    connect_timeout: u64,
    max_time: u64,
) -> Result<String, String> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-fsSL",
        "--connect-timeout",
        &connect_timeout.to_string(),
        "--max-time",
        &max_time.to_string(),
        "-H",
        &format!("User-Agent: ppnet/{}", CURRENT_VERSION),
    ]);
    if let Some(p) = proxy {
        cmd.args(["-x", p]);
    }
    if let Some(tok) = token {
        cmd.args([
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            &format!("Authorization: Bearer {}", tok),
        ]);
    }
    cmd.arg(url);

    let out = cmd.output().map_err(|e| format!("执行 curl 失败: {}", e))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn curl_get_text_octet(
    url: &str,
    token: Option<&str>,
    proxy: Option<&str>,
    connect_timeout: u64,
    max_time: u64,
) -> Result<String, String> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-fsSL",
        "--connect-timeout",
        &connect_timeout.to_string(),
        "--max-time",
        &max_time.to_string(),
        "-H",
        &format!("User-Agent: ppnet/{}", CURRENT_VERSION),
    ]);
    if let Some(p) = proxy {
        cmd.args(["-x", p]);
    }
    if let Some(tok) = token {
        cmd.args([
            "-H",
            "Accept: application/octet-stream",
            "-H",
            &format!("Authorization: Bearer {}", tok),
        ]);
    }
    cmd.arg(url);

    let out = cmd.output().map_err(|e| format!("执行 curl 失败: {}", e))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn curl_download_file(
    url: &str,
    dest: &Path,
    token: Option<&str>,
    use_api_octet: bool,
    proxy: Option<&str>,
) -> Result<(), String> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-fSL",
        "--connect-timeout",
        "15",
        "--max-time",
        "180",
        "-H",
        &format!("User-Agent: ppnet/{}", CURRENT_VERSION),
    ]);
    if let Some(p) = proxy {
        cmd.args(["-x", p]);
    }
    if let Some(tok) = token {
        if use_api_octet {
            cmd.args(["-H", "Accept: application/octet-stream"]);
        }
        cmd.args(["-H", &format!("Authorization: Bearer {}", tok)]);
    }
    cmd.args(["-o", dest.to_str().unwrap_or(""), url]);

    let out = cmd.output().map_err(|e| format!("执行 curl 下载失败: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "下载失败 ({}): {}",
            url,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Parses `(tag_name, archive_name, sha256)` from checksums.txt for a given target triple.
/// Example line: `abcdef...  ppnet-v0.1.0-aarch64-apple-darwin.tar.gz`
pub fn parse_release_from_checksums(
    content: &str,
    target_triple: &str,
    expected_version: Option<&str>,
) -> Option<(String, String, String)> {
    let ext = if target_triple.contains("windows") {
        "zip"
    } else {
        "tar.gz"
    };
    let suffix = format!("-{}.{}", target_triple, ext);
    let expected_tag = expected_version.map(normalize_tag);

    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let raw_name = parts.next()?;
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let clean_name = raw_name.trim_start_matches('*').trim_start_matches("./");
        if let Some(rest) = clean_name.strip_prefix("ppnet-") {
            if let Some(tag) = rest.strip_suffix(&suffix) {
                if tag.is_empty() {
                    continue;
                }
                if let Some(ref exp) = expected_tag {
                    if tag != exp {
                        continue;
                    }
                }
                return Some((tag.to_string(), clean_name.to_string(), hash.to_string()));
            }
        }
    }
    None
}

fn find_ppnet_binary(dir: &Path) -> Option<PathBuf> {
    let bin_name = if cfg!(windows) { "ppnet.exe" } else { "ppnet" };
    let direct = dir.join(bin_name);
    if direct.is_file() {
        return Some(direct);
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let nested = p.join(bin_name);
                if nested.is_file() {
                    return Some(nested);
                }
            }
        }
    }
    None
}

fn compute_sha256(path: &Path) -> Result<String, String> {
    #[cfg(target_os = "macos")]
    let out = Command::new("/usr/bin/shasum")
        .args(["-a", "256", path.to_str().unwrap_or("")])
        .output()
        .map_err(|e| format!("执行 shasum 失败: {}", e))?;

    #[cfg(target_os = "linux")]
    let out = Command::new("sha256sum")
        .arg(path.to_str().unwrap_or(""))
        .output()
        .map_err(|e| format!("执行 sha256sum 失败: {}", e))?;

    #[cfg(target_os = "windows")]
    let out = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &format!(
                "(Get-FileHash -Algorithm SHA256 -LiteralPath '{}').Hash.ToLowerInvariant()",
                path.to_string_lossy().replace('\'', "''")
            ),
        ])
        .output()
        .map_err(|e| format!("执行 PowerShell SHA256 校验失败: {}", e))?;

    if !out.status.success() {
        return Err(format!(
            "计算 SHA256 失败: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .split_whitespace()
        .next()
        .map(|s| s.to_string())
        .ok_or_else(|| "无法解析 SHA256 校验输出".to_string())
}

fn normalize_version(v: &str) -> &str {
    v.trim().trim_start_matches('v').trim_start_matches('V')
}

fn normalize_tag(v: &str) -> String {
    let t = v.trim();
    if t.starts_with('v') {
        t.to_string()
    } else {
        format!("v{}", t)
    }
}

fn current_target_triple() -> Result<&'static str, String> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Ok("aarch64-apple-darwin"),
        ("macos", "x86_64") => Ok("x86_64-apple-darwin"),
        ("linux", "x86_64") => Ok("x86_64-unknown-linux-musl"),
        ("linux", "aarch64") => Ok("aarch64-unknown-linux-musl"),
        ("windows", "x86_64") => Ok("x86_64-pc-windows-msvc"),
        ("windows", "aarch64") => Ok("aarch64-pc-windows-msvc"),
        (os, arch) => Err(format!("不支持的操作系统/架构: {}/{}", os, arch)),
    }
}

fn resolve_update_user(explicit: Option<&str>) -> Result<String, String> {
    if let Some(u) = explicit {
        if !u.trim().is_empty() {
            return Ok(u.trim().to_string());
        }
    }
    if let Ok(sudo_u) = std::env::var("SUDO_USER") {
        if !sudo_u.trim().is_empty() && sudo_u != "root" {
            return Ok(sudo_u.trim().to_string());
        }
    }
    #[cfg(windows)]
    if let Ok(win_u) = std::env::var("USERNAME") {
        if !win_u.trim().is_empty() {
            return Ok(win_u.trim().to_string());
        }
    }
    Err("请使用管理员/sudo 权限运行或通过 `--user <用户名>` 指定目标用户".to_string())
}

fn resolve_user_config_path(username: &str) -> PathBuf {
    platform::sys::resolve_user_home(username)
        .join(".ppnet")
        .join("config.yml")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_apply_mirror_formats() {
        assert_eq!(
            apply_mirror("https://ghfast.top/", "https://github.com/xiaomeipp/ppnet/releases/latest/download/checksums.txt"),
            "https://ghfast.top/https://github.com/xiaomeipp/ppnet/releases/latest/download/checksums.txt"
        );
        assert_eq!(
            apply_mirror("https://my.workers.dev/?url={url}", "https://github.com/a/b"),
            "https://my.workers.dev/?url=https://github.com/a/b"
        );
    }

    #[test]
    fn test_parse_release_from_checksums() {
        let hash1 = "a".repeat(64);
        let hash2 = "b".repeat(64);
        let cs = format!(
            "{}  ppnet-v0.2.0-aarch64-apple-darwin.tar.gz\n{}  ppnet-v0.2.0-x86_64-apple-darwin.tar.gz\n",
            hash1, hash2
        );
        let (tag, name, sha) =
            parse_release_from_checksums(&cs, "aarch64-apple-darwin", None).unwrap();
        assert_eq!(tag, "v0.2.0");
        assert_eq!(name, "ppnet-v0.2.0-aarch64-apple-darwin.tar.gz");
        assert_eq!(sha, hash1);

        let (tag2, name2, sha2) =
            parse_release_from_checksums(&cs, "x86_64-apple-darwin", Some("0.2.0")).unwrap();
        assert_eq!(tag2, "v0.2.0");
        assert_eq!(name2, "ppnet-v0.2.0-x86_64-apple-darwin.tar.gz");
        assert_eq!(sha2, hash2);

        assert!(parse_release_from_checksums(&cs, "aarch64-apple-darwin", Some("v9.9.9")).is_none());
    }

    #[test]
    fn test_source_plan_ordering() {
        let auto_plan = build_source_plan(None, false);
        assert!(matches!(auto_plan[0], DownloadSource::Direct));
        assert!(auto_plan.len() >= 4);

        let custom_plan = build_source_plan(Some("https://my-mirror.example"), false);
        assert!(matches!(&custom_plan[0], DownloadSource::Mirror(m) if m == "https://my-mirror.example"));
        assert!(matches!(custom_plan.last().unwrap(), DownloadSource::Direct));

        let direct_only = build_source_plan(Some("none"), false);
        assert_eq!(direct_only.len(), 1);
        assert!(matches!(direct_only[0], DownloadSource::Direct));
    }
}
