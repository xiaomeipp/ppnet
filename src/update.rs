use crate::daemon::current_euid;
use crate::ipc::{self, IpcRequest, DEFAULT_SOCKET_PATH};
use crate::state::parse_json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_REPO: &str = "xiaomeipp/ppnet";
const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct UpdateOptions {
    pub repo: String,
    pub target_version: Option<String>,
    pub force: bool,
    pub auto_off: bool,
    pub token: Option<String>,
    pub user: Option<String>,
}

#[derive(Debug, Clone)]
struct ReleaseAsset {
    name: String,
    api_url: String,
    browser_download_url: String,
}

#[derive(Debug, Clone)]
struct ReleaseInfo {
    tag_name: String,
    assets: Vec<ReleaseAsset>,
}

pub fn run_update(opts: UpdateOptions) -> Result<(), String> {
    if current_euid() != 0 {
        return Err("更新系统常驻服务需要 root 权限，请运行: sudo ppnet update".to_string());
    }

    let target_user = resolve_update_user(opts.user.as_deref())?;
    let target_triple = current_target_triple()?;

    // Check if ppnet is currently ON
    let sock = Path::new(DEFAULT_SOCKET_PATH);
    let mut was_active = false;
    let mut prev_config_path: Option<String> = None;

    if sock.exists() {
        if let Ok(st_resp) = ipc::send_request(sock, &IpcRequest::Status) {
            if let Some(st) = st_resp.status {
                if st.active {
                    was_active = true;
                    if !st.config_path.is_empty() {
                        prev_config_path = Some(st.config_path);
                    }
                    if opts.auto_off {
                        println!("检测到 ppnet 正在拦截网络，按 --auto-off 临时关闭以便下载更新...");
                        let off_resp = ipc::send_request(sock, &IpcRequest::Off)?;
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

    let release = fetch_release_info(&opts.repo, opts.target_version.as_deref(), opts.token.as_deref())
        .map_err(|e| {
            if active_without_auto_off {
                format!(
                    "{}\n提示: 检测到 ppnet 当前处于开启状态，可能拦截了 GitHub 访问。\n请先运行 `ppnet off` 再更新，或直接使用 `sudo ppnet update --auto-off`。",
                    e
                )
            } else {
                e
            }
        })?;

    let remote_ver = normalize_version(&release.tag_name);
    let local_ver = normalize_version(CURRENT_VERSION);

    if !opts.force && remote_ver == local_ver {
        println!("当前已是最新版本 (v{})，无需更新。（如需强制重装请加 --force）", local_ver);
        return Ok(());
    }

    println!(
        "发现目标版本: {} (当前: v{})",
        release.tag_name, local_ver
    );

    let archive_name = format!("ppnet-{}-{}.tar.gz", release.tag_name, target_triple);
    let archive_asset = release
        .assets
        .iter()
        .find(|a| a.name == archive_name)
        .ok_or_else(|| {
            let names: Vec<&str> = release.assets.iter().map(|a| a.name.as_str()).collect();
            format!(
                "Release {} 中未找到适配当前架构的文件 '{}'（现有文件: {}）",
                release.tag_name,
                archive_name,
                if names.is_empty() { "无".to_string() } else { names.join(", ") }
            )
        })?;

    let checksums_asset = release.assets.iter().find(|a| a.name == "checksums.txt");

    // Prepare isolated temporary directory
    let tmp_dir = std::env::temp_dir().join(format!("ppnet-update-{}", std::process::id()));
    if tmp_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_dir);
    }
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("创建临时目录 {} 失败: {}", tmp_dir.display(), e))?;

    let work_res = download_verify_and_install(
        &tmp_dir,
        archive_asset,
        checksums_asset,
        opts.token.as_deref(),
        target_user,
    );

    let _ = fs::remove_dir_all(&tmp_dir);

    work_res?;
    println!("\n更新成功: v{} -> {}", local_ver, release.tag_name);
    Ok(())
}

fn download_verify_and_install(
    tmp_dir: &Path,
    archive_asset: &ReleaseAsset,
    checksums_asset: Option<&ReleaseAsset>,
    token: Option<&str>,
    target_user: &str,
) -> Result<(), String> {
    let archive_path = tmp_dir.join(&archive_asset.name);
    println!("正在下载 {} ...", archive_asset.name);
    download_asset(archive_asset, &archive_path, token)?;

    if let Some(cs_asset) = checksums_asset {
        let cs_path = tmp_dir.join("checksums.txt");
        println!("正在校验 SHA256...");
        download_asset(cs_asset, &cs_path, token)?;
        let cs_content = fs::read_to_string(&cs_path)
            .map_err(|e| format!("读取 checksums.txt 失败: {}", e))?;
        let expected = parse_checksum_for_file(&cs_content, &archive_asset.name).ok_or_else(|| {
            format!("checksums.txt 中未找到 {} 的校验记录", archive_asset.name)
        })?;
        let actual = compute_sha256(&archive_path)?;
        if !actual.eq_ignore_ascii_case(&expected) {
            return Err(format!(
                "SHA256 校验失败！\n  期望: {}\n  实际: {}",
                expected, actual
            ));
        }
        println!("  [OK] SHA256 校验通过");
    } else {
        println!("  [WARN] Release 未附带 checksums.txt，跳过 SHA256 校验");
    }

    let extract_dir = tmp_dir.join("extract");
    fs::create_dir_all(&extract_dir)
        .map_err(|e| format!("创建解压目录失败: {}", e))?;

    let tar_out = Command::new("/usr/bin/tar")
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
            archive_asset.name,
            String::from_utf8_lossy(&tar_out.stderr).trim()
        ));
    }

    let new_bin = find_ppnet_binary(&extract_dir).ok_or_else(|| {
        format!("压缩包 {} 中未找到 ppnet 可执行文件", archive_asset.name)
    })?;
    fs::set_permissions(&new_bin, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("设置新版可执行权限失败: {}", e))?;

    // Clear quarantine xattr if present
    let _ = Command::new("/usr/bin/xattr")
        .args(["-d", "com.apple.quarantine", new_bin.to_str().unwrap_or("")])
        .output();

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

fn find_ppnet_binary(dir: &Path) -> Option<PathBuf> {
    let direct = dir.join("ppnet");
    if direct.is_file() {
        return Some(direct);
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let nested = p.join("ppnet");
                if nested.is_file() {
                    return Some(nested);
                }
            }
        }
    }
    None
}

fn fetch_release_info(
    repo: &str,
    target_version: Option<&str>,
    token: Option<&str>,
) -> Result<ReleaseInfo, String> {
    let api_url = match target_version {
        Some(v) => {
            let tag = if v.starts_with('v') {
                v.to_string()
            } else {
                format!("v{}", v)
            };
            format!("https://api.github.com/repos/{}/releases/tags/{}", repo, tag)
        }
        None => format!("https://api.github.com/repos/{}/releases/latest", repo),
    };

    let mut cmd = Command::new("/usr/bin/curl");
    cmd.args([
        "-fsSL",
        "--connect-timeout",
        "10",
        "--max-time",
        "30",
        "-H",
        "Accept: application/vnd.github+json",
        "-H",
        &format!("User-Agent: ppnet/{}", CURRENT_VERSION),
    ]);
    if let Some(tok) = token {
        cmd.args(["-H", &format!("Authorization: Bearer {}", tok)]);
    }
    cmd.arg(&api_url);

    let out = cmd
        .output()
        .map_err(|e| format!("执行 curl 查询 GitHub Releases 失败: {}", e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "查询 GitHub Release 失败 ({}): {}\n请确认仓库 {} 已发布 Release 且网络可达（私有仓库请设置 GITHUB_TOKEN）。",
            api_url,
            stderr.trim(),
            repo
        ));
    }

    let body = String::from_utf8_lossy(&out.stdout);
    parse_release_json(&body)
}

fn parse_release_json(body: &str) -> Result<ReleaseInfo, String> {
    let val = parse_json(body).map_err(|e| format!("解析 GitHub API 响应 JSON 失败: {}", e))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "GitHub API 响应根节点不是 JSON 对象".to_string())?;
    let tag_name = obj
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "GitHub Release 响应缺少 tag_name 字段".to_string())?
        .to_string();

    let mut assets = Vec::new();
    if let Some(arr) = obj.get("assets").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(m) = item.as_object() {
                let name = m
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let api_url = m
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let browser_download_url = m
                    .get("browser_download_url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if !name.is_empty() && (!browser_download_url.is_empty() || !api_url.is_empty()) {
                    assets.push(ReleaseAsset {
                        name,
                        api_url,
                        browser_download_url,
                    });
                }
            }
        }
    }

    Ok(ReleaseInfo { tag_name, assets })
}

fn download_asset(
    asset: &ReleaseAsset,
    dest: &Path,
    token: Option<&str>,
) -> Result<(), String> {
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.args([
        "-fSL",
        "--connect-timeout",
        "15",
        "--max-time",
        "180",
        "-H",
        &format!("User-Agent: ppnet/{}", CURRENT_VERSION),
    ]);

    let download_url = if let Some(tok) = token {
        cmd.args([
            "-H",
            "Accept: application/octet-stream",
            "-H",
            &format!("Authorization: Bearer {}", tok),
        ]);
        if !asset.api_url.is_empty() {
            &asset.api_url
        } else {
            &asset.browser_download_url
        }
    } else {
        &asset.browser_download_url
    };

    cmd.args(["-o", dest.to_str().unwrap_or(""), download_url]);

    let out = cmd
        .output()
        .map_err(|e| format!("执行 curl 下载 {} 失败: {}", asset.name, e))?;
    if !out.status.success() {
        return Err(format!(
            "下载 {} 失败: {}",
            asset.name,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn compute_sha256(path: &Path) -> Result<String, String> {
    let out = Command::new("/usr/bin/shasum")
        .args(["-a", "256", path.to_str().unwrap_or("")])
        .output()
        .map_err(|e| format!("执行 shasum 失败: {}", e))?;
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
        .ok_or_else(|| "无法解析 shasum 输出".to_string())
}

fn parse_checksum_for_file(content: &str, filename: &str) -> Option<String> {
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?;
        let clean_name = name.trim_start_matches('*').trim_start_matches("./");
        if clean_name == filename {
            return Some(hash.to_string());
        }
    }
    None
}

fn normalize_version(v: &str) -> &str {
    v.trim().trim_start_matches('v').trim_start_matches('V')
}

fn current_target_triple() -> Result<&'static str, String> {
    match std::env::consts::ARCH {
        "aarch64" => Ok("aarch64-apple-darwin"),
        "x86_64" => Ok("x86_64-apple-darwin"),
        other => Err(format!("不支持的 macOS 架构: {}", other)),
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
    Err("请使用 `sudo ppnet update` 或通过 `--user <用户名>` 指定目标用户".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_release_json_and_checksum() {
        let sample = r#"{
          "tag_name": "v0.2.0",
          "assets": [
            {
              "name": "ppnet-v0.2.0-aarch64-apple-darwin.tar.gz",
              "url": "https://api.github.com/repos/xiaomeipp/ppnet/releases/assets/101",
              "browser_download_url": "https://github.com/xiaomeipp/ppnet/releases/download/v0.2.0/ppnet-v0.2.0-aarch64-apple-darwin.tar.gz"
            },
            {
              "name": "checksums.txt",
              "url": "https://api.github.com/repos/xiaomeipp/ppnet/releases/assets/102",
              "browser_download_url": "https://github.com/xiaomeipp/ppnet/releases/download/v0.2.0/checksums.txt"
            }
          ]
        }"#;
        let info = parse_release_json(sample).unwrap();
        assert_eq!(info.tag_name, "v0.2.0");
        assert_eq!(info.assets.len(), 2);
        assert_eq!(normalize_version(&info.tag_name), "0.2.0");

        let cs = "abcdef0123456789  ppnet-v0.2.0-aarch64-apple-darwin.tar.gz\n11112222  ppnet-v0.2.0-x86_64-apple-darwin.tar.gz\n";
        assert_eq!(
            parse_checksum_for_file(cs, "ppnet-v0.2.0-aarch64-apple-darwin.tar.gz").as_deref(),
            Some("abcdef0123456789")
        );
        assert!(parse_checksum_for_file(cs, "missing.tar.gz").is_none());
    }
}
