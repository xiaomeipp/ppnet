use crate::config::Config;
use crate::dns_server::{DnsRuntimeConfig, DnsServer, OnAllowedIps};
use crate::dns_wire::resolve_domain_direct;
use crate::ipc::{DaemonStatus, IpcRequest, IpcResponse};
use crate::platform;
use crate::state::{current_unix_secs, AuthLockState, DnsBackup, PersistedState};
use std::collections::HashSet;
#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::fs;
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::io::ErrorKind;
use std::net::IpAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[cfg(unix)]
const SIGINT: i32 = 2;
#[cfg(unix)]
const SIGTERM: i32 = 15;

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_shutdown_signal(_sig: i32) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
unsafe extern "C" {
    fn geteuid() -> u32;
    fn chown(path: *const std::ffi::c_char, owner: u32, group: u32) -> i32;
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
}

#[cfg(unix)]
pub fn current_euid() -> u32 {
    unsafe { geteuid() }
}

#[cfg(unix)]
pub fn chown_path(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
    let cpath = CString::new(path.to_string_lossy().as_bytes())
        .map_err(|_| format!("路径包含非法空字节: {}", path.display()))?;
    let rc = unsafe { chown(cpath.as_ptr(), uid, gid) };
    if rc != 0 {
        return Err(format!(
            "修改 {} 所有权 ({}:{}) 失败: {}",
            path.display(),
            uid,
            gid,
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[allow(dead_code)]
pub struct DaemonOptions {
    pub socket_path: PathBuf,
    pub state_path: PathBuf,
    pub default_config_path: Option<PathBuf>,
    pub owner_uid: Option<u32>,
    pub owner_gid: Option<u32>,
    pub as_service: bool,
    pub log_path: Option<PathBuf>,
}

struct ActiveSession {
    config_path: PathBuf,
    config: Config,
    upstreams: Vec<IpAddr>,
    dns_backups: Vec<DnsBackup>,
    pf_token: Option<String>,
    dns_server: DnsServer,
    allowed_ips: Arc<Mutex<HashSet<IpAddr>>>,
    refresh_stop: Arc<AtomicBool>,
    refresh_handle: Option<JoinHandle<()>>,
}

impl ActiveSession {
    fn stop_refresh_thread(&mut self) {
        self.refresh_stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.refresh_handle.take() {
            let _ = h.join();
        }
    }
}

struct DaemonController {
    opts: DaemonOptions,
    started_at: Instant,
    session: Option<ActiveSession>,
    auth_lock_path: PathBuf,
    auth_lock: AuthLockState,
}

impl DaemonController {
    fn new(opts: DaemonOptions) -> Self {
        let auth_lock_path = opts.state_path.with_file_name("auth_lock.json");
        let auth_lock = AuthLockState::load(&auth_lock_path);
        Self {
            opts,
            started_at: Instant::now(),
            session: None,
            auth_lock_path,
            auth_lock,
        }
    }

    fn recover_stale_state_on_startup(&mut self) {
        match PersistedState::load(&self.opts.state_path) {
            Ok(Some(st)) if st.active => {
                eprintln!(
                    "[ppnet] 检测到上次异常退出遗留的活跃状态 (persist_on_boot={}, config={})",
                    st.persist_on_boot, st.config_path
                );
                // Always restore original DNS & clear stale firewall rules first so state is clean
                if !st.dns_backups.is_empty() {
                    let warnings = platform::net::restore_all_dns(&st.dns_backups);
                    for w in warnings {
                        eprintln!("[ppnet] WARN {}", w);
                    }
                }
                let _ = platform::fw::flush();
                if let Some(tok) = &st.pf_token {
                    let _ = platform::fw::release_token(tok);
                }
                platform::net::flush_dns_cache();
                let _ = PersistedState::clear(&self.opts.state_path);

                if st.persist_on_boot && !st.config_path.is_empty() {
                    let path = PathBuf::from(&st.config_path);
                    if path.exists() {
                        eprintln!("[ppnet] persist_on_boot=true，正在自动恢复开启白名单...");
                        let resp = self.handle_on(Some(st.config_path), false);
                        if !resp.ok {
                            eprintln!("[ppnet] WARN 开机自动恢复失败: {}", resp.message);
                        }
                    }
                } else {
                    eprintln!("[ppnet] 已自动恢复正常网络配置。");
                }
            }
            Ok(_) => {}
            Err(e) => {
                eprintln!("[ppnet] WARN 读取历史状态文件失败: {}", e);
            }
        }
    }

    fn resolve_config_path(&self, requested: Option<String>) -> Result<PathBuf, String> {
        if let Some(p) = requested {
            if !p.trim().is_empty() {
                return Ok(PathBuf::from(p));
            }
        }
        if let Some(ref s) = self.session {
            return Ok(s.config_path.clone());
        }
        if let Some(ref def) = self.opts.default_config_path {
            return Ok(def.clone());
        }
        Err("未指定配置文件路径，请通过 `ppnet on --config <path>` 指定".to_string())
    }

    fn handle_request(&mut self, req: IpcRequest) -> IpcResponse {
        match req {
            IpcRequest::Ping => IpcResponse::ok("pong", None),
            IpcRequest::Status => IpcResponse::ok("ok", Some(self.build_status())),
            IpcRequest::On {
                config_path,
                allow_empty,
            } => self.handle_on(config_path, allow_empty),
            IpcRequest::Off { password } => self.handle_off(password.as_deref(), false),
            IpcRequest::Reload {
                config_path,
                allow_empty,
            } => self.handle_reload(config_path, allow_empty),
            IpcRequest::TempAllow {
                initiator,
                domains,
                ttl_secs,
            } => self.handle_temp_allow(initiator, domains, ttl_secs),
            IpcRequest::VerifyPassword { password } => {
                self.handle_verify_password(password.as_deref())
            }
        }
    }

    fn verify_daemon_password(&mut self, password: Option<&str>) -> Result<(), String> {
        let now = current_unix_secs();
        let res = self
            .auth_lock
            .verify_at(password, crate::ipc::OFF_PASSWORD, now);
        self.auth_lock.save(&self.auth_lock_path);
        res
    }

    fn handle_verify_password(&mut self, password: Option<&str>) -> IpcResponse {
        let now = current_unix_secs();
        match password {
            None => match self.auth_lock.check_locked_at(now) {
                Ok(()) => {
                    self.auth_lock.save(&self.auth_lock_path);
                    IpcResponse::ok("unlocked", None)
                }
                Err(msg) => IpcResponse::err(msg),
            },
            Some(pwd) => match self.verify_daemon_password(Some(pwd)) {
                Ok(()) => IpcResponse::ok("ok", None),
                Err(msg) => IpcResponse::err(msg),
            },
        }
    }

    fn handle_on(&mut self, config_path: Option<String>, allow_empty: bool) -> IpcResponse {
        if self.session.is_some() {
            // Already active -> seamlessly hot-reload without corrupting saved original DNS!
            let mut resp = self.handle_reload(config_path, allow_empty);
            if resp.ok {
                resp.message = format!("ppnet 已处于开启状态，已重新加载配置（{}）", resp.message);
            }
            return resp;
        }

        let cfg_path = match self.resolve_config_path(config_path) {
            Ok(p) => p,
            Err(e) => return IpcResponse::err(e),
        };
        let cfg = match Config::load(&cfg_path) {
            Ok(c) => c,
            Err(e) => return IpcResponse::err(e),
        };
        if cfg.is_effective_empty() && !allow_empty {
            return IpcResponse::err(format!(
                "配置文件 {} 的白名单为空！为防止彻底断网已阻止开启（如确认需要彻底断网，请加 --allow-empty）",
                cfg_path.display()
            ));
        }

        // 1. Detect upstream DNS BEFORE touching system DNS settings
        let upstreams = platform::net::detect_upstream_dns(&cfg.settings.fallback_dns);
        if upstreams.is_empty() {
            return IpcResponse::err("未检测到任何可用的上游 DNS 服务器，请在 config.yml 中配置 fallback_dns");
        }

        // 2. Snapshot current system DNS
        let dns_backups = match platform::net::snapshot_all_dns() {
            Ok(b) => b,
            Err(e) => return IpcResponse::err(e),
        };

        // 3. Pre-resolve static whitelist domains directly against upstream DNS
        let static_domains = cfg.static_domains();
        let pre_resolved = pre_resolve_domains(&static_domains, &upstreams);

        let allowed_ips_set: Arc<Mutex<HashSet<IpAddr>>> = Arc::new(Mutex::new(HashSet::new()));
        {
            if let Ok(mut guard) = allowed_ips_set.lock() {
                for &ip in &pre_resolved {
                    guard.insert(ip);
                }
            }
        }

        // 4. Start local DNS proxy (UDP + TCP)
        let allowed_ips_cb = Arc::clone(&allowed_ips_set);
        let on_allowed_ips: OnAllowedIps = Arc::new(move |domain: &str, ips: &[IpAddr]| {
            let mut newly_added = Vec::new();
            if let Ok(mut guard) = allowed_ips_cb.lock() {
                for &ip in ips {
                    if guard.insert(ip) {
                        newly_added.push(ip);
                    }
                }
            }
            if !newly_added.is_empty() {
                if let Err(e) = platform::fw::add_allowed_ips(&newly_added) {
                    eprintln!(
                        "[ppnet] WARN 动态放行 {} IP {:?} 到防火墙失败: {}",
                        domain, newly_added, e
                    );
                } else {
                    eprintln!(
                        "[ppnet] ALLOW dns {} -> +{:?}",
                        domain, newly_added
                    );
                }
            }
        });

        let runtime_cfg = DnsRuntimeConfig {
            matcher: cfg.build_matcher(),
            upstreams: upstreams.clone(),
            block_rcode: cfg.settings.dns_block_rcode,
        };

        let mut dns_server = match DnsServer::start(
            cfg.settings.dns_listen,
            runtime_cfg,
            Arc::clone(&on_allowed_ips),
        ) {
            Ok(s) => s,
            Err(e) => return IpcResponse::err(e),
        };

        // 5. Ensure firewall is ready, enable it, and load rules + tables
        if let Err(e) = platform::fw::ensure_ready() {
            dns_server.stop();
            return IpcResponse::err(e);
        }

        let pf_token = match platform::fw::enable() {
            Ok(t) => t,
            Err(e) => {
                dns_server.stop();
                return IpcResponse::err(e);
            }
        };

        let rollback_fw_and_dns = |dns_srv: &mut DnsServer, tok: &Option<String>, state_path: &Path| {
            let _ = platform::fw::flush();
            if let Some(t) = tok {
                let _ = platform::fw::release_token(t);
            }
            dns_srv.stop();
            let _ = PersistedState::clear(state_path);
        };

        let mut allowed_entries = cfg.static_ips_and_cidrs();
        for ip in &pre_resolved {
            allowed_entries.push(ip.to_string());
        }
        if let Err(e) = platform::fw::apply_rules(&cfg.settings, &upstreams, &allowed_entries) {
            rollback_fw_and_dns(&mut dns_server, &pf_token, &self.opts.state_path);
            return IpcResponse::err(e);
        }

        // 6. Persist recovery state BEFORE modifying system DNS
        let persisted = PersistedState {
            active: true,
            config_path: cfg_path.to_string_lossy().to_string(),
            pf_token: pf_token.clone(),
            persist_on_boot: cfg.settings.persist_on_boot,
            dns_backups: dns_backups.clone(),
        };
        if let Err(e) = persisted.save(&self.opts.state_path) {
            rollback_fw_and_dns(&mut dns_server, &pf_token, &self.opts.state_path);
            return IpcResponse::err(e);
        }

        // 7. Switch active network services' DNS to local DNS proxy IP
        let local_dns_ip = cfg.settings.dns_listen.ip().to_string();
        if let Err(e) = platform::net::switch_all_dns_to_local(&dns_backups, &local_dns_ip) {
            rollback_fw_and_dns(&mut dns_server, &pf_token, &self.opts.state_path);
            return IpcResponse::err(e);
        }

        // 8. Optionally flush existing connection states and flush system DNS cache
        if cfg.settings.kill_existing_connections {
            if let Err(e) = platform::fw::flush_states() {
                eprintln!("[ppnet] WARN 清理旧连接状态失败: {}", e);
            }
        }
        platform::net::flush_dns_cache();

        // 9. Spawn periodic refresh thread for static domains
        let refresh_stop = Arc::new(AtomicBool::new(false));
        let refresh_handle = spawn_refresh_thread(
            cfg.settings.refresh_interval_secs,
            static_domains,
            upstreams.clone(),
            Arc::clone(&allowed_ips_set),
            Arc::clone(&refresh_stop),
        );

        let (d_cnt, w_cnt, ip_cnt) = cfg.rule_counts();
        let pre_cnt = pre_resolved.len();
        let svc_cnt = dns_backups.len();

        self.session = Some(ActiveSession {
            config_path: cfg_path.clone(),
            config: cfg,
            upstreams,
            dns_backups,
            pf_token,
            dns_server,
            allowed_ips: allowed_ips_set,
            refresh_stop,
            refresh_handle,
        });

        eprintln!(
            "[ppnet] ON: config={} rules=(domain:{}, wildcard:{}, ip/cidr:{}) pre_resolved_ips={} services={}",
            cfg_path.display(),
            d_cnt,
            w_cnt,
            ip_cnt,
            pre_cnt,
            svc_cnt
        );

        IpcResponse::ok(
            format!(
                "ppnet 白名单拦截已开启（域名 {} 条，通配符 {} 条，IP/CIDR {} 条，预解析 IP {} 个，已接管 {} 个网络服务）",
                d_cnt, w_cnt, ip_cnt, pre_cnt, svc_cnt
            ),
            Some(self.build_status()),
        )
    }

    fn handle_reload(&mut self, config_path: Option<String>, allow_empty: bool) -> IpcResponse {
        if self.session.is_none() {
            return IpcResponse::err("ppnet 当前未开启，请先运行 `ppnet on`");
        }

        let cfg_path = match self.resolve_config_path(config_path) {
            Ok(p) => p,
            Err(e) => return IpcResponse::err(e),
        };
        let cfg = match Config::load(&cfg_path) {
            Ok(c) => c,
            Err(e) => return IpcResponse::err(e),
        };
        if cfg.is_effective_empty() && !allow_empty {
            return IpcResponse::err(format!(
                "配置文件 {} 的白名单为空，拒绝重载（如需空表请加 --allow-empty）",
                cfg_path.display()
            ));
        }

        // If listen address changed, do a clean full off + on cycle
        let listen_changed = self
            .session
            .as_ref()
            .map(|s| s.dns_server.listen_addr() != cfg.settings.dns_listen)
            .unwrap_or(false);
        if listen_changed {
            let _ = self.handle_off(None, true);
            return self.handle_on(Some(cfg_path.to_string_lossy().to_string()), allow_empty);
        }

        let session = self.session.as_mut().unwrap();
        session.stop_refresh_thread();

        // Merge original detected upstreams (non-loopback) with new fallback_dns
        let mut new_upstreams = Vec::new();
        let mut seen = HashSet::new();
        for &ip in &session.upstreams {
            if !ip.is_loopback() && seen.insert(ip) {
                new_upstreams.push(ip);
            }
        }
        for &fb in &cfg.settings.fallback_dns {
            if !fb.is_loopback() && seen.insert(fb) {
                new_upstreams.push(fb);
            }
        }

        let static_domains = cfg.static_domains();
        let pre_resolved = pre_resolve_domains(&static_domains, &new_upstreams);

        let mut allowed_entries = cfg.static_ips_and_cidrs();
        for ip in &pre_resolved {
            allowed_entries.push(ip.to_string());
        }
        if let Err(e) = platform::fw::apply_rules(&cfg.settings, &new_upstreams, &allowed_entries) {
            return IpcResponse::err(format!("重载防火墙规则失败: {}", e));
        }

        if let Ok(mut guard) = session.allowed_ips.lock() {
            guard.clear();
            for &ip in &pre_resolved {
                guard.insert(ip);
            }
        }

        session.dns_server.update_runtime(DnsRuntimeConfig {
            matcher: cfg.build_matcher(),
            upstreams: new_upstreams.clone(),
            block_rcode: cfg.settings.dns_block_rcode,
        });

        let refresh_stop = Arc::new(AtomicBool::new(false));
        let refresh_handle = spawn_refresh_thread(
            cfg.settings.refresh_interval_secs,
            static_domains,
            new_upstreams.clone(),
            Arc::clone(&session.allowed_ips),
            Arc::clone(&refresh_stop),
        );

        let (d_cnt, w_cnt, ip_cnt) = cfg.rule_counts();
        session.config_path = cfg_path.clone();
        session.config = cfg;
        session.upstreams = new_upstreams;
        session.refresh_stop = refresh_stop;
        session.refresh_handle = refresh_handle;

        // Update persisted metadata
        let persisted = PersistedState {
            active: true,
            config_path: session.config_path.to_string_lossy().to_string(),
            pf_token: session.pf_token.clone(),
            persist_on_boot: session.config.settings.persist_on_boot,
            dns_backups: session.dns_backups.clone(),
        };
        let _ = persisted.save(&self.opts.state_path);

        if session.config.settings.kill_existing_connections {
            let _ = platform::fw::flush_states();
        }
        platform::net::flush_dns_cache();

        eprintln!(
            "[ppnet] RELOAD: config={} rules=(domain:{}, wildcard:{}, ip/cidr:{})",
            cfg_path.display(),
            d_cnt,
            w_cnt,
            ip_cnt
        );

        IpcResponse::ok(
            format!(
                "已热重载白名单（域名 {} 条，通配符 {} 条，IP/CIDR {} 条）",
                d_cnt, w_cnt, ip_cnt
            ),
            Some(self.build_status()),
        )
    }

    fn handle_off(&mut self, password: Option<&str>, bypass_auth: bool) -> IpcResponse {
        if !bypass_auth {
            if let Err(msg) = self.verify_daemon_password(password) {
                return IpcResponse::err(msg);
            }
        }
        let mut session = match self.session.take() {
            Some(s) => s,
            None => {
                // Defensive cleanup in case stale state exists
                let _ = platform::fw::flush();
                let _ = PersistedState::clear(&self.opts.state_path);
                return IpcResponse::ok("ppnet 当前已是关闭状态，网络正常", Some(self.build_status()));
            }
        };

        session.stop_refresh_thread();

        let mut warnings = platform::net::restore_all_dns(&session.dns_backups);

        if let Err(e) = platform::fw::flush() {
            warnings.push(format!("清理防火墙规则失败: {}", e));
        }
        if let Some(ref token) = session.pf_token {
            if let Err(e) = platform::fw::release_token(token) {
                warnings.push(format!("释放防火墙 token 失败: {}", e));
            }
        }

        session.dns_server.stop();
        platform::net::flush_dns_cache();

        if let Err(e) = PersistedState::clear(&self.opts.state_path) {
            warnings.push(e);
        }

        eprintln!("[ppnet] OFF: restored {} services", session.dns_backups.len());

        let msg = if warnings.is_empty() {
            format!(
                "ppnet 已关闭，已恢复 {} 个网络服务的原始 DNS 并清空防火墙规则",
                session.dns_backups.len()
            )
        } else {
            format!(
                "ppnet 已关闭，但有警告: {}",
                warnings.join("; ")
            )
        };
        IpcResponse::ok(msg, Some(self.build_status()))
    }

    fn handle_temp_allow(
        &mut self,
        initiator_raw: String,
        domains_raw: Vec<String>,
        ttl_secs: Option<u64>,
    ) -> IpcResponse {
        let session = match self.session.as_ref() {
            Some(s) => s,
            None => return IpcResponse::ok("ppnet 未开启，无需临时放行", None),
        };

        let initiator = normalize_temp_hostname(&initiator_raw);
        if !is_valid_temp_hostname(&initiator) {
            return IpcResponse::err(format!("非法来源域名 '{}'", initiator_raw));
        }

        if !session.dns_server.is_static_allowed(&initiator) {
            return IpcResponse::err(format!(
                "来源域名 {} 不在白名单中，拒绝临时放行",
                initiator
            ));
        }

        let ttl_val = ttl_secs.unwrap_or(600).clamp(30, 3600);
        let ttl = Duration::from_secs(ttl_val);
        let mut newly_added = Vec::new();
        let mut accepted = 0usize;

        for raw in domains_raw.into_iter().take(128) {
            let dom = normalize_temp_hostname(&raw);
            if !is_valid_temp_hostname(&dom) {
                continue;
            }
            if session.dns_server.is_static_allowed(&dom) {
                continue;
            }
            accepted += 1;
            if session
                .dns_server
                .add_temp_allowed(dom.clone(), initiator.clone(), ttl)
            {
                newly_added.push(dom);
            }
        }

        if !newly_added.is_empty() {
            eprintln!(
                "[ppnet] TEMP_ALLOW via {} -> {:?} (ttl={}s)",
                initiator, newly_added, ttl_val
            );
            let domains_to_resolve = newly_added.clone();
            let upstreams = session.upstreams.clone();
            let allowed_ips = Arc::clone(&session.allowed_ips);
            let _ = thread::spawn(move || {
                let mut to_add = Vec::new();
                for dom in &domains_to_resolve {
                    let ips = resolve_domain_direct(dom, &upstreams);
                    if !ips.is_empty() {
                        if let Ok(mut guard) = allowed_ips.lock() {
                            for ip in ips {
                                if guard.insert(ip) {
                                    to_add.push(ip);
                                }
                            }
                        }
                    }
                }
                if !to_add.is_empty() {
                    let _ = platform::fw::add_allowed_ips(&to_add);
                }
            });
        }

        IpcResponse::ok(
            format!(
                "accepted={} newly_added={} initiator={}",
                accepted,
                newly_added.len(),
                initiator
            ),
            None,
        )
    }

    fn build_status(&self) -> DaemonStatus {
        let pid = std::process::id();
        let uptime_secs = self.started_at.elapsed().as_secs();

        if let Some(ref s) = self.session {
            let (d, w, i) = s.config.rule_counts();
            let allowed_ips_count = s.allowed_ips.lock().map(|g| g.len()).unwrap_or(0);
            let stats = s.dns_server.stats_snapshot();
            let (temp_allowed_count, temp_allowed) = s.dns_server.temp_allow_snapshot(20);
            DaemonStatus {
                active: true,
                pid,
                uptime_secs,
                config_path: s.config_path.to_string_lossy().to_string(),
                rules_domains: d,
                rules_wildcards: w,
                rules_ips: i,
                allowed_ips_count,
                allow_lan: s.config.settings.allow_lan,
                block_policy: s.config.settings.block_policy.as_str().to_string(),
                dns_listen: s.config.settings.dns_listen.to_string(),
                upstreams: s.upstreams.iter().map(|ip| ip.to_string()).collect(),
                services: s.dns_backups.iter().map(|b| b.service.clone()).collect(),
                dns_total: stats.total,
                dns_allowed: stats.allowed,
                dns_blocked: stats.blocked,
                recent_blocked: stats
                    .recent_blocked
                    .into_iter()
                    .rev()
                    .take(15)
                    .map(|(_, dom)| dom)
                    .collect(),
                recent_allowed: stats
                    .recent_allowed
                    .into_iter()
                    .rev()
                    .take(10)
                    .map(|(_, dom)| dom)
                    .collect(),
                temp_allowed_count,
                temp_allowed,
            }
        } else {
            DaemonStatus {
                active: false,
                pid,
                uptime_secs,
                config_path: self
                    .opts
                    .default_config_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default(),
                ..DaemonStatus::default()
            }
        }
    }

    fn shutdown(&mut self) {
        if let Some(ref s) = self.session {
            if !s.config.settings.persist_on_boot {
                eprintln!("[ppnet] 收到停止信号，正在自动关闭拦截并恢复网络...");
                let _ = self.handle_off(None, true);
            } else {
                eprintln!("[ppnet] 收到停止信号，persist_on_boot=true，停止本地监听...");
                if let Some(mut sess) = self.session.take() {
                    sess.stop_refresh_thread();
                    sess.dns_server.stop();
                }
            }
        }
    }
}

#[cfg(unix)]
pub fn run_daemon(opts: DaemonOptions) -> Result<(), String> {
    if current_euid() != 0 {
        return Err("ppnet daemon 必须以 root 权限运行（通常由系统服务启动）".to_string());
    }

    unsafe {
        signal(SIGINT, handle_shutdown_signal);
        signal(SIGTERM, handle_shutdown_signal);
    }

    if let Some(parent) = opts.socket_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("创建 socket 目录 {} 失败: {}", parent.display(), e))?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o755));
    }
    if opts.socket_path.exists() {
        let _ = fs::remove_file(&opts.socket_path);
    }

    let listener = UnixListener::bind(&opts.socket_path)
        .map_err(|e| format!("绑定 Unix socket {} 失败: {}", opts.socket_path.display(), e))?;

    if let (Some(uid), Some(gid)) = (opts.owner_uid, opts.owner_gid) {
        chown_path(&opts.socket_path, uid, gid)?;
        fs::set_permissions(&opts.socket_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("设置 socket 权限失败: {}", e))?;
    } else {
        fs::set_permissions(&opts.socket_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("设置 socket 权限失败: {}", e))?;
    }

    listener
        .set_nonblocking(true)
        .map_err(|e| format!("设置 UnixListener 非阻塞失败: {}", e))?;

    let socket_path_cleanup = opts.socket_path.clone();
    let mut controller = DaemonController::new(opts);
    controller.recover_stale_state_on_startup();

    eprintln!(
        "[ppnet] 常驻守护进程已启动 (pid={}, socket={})",
        std::process::id(),
        socket_path_cleanup.display()
    );

    while !SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                handle_ipc_client(stream, &mut controller);
            }
            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(80));
            }
            Err(e) => {
                eprintln!("[ppnet] WARN accept socket 错误: {}", e);
                thread::sleep(Duration::from_millis(200));
            }
        }
    }

    controller.shutdown();
    let _ = fs::remove_file(&socket_path_cleanup);
    eprintln!("[ppnet] 守护进程已退出。");
    Ok(())
}

#[cfg(unix)]
fn handle_ipc_client(mut stream: UnixStream, controller: &mut DaemonController) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut line = String::new();
    let read_res = {
        let mut reader = BufReader::new(&stream);
        reader.read_line(&mut line)
    };

    let response = match read_res {
        Ok(0) => return,
        Ok(_) => match IpcRequest::from_json(line.trim()) {
            Ok(req) => controller.handle_request(req),
            Err(e) => IpcResponse::err(e),
        },
        Err(e) => IpcResponse::err(format!("读取 IPC 请求失败: {}", e)),
    };

    let payload = response.to_json_line();
    let _ = stream.write_all(payload.as_bytes());
    let _ = stream.flush();
}

#[cfg(windows)]
mod win_daemon {
    use super::*;
    use std::ffi::OsStr;
    use std::fs::{File, OpenOptions};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{FromRawHandle, IntoRawHandle};
    use std::ptr::null_mut;
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        FlushFileBuffers, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
        SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
        SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };

    const SDDL_REVISION_1: u32 = 1;

    static SERVICE_OPTS: OnceLock<Mutex<Option<DaemonOptions>>> = OnceLock::new();
    static SERVICE_PIPE_NAME: OnceLock<PathBuf> = OnceLock::new();
    static SERVICE_STATUS_HANDLE_CELL: OnceLock<Mutex<usize>> = OnceLock::new();

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn redirect_stderr_to_log(log_path: &Path) {
        if let Some(parent) = log_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(file) = OpenOptions::new().create(true).append(true).open(log_path) {
            let raw = file.into_raw_handle();
            unsafe {
                let _ = SetStdHandle(STD_ERROR_HANDLE, raw as HANDLE);
            }
        }
    }

    fn report_service_status(state: u32, controls_accepted: u32) {
        let Some(lock) = SERVICE_STATUS_HANDLE_CELL.get() else {
            return;
        };
        let Ok(guard) = lock.lock() else {
            return;
        };
        let handle = *guard as SERVICE_STATUS_HANDLE;
        if handle.is_null() {
            return;
        }
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls_accepted,
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 3000,
        };
        unsafe {
            let _ = SetServiceStatus(handle, &status);
        }
    }

    unsafe extern "system" fn service_ctrl_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut std::ffi::c_void,
        _context: *mut std::ffi::c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                report_service_status(SERVICE_STOP_PENDING, 0);
                SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
                if let Some(pipe_path) = SERVICE_PIPE_NAME.get() {
                    let _ = OpenOptions::new().read(true).write(true).open(pipe_path);
                }
                0
            }
            SERVICE_CONTROL_INTERROGATE => 0,
            _ => 0,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let svc_name = to_wide_null(crate::win_install::SERVICE_NAME);
        let handle = unsafe {
            RegisterServiceCtrlHandlerExW(
                svc_name.as_ptr(),
                Some(service_ctrl_handler),
                null_mut(),
            )
        };
        if !handle.is_null() {
            let cell = SERVICE_STATUS_HANDLE_CELL.get_or_init(|| Mutex::new(0));
            if let Ok(mut g) = cell.lock() {
                *g = handle as usize;
            }
        }
        report_service_status(SERVICE_START_PENDING, 0);

        let opts = SERVICE_OPTS
            .get()
            .and_then(|m| m.lock().ok())
            .and_then(|mut g| g.take());

        if let Some(opts) = opts {
            report_service_status(
                SERVICE_RUNNING,
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
            );
            let _ = run_pipe_loop(opts);
        }

        report_service_status(SERVICE_STOPPED, 0);
    }

    pub fn run_daemon(opts: DaemonOptions) -> Result<(), String> {
        if !crate::win_install::is_admin() {
            return Err("ppnet daemon 必须以管理员或 SYSTEM 权限运行".to_string());
        }
        if let Some(ref log_path) = opts.log_path {
            redirect_stderr_to_log(log_path);
        }
        let _ = SERVICE_PIPE_NAME.set(opts.socket_path.clone());

        if opts.as_service {
            let cell = SERVICE_OPTS.get_or_init(|| Mutex::new(None));
            if let Ok(mut g) = cell.lock() {
                *g = Some(opts);
            }
            let mut svc_name = to_wide_null(crate::win_install::SERVICE_NAME);
            let table = [
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: svc_name.as_mut_ptr(),
                    lpServiceProc: Some(service_main),
                },
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: null_mut(),
                    lpServiceProc: None,
                },
            ];
            let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
            if ok == 0 {
                return Err(format!(
                    "StartServiceCtrlDispatcherW 失败 (错误码 {})",
                    unsafe { GetLastError() }
                ));
            }
            Ok(())
        } else {
            run_pipe_loop(opts)
        }
    }

    fn create_pipe_instance(pipe_name_w: &[u16]) -> Result<HANDLE, String> {
        // SYSTEM: full, Administrators: full, Authenticated Users: read/write
        let sddl = to_wide_null("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)");
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(format!(
                "构造 Named Pipe 安全描述符失败 (错误码 {})",
                unsafe { GetLastError() }
            ));
        }

        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };

        let handle = unsafe {
            CreateNamedPipeW(
                pipe_name_w.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                &mut sa,
            )
        };
        unsafe {
            LocalFree(sd);
        }

        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(format!(
                "创建 Named Pipe 失败 (错误码 {})",
                unsafe { GetLastError() }
            ));
        }
        Ok(handle)
    }

    fn run_pipe_loop(opts: DaemonOptions) -> Result<(), String> {
        let pipe_name = opts.socket_path.to_string_lossy().to_string();
        let pipe_name_w = to_wide_null(&pipe_name);
        let mut controller = DaemonController::new(opts);
        controller.recover_stale_state_on_startup();

        eprintln!(
            "[ppnet] Windows 常驻守护进程已启动 (pid={}, pipe={})",
            std::process::id(),
            pipe_name
        );

        while !SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
            let handle = match create_pipe_instance(&pipe_name_w) {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("[ppnet] WARN {}", e);
                    thread::sleep(Duration::from_millis(300));
                    continue;
                }
            };

            let connected = unsafe { ConnectNamedPipe(handle, null_mut()) };
            let ok = connected != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
            if !ok || SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
                unsafe {
                    let _ = DisconnectNamedPipe(handle);
                    CloseHandle(handle);
                }
                continue;
            }

            let mut file = unsafe { File::from_raw_handle(handle as *mut _) };
            let mut line = String::new();
            let read_res = {
                let mut reader = BufReader::new(&file);
                reader.read_line(&mut line)
            };

            match read_res {
                Ok(0) => {}
                Ok(_) => {
                    let response = match IpcRequest::from_json(line.trim()) {
                        Ok(req) => controller.handle_request(req),
                        Err(e) => IpcResponse::err(e),
                    };
                    let payload = response.to_json_line();
                    let _ = file.write_all(payload.as_bytes());
                    let _ = file.flush();
                }
                Err(e) => {
                    let response = IpcResponse::err(format!("读取 IPC 请求失败: {}", e));
                    let _ = file.write_all(response.to_json_line().as_bytes());
                    let _ = file.flush();
                }
            }

            let raw = file.into_raw_handle() as HANDLE;
            unsafe {
                let _ = FlushFileBuffers(raw);
                let _ = DisconnectNamedPipe(raw);
                CloseHandle(raw);
            }
        }

        controller.shutdown();
        eprintln!("[ppnet] Windows 守护进程已退出。");
        Ok(())
    }
}

#[cfg(windows)]
pub fn run_daemon(opts: DaemonOptions) -> Result<(), String> {
    win_daemon::run_daemon(opts)
}

fn pre_resolve_domains(domains: &[String], upstreams: &[IpAddr]) -> Vec<IpAddr> {
    if domains.is_empty() || upstreams.is_empty() {
        return Vec::new();
    }

    // Parallel bounded resolution (up to 8 threads) so startup stays snappy
    let queue = Arc::new(Mutex::new(domains.to_vec()));
    let results = Arc::new(Mutex::new(HashSet::new()));
    let worker_count = domains.len().min(8);
    let mut handles = Vec::with_capacity(worker_count);

    for _ in 0..worker_count {
        let q = Arc::clone(&queue);
        let res = Arc::clone(&results);
        let ups = upstreams.to_vec();
        handles.push(thread::spawn(move || loop {
            let next = q.lock().ok().and_then(|mut g| g.pop());
            let Some(domain) = next else {
                break;
            };
            let ips = resolve_domain_direct(&domain, &ups);
            if !ips.is_empty() {
                if let Ok(mut guard) = res.lock() {
                    for ip in ips {
                        guard.insert(ip);
                    }
                }
            }
        }));
    }

    for h in handles {
        let _ = h.join();
    }

    results
        .lock()
        .map(|g| g.iter().copied().collect())
        .unwrap_or_default()
}

fn spawn_refresh_thread(
    interval_secs: u64,
    domains: Vec<String>,
    upstreams: Vec<IpAddr>,
    allowed_ips: Arc<Mutex<HashSet<IpAddr>>>,
    stop: Arc<AtomicBool>,
) -> Option<JoinHandle<()>> {
    if interval_secs == 0 || domains.is_empty() {
        return None;
    }
    thread::Builder::new()
        .name("ppnet-dns-refresh".to_string())
        .spawn(move || {
            let sleep_step = Duration::from_millis(500);
            let mut elapsed = Duration::ZERO;
            let interval = Duration::from_secs(interval_secs);

            while !stop.load(Ordering::Relaxed) {
                thread::sleep(sleep_step);
                elapsed += sleep_step;
                if elapsed < interval {
                    continue;
                }
                elapsed = Duration::ZERO;

                let resolved = pre_resolve_domains(&domains, &upstreams);
                let mut newly_added = Vec::new();
                if let Ok(mut guard) = allowed_ips.lock() {
                    for ip in resolved {
                        if guard.insert(ip) {
                            newly_added.push(ip);
                        }
                    }
                }
                if !newly_added.is_empty() {
                    if let Err(e) = platform::fw::add_allowed_ips(&newly_added) {
                        eprintln!("[ppnet] WARN 定时刷新防火墙 IP 失败: {}", e);
                    }
                }
            }
        })
        .ok()
}

fn normalize_temp_hostname(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_valid_temp_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod temp_allow_tests {
    use super::*;

    #[test]
    fn test_temp_hostname_validation() {
        assert!(is_valid_temp_hostname("acgo.cn"));
        assert!(is_valid_temp_hostname("xmcdn.oss-cn-shanghai.aliyuncs.com"));
        assert!(!is_valid_temp_hostname("*.aliyuncs.com"));
        assert!(!is_valid_temp_hostname("localhost"));
        assert!(!is_valid_temp_hostname("1.2.3.4"));
        assert!(!is_valid_temp_hostname("bad host.com"));
        assert!(!is_valid_temp_hostname("-bad.example.com"));
    }
}
