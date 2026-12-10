use crate::config::{DnsBlockRcode, WhitelistMatcher};
use crate::dns_wire::{
    build_error_response, extract_response_ips, forward_dns_packet, parse_query, RCODE_SERVFAIL,
};
use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_INFLIGHT_QUERIES: usize = 64;
const RECENT_BLOCKED_CAP: usize = 30;
const RECENT_ALLOWED_CAP: usize = 15;
const TEMP_ALLOW_MAX_ENTRIES: usize = 2048;

#[derive(Debug, Clone)]
struct TempAllowEntry {
    initiator: String,
    expires_at: Instant,
}

#[derive(Debug, Default)]
pub struct TempAllowStore {
    entries: RwLock<HashMap<String, TempAllowEntry>>,
}

impl TempAllowStore {
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
        }
    }

    pub fn is_allowed(&self, domain: &str) -> Option<String> {
        let now = Instant::now();
        let guard = self.entries.read().ok()?;
        let entry = guard.get(domain)?;
        if entry.expires_at > now {
            Some(entry.initiator.clone())
        } else {
            None
        }
    }

    /// Inserts or refreshes a temporarily allowed domain.
    /// Returns `true` if the domain was newly added (or previously expired).
    pub fn insert(&self, domain: String, initiator: String, ttl: Duration) -> bool {
        let now = Instant::now();
        let expires_at = now + ttl;
        let mut guard = match self.entries.write() {
            Ok(g) => g,
            Err(_) => return false,
        };
        if guard.len() >= TEMP_ALLOW_MAX_ENTRIES {
            guard.retain(|_, v| v.expires_at > now);
            if guard.len() >= TEMP_ALLOW_MAX_ENTRIES {
                // Evict soonest-expiring entry if still at cap
                if let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at)
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest_key);
                }
            }
        }
        let was_active = guard
            .get(&domain)
            .map(|e| e.expires_at > now)
            .unwrap_or(false);
        guard.insert(
            domain,
            TempAllowEntry {
                initiator,
                expires_at,
            },
        );
        !was_active
    }

    /// Removes expired entries and entries whose initiator is no longer matched by `matcher`.
    pub fn purge_unmatched(&self, matcher: &WhitelistMatcher) -> usize {
        let now = Instant::now();
        let mut guard = match self.entries.write() {
            Ok(g) => g,
            Err(_) => return 0,
        };
        let before = guard.len();
        guard.retain(|_, v| v.expires_at > now && matcher.match_domain(&v.initiator).is_some());
        before.saturating_sub(guard.len())
    }

    pub fn snapshot(&self, max_items: usize) -> (usize, Vec<String>) {
        let now = Instant::now();
        let guard = match self.entries.read() {
            Ok(g) => g,
            Err(_) => return (0, Vec::new()),
        };
        let mut active: Vec<(&String, &TempAllowEntry)> = guard
            .iter()
            .filter(|(_, v)| v.expires_at > now)
            .collect();
        let total = active.len();
        active.sort_by(|a, b| b.1.expires_at.cmp(&a.1.expires_at));
        let list = active
            .into_iter()
            .take(max_items)
            .map(|(dom, entry)| {
                let rem = entry.expires_at.saturating_duration_since(now).as_secs();
                let mins = rem / 60;
                let secs = rem % 60;
                let ttl_str = if mins > 0 {
                    format!("{}m{}s", mins, secs)
                } else {
                    format!("{}s", secs)
                };
                format!("{} (via {}, {})", dom, entry.initiator, ttl_str)
            })
            .collect();
        (total, list)
    }
}

pub struct DnsRuntimeConfig {
    pub matcher: WhitelistMatcher,
    pub upstreams: Vec<IpAddr>,
    pub block_rcode: DnsBlockRcode,
}

pub struct DnsStats {
    pub total_queries: AtomicU64,
    pub allowed_queries: AtomicU64,
    pub blocked_queries: AtomicU64,
    recent_blocked: Mutex<VecDeque<(u64, String)>>,
    recent_allowed: Mutex<VecDeque<(u64, String)>>,
}

impl DnsStats {
    pub fn new() -> Self {
        Self {
            total_queries: AtomicU64::new(0),
            allowed_queries: AtomicU64::new(0),
            blocked_queries: AtomicU64::new(0),
            recent_blocked: Mutex::new(VecDeque::with_capacity(RECENT_BLOCKED_CAP)),
            recent_allowed: Mutex::new(VecDeque::with_capacity(RECENT_ALLOWED_CAP)),
        }
    }

    pub fn record_allowed(&self, domain: &str) {
        self.total_queries.fetch_add(1, Ordering::Relaxed);
        self.allowed_queries.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut q) = self.recent_allowed.lock() {
            if q.back().map(|(_, d)| d.as_str()) != Some(domain) {
                if q.len() >= RECENT_ALLOWED_CAP {
                    q.pop_front();
                }
                q.push_back((now_unix(), domain.to_string()));
            }
        }
    }

    pub fn record_blocked(&self, domain: &str) {
        self.total_queries.fetch_add(1, Ordering::Relaxed);
        self.blocked_queries.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut q) = self.recent_blocked.lock() {
            if q.back().map(|(_, d)| d.as_str()) != Some(domain) {
                if q.len() >= RECENT_BLOCKED_CAP {
                    q.pop_front();
                }
                q.push_back((now_unix(), domain.to_string()));
            }
        }
    }

    pub fn snapshot(&self) -> DnsStatsSnapshot {
        let recent_blocked = self
            .recent_blocked
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default();
        let recent_allowed = self
            .recent_allowed
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default();
        DnsStatsSnapshot {
            total: self.total_queries.load(Ordering::Relaxed),
            allowed: self.allowed_queries.load(Ordering::Relaxed),
            blocked: self.blocked_queries.load(Ordering::Relaxed),
            recent_blocked,
            recent_allowed,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DnsStatsSnapshot {
    pub total: u64,
    pub allowed: u64,
    pub blocked: u64,
    pub recent_blocked: Vec<(u64, String)>,
    pub recent_allowed: Vec<(u64, String)>,
}

pub type OnAllowedIps = Arc<dyn Fn(&str, &[IpAddr]) + Send + Sync>;

pub struct DnsServer {
    listen_addr: SocketAddr,
    stop_flag: Arc<AtomicBool>,
    runtime: Arc<RwLock<DnsRuntimeConfig>>,
    temp_allow: Arc<TempAllowStore>,
    stats: Arc<DnsStats>,
    udp_handle: Option<JoinHandle<()>>,
    tcp_handle: Option<JoinHandle<()>>,
}

impl DnsServer {
    pub fn start(
        listen_addr: SocketAddr,
        runtime_cfg: DnsRuntimeConfig,
        on_allowed_ips: OnAllowedIps,
    ) -> Result<Self, String> {
        let udp_socket = UdpSocket::bind(listen_addr).map_err(|e| {
            format!(
                "无法绑定本地 UDP DNS 端口 {}: {}（请检查 53 端口是否已被其他代理/DNS 服务占用）",
                listen_addr, e
            )
        })?;
        udp_socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .map_err(|e| format!("设置 UDP 套接字超时失败: {}", e))?;

        let tcp_listener = TcpListener::bind(listen_addr).map_err(|e| {
            format!(
                "无法绑定本地 TCP DNS 端口 {}: {}（请检查 53 端口是否已被其他服务占用）",
                listen_addr, e
            )
        })?;
        tcp_listener
            .set_nonblocking(true)
            .map_err(|e| format!("设置 TCP 监听器非阻塞失败: {}", e))?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let runtime = Arc::new(RwLock::new(runtime_cfg));
        let temp_allow = Arc::new(TempAllowStore::new());
        let stats = Arc::new(DnsStats::new());
        let inflight = Arc::new(AtomicUsize::new(0));

        // UDP worker loop
        let udp_stop = Arc::clone(&stop_flag);
        let udp_runtime = Arc::clone(&runtime);
        let udp_temp = Arc::clone(&temp_allow);
        let udp_stats = Arc::clone(&stats);
        let udp_cb = Arc::clone(&on_allowed_ips);
        let udp_inflight = Arc::clone(&inflight);
        let udp_sock_arc = Arc::new(udp_socket);
        let udp_sock_loop = Arc::clone(&udp_sock_arc);

        let udp_handle = thread::Builder::new()
            .name("ppnet-dns-udp".to_string())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                while !udp_stop.load(Ordering::Relaxed) {
                    match udp_sock_loop.recv_from(&mut buf) {
                        Ok((n, peer)) => {
                            let packet = buf[..n].to_vec();
                            let sock = Arc::clone(&udp_sock_loop);
                            let rt = Arc::clone(&udp_runtime);
                            let ta = Arc::clone(&udp_temp);
                            let st = Arc::clone(&udp_stats);
                            let cb = Arc::clone(&udp_cb);

                            if udp_inflight.fetch_add(1, Ordering::Relaxed) < MAX_INFLIGHT_QUERIES {
                                let counter = Arc::clone(&udp_inflight);
                                let _ = thread::spawn(move || {
                                    if let Some(resp) =
                                        handle_dns_packet(&packet, false, &rt, &ta, &st, &cb)
                                    {
                                        let _ = sock.send_to(&resp, peer);
                                    }
                                    counter.fetch_sub(1, Ordering::Relaxed);
                                });
                            } else {
                                udp_inflight.fetch_sub(1, Ordering::Relaxed);
                                if let Some(resp) =
                                    handle_dns_packet(&packet, false, &rt, &ta, &st, &cb)
                                {
                                    let _ = sock.send_to(&resp, peer);
                                }
                            }
                        }
                        Err(ref e)
                            if e.kind() == ErrorKind::WouldBlock
                                || e.kind() == ErrorKind::TimedOut =>
                        {
                            continue;
                        }
                        Err(_) => {
                            if udp_stop.load(Ordering::Relaxed) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(20));
                        }
                    }
                }
            })
            .map_err(|e| format!("启动 UDP DNS 线程失败: {}", e))?;

        // TCP worker loop
        let tcp_stop = Arc::clone(&stop_flag);
        let tcp_runtime = Arc::clone(&runtime);
        let tcp_temp = Arc::clone(&temp_allow);
        let tcp_stats = Arc::clone(&stats);
        let tcp_cb = Arc::clone(&on_allowed_ips);
        let tcp_inflight = Arc::clone(&inflight);

        let tcp_handle = thread::Builder::new()
            .name("ppnet-dns-tcp".to_string())
            .spawn(move || {
                while !tcp_stop.load(Ordering::Relaxed) {
                    match tcp_listener.accept() {
                        Ok((stream, _peer)) => {
                            let rt = Arc::clone(&tcp_runtime);
                            let ta = Arc::clone(&tcp_temp);
                            let st = Arc::clone(&tcp_stats);
                            let cb = Arc::clone(&tcp_cb);
                            if tcp_inflight.fetch_add(1, Ordering::Relaxed) < MAX_INFLIGHT_QUERIES {
                                let counter = Arc::clone(&tcp_inflight);
                                let _ = thread::spawn(move || {
                                    handle_tcp_client(stream, &rt, &ta, &st, &cb);
                                    counter.fetch_sub(1, Ordering::Relaxed);
                                });
                            } else {
                                tcp_inflight.fetch_sub(1, Ordering::Relaxed);
                                handle_tcp_client(stream, &rt, &ta, &st, &cb);
                            }
                        }
                        Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(50));
                        }
                        Err(_) => {
                            if tcp_stop.load(Ordering::Relaxed) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(50));
                        }
                    }
                }
            })
            .map_err(|e| format!("启动 TCP DNS 线程失败: {}", e))?;

        Ok(Self {
            listen_addr,
            stop_flag,
            runtime,
            temp_allow,
            stats,
            udp_handle: Some(udp_handle),
            tcp_handle: Some(tcp_handle),
        })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn update_runtime(&self, new_cfg: DnsRuntimeConfig) {
        self.temp_allow.purge_unmatched(&new_cfg.matcher);
        if let Ok(mut guard) = self.runtime.write() {
            *guard = new_cfg;
        }
    }

    pub fn is_static_allowed(&self, domain: &str) -> bool {
        if let Ok(guard) = self.runtime.read() {
            guard.matcher.match_domain(domain).is_some()
        } else {
            false
        }
    }

    pub fn add_temp_allowed(&self, domain: String, initiator: String, ttl: Duration) -> bool {
        self.temp_allow.insert(domain, initiator, ttl)
    }

    pub fn temp_allow_snapshot(&self, max_items: usize) -> (usize, Vec<String>) {
        self.temp_allow.snapshot(max_items)
    }

    pub fn stats_snapshot(&self) -> DnsStatsSnapshot {
        self.stats.snapshot()
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(h) = self.udp_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.tcp_handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for DnsServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle_tcp_client(
    mut stream: TcpStream,
    runtime: &Arc<RwLock<DnsRuntimeConfig>>,
    temp_allow: &Arc<TempAllowStore>,
    stats: &Arc<DnsStats>,
    on_allowed_ips: &OnAllowedIps,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let mut len_buf = [0u8; 2];
    if stream.read_exact(&mut len_buf).is_err() {
        return;
    }
    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if msg_len == 0 || msg_len > 65535 {
        return;
    }
    let mut packet = vec![0u8; msg_len];
    if stream.read_exact(&mut packet).is_err() {
        return;
    }
    if let Some(resp) = handle_dns_packet(&packet, true, runtime, temp_allow, stats, on_allowed_ips)
    {
        if let Ok(resp_len) = u16::try_from(resp.len()) {
            let _ = stream.write_all(&resp_len.to_be_bytes());
            let _ = stream.write_all(&resp);
        }
    }
}

fn handle_dns_packet(
    packet: &[u8],
    is_tcp: bool,
    runtime: &Arc<RwLock<DnsRuntimeConfig>>,
    temp_allow: &Arc<TempAllowStore>,
    stats: &Arc<DnsStats>,
    on_allowed_ips: &OnAllowedIps,
) -> Option<Vec<u8>> {
    let query = match parse_query(packet) {
        Ok(q) => q,
        Err(_) => return None,
    };

    let (allowed_rule, upstreams, block_rcode) = {
        let guard = match runtime.read() {
            Ok(g) => g,
            Err(_) => return build_error_response(packet, RCODE_SERVFAIL).ok(),
        };
        let matched = if query.qname == "localhost" || query.qname.ends_with(".localhost") {
            Some("localhost".to_string())
        } else if let Some(rule) = guard.matcher.match_domain(&query.qname) {
            Some(rule.to_string())
        } else {
            temp_allow
                .is_allowed(&query.qname)
                .map(|init| format!("temp:{}", init))
        };
        (matched, guard.upstreams.clone(), guard.block_rcode)
    };

    if allowed_rule.is_none() {
        stats.record_blocked(&query.qname);
        eprintln!("[ppnet] BLOCK dns {} (qtype={})", query.qname, query.qtype);
        return build_error_response(packet, block_rcode.rcode()).ok();
    }

    stats.record_allowed(&query.qname);

    match forward_dns_packet(&upstreams, packet, is_tcp) {
        Ok(resp) => {
            if let Ok(ips) = extract_response_ips(&resp) {
                if !ips.is_empty() {
                    // MUST register IPs in PF BEFORE returning the DNS response to the client!
                    on_allowed_ips(&query.qname, &ips);
                }
            }
            Some(resp)
        }
        Err(err) => {
            eprintln!(
                "[ppnet] WARN upstream dns error for {}: {}",
                query.qname, err
            );
            build_error_response(packet, RCODE_SERVFAIL).ok()
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::dns_wire::{build_query_packet, QTYPE_A, RCODE_NXDOMAIN, RCODE_REFUSED};

    #[test]
    fn test_handle_dns_packet_blocks_unlisted_domain() {
        let cfg = Config::parse_yaml("whitelist:\n  - github.com\n").unwrap();
        let rt = Arc::new(RwLock::new(DnsRuntimeConfig {
            matcher: cfg.build_matcher(),
            upstreams: vec![],
            block_rcode: DnsBlockRcode::NxDomain,
        }));
        let temp_allow = Arc::new(TempAllowStore::new());
        let stats = Arc::new(DnsStats::new());
        let cb: OnAllowedIps = Arc::new(|_, _| {});

        let pkt = build_query_packet(0x4242, "blocked.example.org", QTYPE_A).unwrap();
        let resp = handle_dns_packet(&pkt, false, &rt, &temp_allow, &stats, &cb).unwrap();
        assert_eq!(resp[0], 0x42);
        assert_eq!(resp[1], 0x42);
        assert_eq!(resp[2] & 0x80, 0x80);
        assert_eq!(resp[3] & 0x0f, RCODE_NXDOMAIN);

        let snap = stats.snapshot();
        assert_eq!(snap.total, 1);
        assert_eq!(snap.blocked, 1);
        assert_eq!(snap.allowed, 0);
        assert_eq!(snap.recent_blocked.len(), 1);
        assert_eq!(snap.recent_blocked[0].1, "blocked.example.org");

        // Switch block rcode to REFUSED dynamically
        rt.write().unwrap().block_rcode = DnsBlockRcode::Refused;
        let resp2 = handle_dns_packet(&pkt, false, &rt, &temp_allow, &stats, &cb).unwrap();
        assert_eq!(resp2[3] & 0x0f, RCODE_REFUSED);
    }

    #[test]
    fn test_temp_allow_store_lifecycle() {
        let store = TempAllowStore::new();
        assert!(store.is_allowed("xmcdn.oss-cn-shanghai.aliyuncs.com").is_none());

        let newly = store.insert(
            "xmcdn.oss-cn-shanghai.aliyuncs.com".to_string(),
            "acgo.cn".to_string(),
            Duration::from_secs(600),
        );
        assert!(newly);
        assert_eq!(
            store.is_allowed("xmcdn.oss-cn-shanghai.aliyuncs.com").as_deref(),
            Some("acgo.cn")
        );

        // Refresh returns false (not newly added)
        let newly2 = store.insert(
            "xmcdn.oss-cn-shanghai.aliyuncs.com".to_string(),
            "acgo.cn".to_string(),
            Duration::from_secs(600),
        );
        assert!(!newly2);

        // Purge keeps entries whose initiator is still in whitelist
        let cfg_with_acgo = Config::parse_yaml("whitelist:\n  - acgo.cn\n").unwrap();
        assert_eq!(store.purge_unmatched(&cfg_with_acgo.build_matcher()), 0);
        assert!(store.is_allowed("xmcdn.oss-cn-shanghai.aliyuncs.com").is_some());

        // Purge removes entries once initiator is removed from whitelist
        let cfg_without_acgo = Config::parse_yaml("whitelist:\n  - github.com\n").unwrap();
        assert_eq!(store.purge_unmatched(&cfg_without_acgo.build_matcher()), 1);
        assert!(store.is_allowed("xmcdn.oss-cn-shanghai.aliyuncs.com").is_none());
    }
}
