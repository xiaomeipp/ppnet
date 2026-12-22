#![cfg(target_os = "windows")]

use crate::config::Settings;
use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::{Mutex, OnceLock};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, FWP_E_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmProviderAdd0, FwpmSubLayerAdd0, FwpmTransactionAbort0,
    FwpmTransactionBegin0, FwpmTransactionCommit0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_PROVIDER0, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC,
    FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_MATCH_EQUAL, FWP_UINT16, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
    FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
};

const RPC_C_AUTHN_WINNT: u32 = 10;
const IPPROTO_UDP: u8 = 17;

const WEIGHT_BLOCK_ALL: u8 = 1;
const WEIGHT_ALLOW_IP: u8 = 10;
const WEIGHT_ALLOW_LAN: u8 = 12;
const WEIGHT_ALLOW_SYSTEM: u8 = 15;

// Unique GUIDs for ppnet WFP provider & sublayer
const PPNET_PROVIDER_GUID: GUID = GUID {
    data1: 0x7b3e4f91,
    data2: 0x2c4a,
    data3: 0x4e8d,
    data4: [0x91, 0x3b, 0x6a, 0x5c, 0x8e, 0x12, 0x44, 0x01],
};

const PPNET_SUBLAYER_GUID: GUID = GUID {
    data1: 0x7b3e4f92,
    data2: 0x2c4a,
    data3: 0x4e8d,
    data4: [0x91, 0x3b, 0x6a, 0x5c, 0x8e, 0x12, 0x44, 0x02],
};

struct WfpEngine {
    handle: HANDLE,
    filter_ids: Vec<u64>,
}

// HANDLE is a kernel session handle safe to serialize behind Mutex
unsafe impl Send for WfpEngine {}

static WFP_ENGINE: OnceLock<Mutex<Option<WfpEngine>>> = OnceLock::new();

fn engine_mutex() -> &'static Mutex<Option<WfpEngine>> {
    WFP_ENGINE.get_or_init(|| Mutex::new(None))
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn v4_prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    }
}

#[derive(Debug, Clone, Copy)]
enum IpCidr {
    V4(Ipv4Addr, u8),
    V6(Ipv6Addr, u8),
}

fn parse_ip_or_cidr(entry: &str) -> Option<IpCidr> {
    let trimmed = entry.trim();
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let prefix: u8 = prefix_part.parse().ok()?;
        match ip_part.parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) if prefix <= 32 => Some(IpCidr::V4(v4, prefix)),
            IpAddr::V6(v6) if prefix <= 128 => Some(IpCidr::V6(v6, prefix)),
            _ => None,
        }
    } else {
        match trimmed.parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) => Some(IpCidr::V4(v4, 32)),
            IpAddr::V6(v6) => Some(IpCidr::V6(v6, 128)),
        }
    }
}

impl WfpEngine {
    fn open() -> Result<Self, String> {
        let mut name_w = to_wide_null("ppnet dynamic WFP session");
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.displayData.name = name_w.as_mut_ptr();
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;

        let mut handle: HANDLE = null_mut();
        let status = unsafe {
            FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle)
        };
        if status != ERROR_SUCCESS || handle.is_null() {
            return Err(format!(
                "打开 Windows WFP 防火墙引擎失败 (错误码 0x{:08X})，请确保 ppnet 服务以管理员/SYSTEM 权限运行",
                status
            ));
        }

        let mut prov_name = to_wide_null("ppnet Firewall Provider");
        let mut provider: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
        provider.providerKey = PPNET_PROVIDER_GUID;
        provider.displayData.name = prov_name.as_mut_ptr();
        let st = unsafe { FwpmProviderAdd0(handle, &provider, null_mut()) };
        if st != ERROR_SUCCESS && st != FWP_E_ALREADY_EXISTS as u32 {
            unsafe { FwpmEngineClose0(handle) };
            return Err(format!("注册 WFP Provider 失败 (0x{:08X})", st));
        }

        let mut sl_name = to_wide_null("ppnet Whitelist Sublayer");
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sublayer.subLayerKey = PPNET_SUBLAYER_GUID;
        sublayer.displayData.name = sl_name.as_mut_ptr();
        sublayer.providerKey = &PPNET_PROVIDER_GUID as *const GUID as *mut GUID;
        sublayer.weight = 0xFFFF;
        let st = unsafe { FwpmSubLayerAdd0(handle, &sublayer, null_mut()) };
        if st != ERROR_SUCCESS && st != FWP_E_ALREADY_EXISTS as u32 {
            unsafe { FwpmEngineClose0(handle) };
            return Err(format!("注册 WFP SubLayer 失败 (0x{:08X})", st));
        }

        Ok(Self {
            handle,
            filter_ids: Vec::new(),
        })
    }

    fn begin_txn(&self) -> Result<(), String> {
        let st = unsafe { FwpmTransactionBegin0(self.handle, 0) };
        if st != ERROR_SUCCESS {
            return Err(format!("开启 WFP 事务失败 (0x{:08X})", st));
        }
        Ok(())
    }

    fn commit_txn(&self) -> Result<(), String> {
        let st = unsafe { FwpmTransactionCommit0(self.handle) };
        if st != ERROR_SUCCESS {
            return Err(format!("提交 WFP 事务失败 (0x{:08X})", st));
        }
        Ok(())
    }

    fn abort_txn(&self) {
        unsafe {
            let _ = FwpmTransactionAbort0(self.handle);
        }
    }

    fn clear_filters_in_txn(&mut self) {
        for id in self.filter_ids.drain(..) {
            unsafe {
                let _ = FwpmFilterDeleteById0(self.handle, id);
            }
        }
    }

    fn add_filter(
        &mut self,
        name: &str,
        layer: GUID,
        action_type: u32,
        weight: u8,
        conditions: &mut [FWPM_FILTER_CONDITION0],
    ) -> Result<(), String> {
        let mut name_w = to_wide_null(name);
        let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        filter.displayData.name = name_w.as_mut_ptr();
        filter.providerKey = &PPNET_PROVIDER_GUID as *const GUID as *mut GUID;
        filter.layerKey = layer;
        filter.subLayerKey = PPNET_SUBLAYER_GUID;
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = weight;
        filter.action = FWPM_ACTION0 {
            r#type: action_type,
            ..unsafe { std::mem::zeroed() }
        };
        filter.numFilterConditions = conditions.len() as u32;
        filter.filterCondition = if conditions.is_empty() {
            null_mut()
        } else {
            conditions.as_mut_ptr()
        };

        let mut filter_id: u64 = 0;
        let st = unsafe { FwpmFilterAdd0(self.handle, &filter, null_mut(), &mut filter_id) };
        if st != ERROR_SUCCESS {
            return Err(format!("添加 WFP 规则 '{}' 失败 (0x{:08X})", name, st));
        }
        self.filter_ids.push(filter_id);
        Ok(())
    }

    fn add_allow_cidr(&mut self, name: &str, cidr: IpCidr, weight: u8) -> Result<(), String> {
        match cidr {
            IpCidr::V4(ip, prefix) => {
                let mut v4_mask = FWP_V4_ADDR_AND_MASK {
                    addr: u32::from(ip),
                    mask: v4_prefix_mask(prefix),
                };
                let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                cond.matchType = FWP_MATCH_EQUAL;
                cond.conditionValue.r#type = FWP_V4_ADDR_MASK;
                cond.conditionValue.Anonymous.v4AddrMask = &mut v4_mask;
                self.add_filter(
                    name,
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWP_ACTION_PERMIT,
                    weight,
                    std::slice::from_mut(&mut cond),
                )
            }
            IpCidr::V6(ip, prefix) => {
                let mut v6_mask = FWP_V6_ADDR_AND_MASK {
                    addr: ip.octets(),
                    prefixLength: prefix,
                };
                let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                cond.matchType = FWP_MATCH_EQUAL;
                cond.conditionValue.r#type = FWP_V6_ADDR_MASK;
                cond.conditionValue.Anonymous.v6AddrMask = &mut v6_mask;
                self.add_filter(
                    name,
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    FWP_ACTION_PERMIT,
                    weight,
                    std::slice::from_mut(&mut cond),
                )
            }
        }
    }

    fn add_allow_udp_port(&mut self, name: &str, layer: GUID, port: u16, weight: u8) -> Result<(), String> {
        let mut c_proto: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
        c_proto.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
        c_proto.matchType = FWP_MATCH_EQUAL;
        c_proto.conditionValue.r#type = FWP_UINT8;
        c_proto.conditionValue.Anonymous.uint8 = IPPROTO_UDP;

        let mut c_port: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
        c_port.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
        c_port.matchType = FWP_MATCH_EQUAL;
        c_port.conditionValue.r#type = FWP_UINT16;
        c_port.conditionValue.Anonymous.uint16 = port;

        let mut conds = [c_proto, c_port];
        self.add_filter(name, layer, FWP_ACTION_PERMIT, weight, &mut conds)
    }

    fn add_allow_self_upstream_dns(
        &mut self,
        app_id_blob: *mut FWP_BYTE_BLOB,
        upstream: IpAddr,
    ) -> Result<(), String> {
        let mut c_app: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
        c_app.fieldKey = FWPM_CONDITION_ALE_APP_ID;
        c_app.matchType = FWP_MATCH_EQUAL;
        c_app.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
        c_app.conditionValue.Anonymous.byteBlob = app_id_blob;

        let mut c_port: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
        c_port.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
        c_port.matchType = FWP_MATCH_EQUAL;
        c_port.conditionValue.r#type = FWP_UINT16;
        c_port.conditionValue.Anonymous.uint16 = 53;

        match upstream {
            IpAddr::V4(v4) => {
                let mut v4_mask = FWP_V4_ADDR_AND_MASK {
                    addr: u32::from(v4),
                    mask: u32::MAX,
                };
                let mut c_ip: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                c_ip.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                c_ip.matchType = FWP_MATCH_EQUAL;
                c_ip.conditionValue.r#type = FWP_V4_ADDR_MASK;
                c_ip.conditionValue.Anonymous.v4AddrMask = &mut v4_mask;

                let mut conds = [c_app, c_port, c_ip];
                self.add_filter(
                    "ppnet allow self upstream dns v4",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWP_ACTION_PERMIT,
                    WEIGHT_ALLOW_SYSTEM,
                    &mut conds,
                )
            }
            IpAddr::V6(v6) => {
                let mut v6_mask = FWP_V6_ADDR_AND_MASK {
                    addr: v6.octets(),
                    prefixLength: 128,
                };
                let mut c_ip: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                c_ip.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                c_ip.matchType = FWP_MATCH_EQUAL;
                c_ip.conditionValue.r#type = FWP_V6_ADDR_MASK;
                c_ip.conditionValue.Anonymous.v6AddrMask = &mut v6_mask;

                let mut conds = [c_app, c_port, c_ip];
                self.add_filter(
                    "ppnet allow self upstream dns v6",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    FWP_ACTION_PERMIT,
                    WEIGHT_ALLOW_SYSTEM,
                    &mut conds,
                )
            }
        }
    }
}

impl Drop for WfpEngine {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                let _ = FwpmEngineClose0(self.handle);
            }
            self.handle = null_mut();
        }
    }
}

struct AppIdBlobGuard(*mut FWP_BYTE_BLOB);
impl Drop for AppIdBlobGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FwpmFreeMemory0(&mut (self.0 as *mut _));
            }
        }
    }
}

fn current_exe_app_id() -> Result<AppIdBlobGuard, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("无法获取当前 ppnet.exe 路径: {}", e))?;
    let exe_w = to_wide_null(&exe.to_string_lossy());
    let mut blob: *mut FWP_BYTE_BLOB = null_mut();
    let st = unsafe { FwpmGetAppIdFromFileName0(exe_w.as_ptr(), &mut blob) };
    if st != ERROR_SUCCESS || blob.is_null() {
        return Err(format!("获取 ppnet.exe WFP AppId 失败 (0x{:08X})", st));
    }
    Ok(AppIdBlobGuard(blob))
}

pub fn ensure_ready() -> Result<bool, String> {
    // Verify we can open a WFP session (requires Administrator / SYSTEM privileges)
    let mut guard = engine_mutex()
        .lock()
        .map_err(|_| "WFP 引擎锁已损坏".to_string())?;
    if guard.is_none() {
        *guard = Some(WfpEngine::open()?);
    }
    Ok(true)
}

pub fn enable() -> Result<Option<String>, String> {
    ensure_ready()?;
    Ok(None)
}

pub fn apply_rules(
    settings: &Settings,
    upstreams: &[IpAddr],
    allowed_entries: &[String],
) -> Result<(), String> {
    let mut guard = engine_mutex()
        .lock()
        .map_err(|_| "WFP 引擎锁已损坏".to_string())?;
    if guard.is_none() {
        *guard = Some(WfpEngine::open()?);
    }
    let eng = guard.as_mut().unwrap();
    let app_id = current_exe_app_id()?;

    eng.begin_txn()?;
    let res = (|| -> Result<(), String> {
        eng.clear_filters_in_txn();

        // 1. Default block all outbound IPv4 & IPv6
        eng.add_filter(
            "ppnet block all outbound v4",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWP_ACTION_BLOCK,
            WEIGHT_BLOCK_ALL,
            &mut [],
        )?;
        eng.add_filter(
            "ppnet block all outbound v6",
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWP_ACTION_BLOCK,
            WEIGHT_BLOCK_ALL,
            &mut [],
        )?;

        // 2. Allow loopback
        eng.add_allow_cidr(
            "ppnet allow loopback v4",
            IpCidr::V4(Ipv4Addr::new(127, 0, 0, 0), 8),
            WEIGHT_ALLOW_SYSTEM,
        )?;
        eng.add_allow_cidr(
            "ppnet allow loopback v6",
            IpCidr::V6(Ipv6Addr::LOCALHOST, 128),
            WEIGHT_ALLOW_SYSTEM,
        )?;

        // 3. Allow DHCP
        eng.add_allow_udp_port(
            "ppnet allow dhcp v4",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            67,
            WEIGHT_ALLOW_SYSTEM,
        )?;
        eng.add_allow_udp_port(
            "ppnet allow dhcp v6",
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            547,
            WEIGHT_ALLOW_SYSTEM,
        )?;

        // 4. Optional LAN allow
        if settings.allow_lan {
            let lan_cidrs = [
                IpCidr::V4(Ipv4Addr::new(10, 0, 0, 0), 8),
                IpCidr::V4(Ipv4Addr::new(172, 16, 0, 0), 12),
                IpCidr::V4(Ipv4Addr::new(192, 168, 0, 0), 16),
                IpCidr::V4(Ipv4Addr::new(169, 254, 0, 0), 16),
                IpCidr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
                IpCidr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
            ];
            for c in lan_cidrs {
                eng.add_allow_cidr("ppnet allow lan", c, WEIGHT_ALLOW_LAN)?;
            }
        }

        // 5. Allow ppnet.exe itself to reach upstream DNS on port 53
        for &up in upstreams {
            eng.add_allow_self_upstream_dns(app_id.0, up)?;
        }

        // 6. Allow whitelisted static & pre-resolved IPs/CIDRs
        for entry in allowed_entries {
            if let Some(cidr) = parse_ip_or_cidr(entry) {
                eng.add_allow_cidr("ppnet allow whitelist", cidr, WEIGHT_ALLOW_IP)?;
            }
        }
        Ok(())
    })();

    match res {
        Ok(()) => eng.commit_txn(),
        Err(e) => {
            eng.abort_txn();
            Err(e)
        }
    }
}

pub fn add_allowed_ips(ips: &[IpAddr]) -> Result<(), String> {
    if ips.is_empty() {
        return Ok(());
    }
    let mut guard = engine_mutex()
        .lock()
        .map_err(|_| "WFP 引擎锁已损坏".to_string())?;
    let Some(eng) = guard.as_mut() else {
        return Ok(());
    };
    eng.begin_txn()?;
    let res = (|| -> Result<(), String> {
        for &ip in ips {
            let cidr = match ip {
                IpAddr::V4(v4) => IpCidr::V4(v4, 32),
                IpAddr::V6(v6) => IpCidr::V6(v6, 128),
            };
            eng.add_allow_cidr("ppnet allow dynamic ip", cidr, WEIGHT_ALLOW_IP)?;
        }
        Ok(())
    })();
    match res {
        Ok(()) => eng.commit_txn(),
        Err(e) => {
            eng.abort_txn();
            Err(e)
        }
    }
}

pub fn flush() -> Result<(), String> {
    let mut guard = engine_mutex()
        .lock()
        .map_err(|_| "WFP 引擎锁已损坏".to_string())?;
    // Dropping the dynamic WFP engine session immediately removes all filters & sublayer
    let _ = guard.take();
    Ok(())
}
