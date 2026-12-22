use crate::config::Settings;
use crate::state::DnsBackup;
use std::net::IpAddr;
use std::path::PathBuf;

#[cfg(target_os = "macos")]
pub const DEFAULT_SOCKET_PATH: &str = "/var/run/ppnet/ppnet.sock";
#[cfg(target_os = "linux")]
pub const DEFAULT_SOCKET_PATH: &str = "/run/ppnet/ppnet.sock";
#[cfg(target_os = "windows")]
pub const DEFAULT_SOCKET_PATH: &str = r"\\.\pipe\ppnet";

#[cfg(target_os = "macos")]
pub const DEFAULT_STATE_PATH: &str = "/Library/Application Support/ppnet/state.json";
#[cfg(target_os = "linux")]
pub const DEFAULT_STATE_PATH: &str = "/var/lib/ppnet/state.json";
#[cfg(target_os = "windows")]
pub const DEFAULT_STATE_PATH: &str = r"C:\ProgramData\ppnet\state.json";

#[cfg(target_os = "macos")]
pub const OS_DISPLAY_NAME: &str = "macOS (PF + LaunchDaemon)";
#[cfg(target_os = "linux")]
pub const OS_DISPLAY_NAME: &str = "Linux (nftables/iptables + systemd)";
#[cfg(target_os = "windows")]
pub const OS_DISPLAY_NAME: &str = "Windows (WFP + Service)";

pub mod fw {
    use super::*;

    pub fn ensure_ready() -> Result<bool, String> {
        #[cfg(target_os = "macos")]
        {
            crate::pf::ensure_pf_conf_anchor()
        }
        #[cfg(target_os = "linux")]
        {
            crate::linux_fw::ensure_ready()
        }
        #[cfg(target_os = "windows")]
        {
            crate::win_fw::ensure_ready()
        }
    }

    pub fn enable() -> Result<Option<String>, String> {
        #[cfg(target_os = "macos")]
        {
            crate::pf::enable_pf()
        }
        #[cfg(target_os = "linux")]
        {
            crate::linux_fw::enable()
        }
        #[cfg(target_os = "windows")]
        {
            crate::win_fw::enable()
        }
    }

    pub fn release_token(token: &str) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            crate::pf::release_pf_token(token)
        }
        #[cfg(target_os = "linux")]
        {
            let _ = token;
            Ok(())
        }
        #[cfg(target_os = "windows")]
        {
            let _ = token;
            Ok(())
        }
    }

    pub fn apply_rules(
        settings: &Settings,
        upstreams: &[IpAddr],
        allowed_entries: &[String],
    ) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            crate::pf::load_anchor_rules(settings)?;
            let upstream_strs: Vec<String> = upstreams.iter().map(|ip| ip.to_string()).collect();
            crate::pf::replace_table_entries(crate::pf::PF_TABLE_DNS_UPSTREAM, &upstream_strs)?;
            crate::pf::replace_table_entries(crate::pf::PF_TABLE_ALLOWED, allowed_entries)?;
            Ok(())
        }
        #[cfg(target_os = "linux")]
        {
            crate::linux_fw::apply_rules(settings, upstreams, allowed_entries)
        }
        #[cfg(target_os = "windows")]
        {
            crate::win_fw::apply_rules(settings, upstreams, allowed_entries)
        }
    }

    pub fn add_allowed_ips(ips: &[IpAddr]) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            crate::pf::add_table_ips(crate::pf::PF_TABLE_ALLOWED, ips)
        }
        #[cfg(target_os = "linux")]
        {
            crate::linux_fw::add_allowed_ips(ips)
        }
        #[cfg(target_os = "windows")]
        {
            crate::win_fw::add_allowed_ips(ips)
        }
    }

    pub fn flush() -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            crate::pf::flush_anchor()
        }
        #[cfg(target_os = "linux")]
        {
            crate::linux_fw::flush()
        }
        #[cfg(target_os = "windows")]
        {
            crate::win_fw::flush()
        }
    }

    pub fn flush_states() -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            crate::pf::flush_states()
        }
        #[cfg(target_os = "linux")]
        {
            // Linux OUTPUT chain enforces whitelist on every outbound packet without blanket ESTABLISHED
            Ok(())
        }
        #[cfg(target_os = "windows")]
        {
            // WFP ALE_AUTH_CONNECT enforces rules on connection auth and re-auth when filters change
            Ok(())
        }
    }
}

pub mod net {
    use super::*;

    pub fn detect_upstream_dns(fallback: &[IpAddr]) -> Vec<IpAddr> {
        #[cfg(target_os = "macos")]
        {
            crate::macos_net::detect_upstream_dns(fallback)
        }
        #[cfg(target_os = "linux")]
        {
            crate::linux_net::detect_upstream_dns(fallback)
        }
        #[cfg(target_os = "windows")]
        {
            crate::win_net::detect_upstream_dns(fallback)
        }
    }

    pub fn snapshot_all_dns() -> Result<Vec<DnsBackup>, String> {
        #[cfg(target_os = "macos")]
        {
            crate::macos_net::snapshot_all_dns()
        }
        #[cfg(target_os = "linux")]
        {
            crate::linux_net::snapshot_all_dns()
        }
        #[cfg(target_os = "windows")]
        {
            crate::win_net::snapshot_all_dns()
        }
    }

    pub fn switch_all_dns_to_local(backups: &[DnsBackup], local_dns_ip: &str) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            crate::macos_net::switch_all_dns_to_local(backups, local_dns_ip)
        }
        #[cfg(target_os = "linux")]
        {
            crate::linux_net::switch_all_dns_to_local(backups, local_dns_ip)
        }
        #[cfg(target_os = "windows")]
        {
            crate::win_net::switch_all_dns_to_local(backups, local_dns_ip)
        }
    }

    pub fn restore_all_dns(backups: &[DnsBackup]) -> Vec<String> {
        #[cfg(target_os = "macos")]
        {
            crate::macos_net::restore_all_dns(backups)
        }
        #[cfg(target_os = "linux")]
        {
            crate::linux_net::restore_all_dns(backups)
        }
        #[cfg(target_os = "windows")]
        {
            crate::win_net::restore_all_dns(backups)
        }
    }

    pub fn flush_dns_cache() {
        #[cfg(target_os = "macos")]
        {
            crate::macos_net::flush_dns_cache();
        }
        #[cfg(target_os = "linux")]
        {
            crate::linux_net::flush_dns_cache();
        }
        #[cfg(target_os = "windows")]
        {
            crate::win_net::flush_dns_cache();
        }
    }
}

pub mod sys {
    use super::*;

    pub fn install(explicit_user: Option<&str>) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            crate::install::install(explicit_user)
        }
        #[cfg(target_os = "linux")]
        {
            crate::linux_install::install(explicit_user)
        }
        #[cfg(target_os = "windows")]
        {
            crate::win_install::install(explicit_user)
        }
    }

    pub fn uninstall() -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            crate::install::uninstall()
        }
        #[cfg(target_os = "linux")]
        {
            crate::linux_install::uninstall()
        }
        #[cfg(target_os = "windows")]
        {
            crate::win_install::uninstall()
        }
    }

    pub fn recover(force_dhcp: bool) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            crate::install::recover(force_dhcp)
        }
        #[cfg(target_os = "linux")]
        {
            crate::linux_install::recover(force_dhcp)
        }
        #[cfg(target_os = "windows")]
        {
            crate::win_install::recover(force_dhcp)
        }
    }

    pub fn show_logs(lines: &str, follow: bool) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            crate::install::show_logs(lines, follow)
        }
        #[cfg(target_os = "linux")]
        {
            crate::linux_install::show_logs(lines, follow)
        }
        #[cfg(target_os = "windows")]
        {
            crate::win_install::show_logs(lines, follow)
        }
    }

    pub fn resolve_user_home(username: &str) -> PathBuf {
        #[cfg(target_os = "macos")]
        {
            crate::install::resolve_user_home(username)
                .unwrap_or_else(|| PathBuf::from(format!("/Users/{}", username)))
        }
        #[cfg(target_os = "linux")]
        {
            crate::linux_install::resolve_user_home(username)
                .unwrap_or_else(|| PathBuf::from(format!("/home/{}", username)))
        }
        #[cfg(target_os = "windows")]
        {
            crate::win_install::resolve_user_home(username)
        }
    }
}
