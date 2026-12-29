mod apply;
mod filters;
mod inspect;
pub(crate) mod pause;
mod providers;
mod render;
mod validate;

use crate::l10n::tr;
pub use apply::{
    allow_domain, allow_domain_with_env, apply_dns_filtering, apply_dns_filtering_with_env,
    apply_dns_resolution, apply_dns_resolution_with_env, apply_dns_settings,
    apply_dns_settings_with_env, apply_dns_settings_with_scope,
    apply_dns_settings_with_scope_and_env,
};
pub use filters::{CuratedBlocklist, DnsFilteringSettings, FilterProvider, THREAT_INTEL_TIF_URL};
pub use inspect::{inspect_dns_state, inspect_dns_state_with_env};
pub use providers::{
    CuratedDnsProvider, CustomUpstream, DnsUpstream, ProviderEndpoint, ResolvedEndpoint,
};
pub use render::{
    NM_BLOCKY_DNS_CONF, render_allowlist_file, render_blocky_config, render_resolved_dropin,
};
use serde::{Deserialize, Serialize};
pub use validate::{
    MAX_CUSTOM_LISTS, MAX_DOMAIN_ENTRIES, validate_dns_settings, validate_domain_entry,
    validate_public_https_url, validate_public_ipv4, validate_tls_hostname,
};

/// High-level DNS operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsMode {
    /// Local Blocky DNS container (127.0.0.1:5354) with encrypted upstreams, caching & optional filtering.
    Blocky,
    /// Blocky disabled: `systemd-resolved` sends DNS-over-TLS (port 853) directly to the selected provider.
    DirectDot,
    /// Blocky disabled: standard router/ISP DHCP DNS (for captive portals or troubleshooting).
    SystemDhcp,
}

impl DnsMode {
    pub const ALL: &'static [DnsMode] = &[DnsMode::Blocky, DnsMode::DirectDot, DnsMode::SystemDhcp];

    pub fn id(self) -> &'static str {
        match self {
            DnsMode::Blocky => "blocky",
            DnsMode::DirectDot => "direct-dot",
            DnsMode::SystemDhcp => "dhcp",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            DnsMode::Blocky => tr("Local Blocky proxy (recommended)"),
            DnsMode::DirectDot => tr("Direct DoT with systemd-resolved"),
            DnsMode::SystemDhcp => tr("DHCP of the router / ISP (not encrypted)"),
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            DnsMode::Blocky => tr(
                "Encrypted DNS (DoH/DoT), local cache and optional domain filtering without depending on the router",
            ),
            DnsMode::DirectDot => tr(
                "Turns Blocky off safely and encrypts your lookups with TLS (port 853) from systemd-resolved",
            ),
            DnsMode::SystemDhcp => tr(
                "Turns Blocky off and uses the automatic DNS of the local network (useful for captive portals or diagnosis)",
            ),
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "blocky" | "on" | "enabled" => Some(DnsMode::Blocky),
            "direct-dot" | "dot" | "direct" | "resolved" => Some(DnsMode::DirectDot),
            "dhcp" | "system" | "system-dhcp" | "isp" => Some(DnsMode::SystemDhcp),
            _ => None,
        }
    }
}

/// Encrypted transport protocol used by Blocky for upstream queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsProtocol {
    /// Both DNS-over-HTTPS (443) and DNS-over-TLS (853) with `parallel_best`.
    DohAndDot,
    /// DNS-over-HTTPS (443) only — works even when networks block port 853.
    DohOnly,
    /// DNS-over-TLS (853) only.
    DotOnly,
}

impl DnsProtocol {
    pub const ALL: &'static [DnsProtocol] = &[
        DnsProtocol::DohAndDot,
        DnsProtocol::DohOnly,
        DnsProtocol::DotOnly,
    ];

    pub fn id(self) -> &'static str {
        match self {
            DnsProtocol::DohAndDot => "doh-dot",
            DnsProtocol::DohOnly => "doh",
            DnsProtocol::DotOnly => "dot",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            DnsProtocol::DohAndDot => tr("DoH + DoT (the fastest in parallel)"),
            DnsProtocol::DohOnly => tr("Only DoH (HTTPS · port 443)"),
            DnsProtocol::DotOnly => tr("Only DoT (TLS · port 853)"),
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "doh-dot" | "doh+dot" | "both" | "auto" => Some(DnsProtocol::DohAndDot),
            "doh" | "https" | "doh-only" => Some(DnsProtocol::DohOnly),
            "dot" | "tls" | "dot-only" => Some(DnsProtocol::DotOnly),
            _ => None,
        }
    }
}

/// Scope of a privileged DNS configuration change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsApplyScope {
    /// Update Blocky, systemd-resolved, and NetworkManager together.
    Full,
    /// Apply DNS resolution & transport changes (preserving filtering preferences).
    ResolutionOnly,
    /// Apply filtering & domain lists inside Blocky without restarting resolved/NetworkManager.
    FilteringOnly,
    /// Update `/etc/blocky/allowlist.txt` and restart Blocky without restarting networking.
    AllowlistOnly,
}

/// What an administrator is asked to change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum DnsChange {
    Settings {
        settings: DnsSettings,
        scope: DnsApplyScope,
    },
    Filter(pause::FilterChange),
}

/// Independent DNS resolution, transport & privacy settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsResolutionSettings {
    pub mode: DnsMode,
    pub protocol: DnsProtocol,
    pub upstream: DnsUpstream,
    pub log_privacy: bool,
    pub ede_enabled: bool,
}

impl Default for DnsResolutionSettings {
    fn default() -> Self {
        Self {
            mode: DnsMode::Blocky,
            protocol: DnsProtocol::DohAndDot,
            upstream: DnsUpstream::default(),
            log_privacy: false,
            ede_enabled: true,
        }
    }
}

/// Complete DNS & Filtering configuration composed of two independent sections.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSettings {
    pub resolution: DnsResolutionSettings,
    pub filtering: DnsFilteringSettings,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockingRuntimeInfo {
    pub enabled: bool,
    pub auto_enable_in_secs: Option<u64>,
    pub disabled_groups: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedRuntimeInfo {
    pub global_dns: Vec<String>,
    pub leaked_links: Vec<String>,
    pub nm_leak_protection: bool,
    pub query_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentBlockedDomain {
    pub timestamp: String,
    pub domain: String,
    pub reason: String,
    pub group: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsLiveState {
    pub settings: DnsSettings,
    pub blocky_service_active: bool,
    pub blocky_blocking_enabled: Option<bool>,
    pub blocky_runtime: Option<BlockingRuntimeInfo>,
    pub resolved_active: bool,
    pub active_resolved_dns: String,
    pub resolved_runtime: ResolvedRuntimeInfo,
    pub blocky_config_present: bool,
    pub recent_blocked: Vec<RecentBlockedDomain>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockyStatus {
    Stopped,
    /// Blocky is running as an encrypted DNS proxy, with local domain filtering intentionally off.
    Disabled,
    Filtering,
    Paused,
    /// The service is running with filtering configured, but the API status could not be read.
    ActiveUnknown,
}

impl DnsLiveState {
    pub fn blocky_status(&self) -> BlockyStatus {
        if !self.blocky_service_active {
            return BlockyStatus::Stopped;
        }
        if !self.settings.filtering.has_active_sources() {
            return BlockyStatus::Disabled;
        }
        match self.blocky_blocking_enabled {
            Some(true) => BlockyStatus::Filtering,
            Some(false) => BlockyStatus::Paused,
            None => BlockyStatus::ActiveUnknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stopped_service_takes_precedence_over_blocking_setting() {
        for (setting, status) in [
            (None, BlockyStatus::ActiveUnknown),
            (Some(false), BlockyStatus::Paused),
            (Some(true), BlockyStatus::Filtering),
        ] {
            let mut state = DnsLiveState {
                settings: DnsSettings::default(),
                blocky_service_active: true,
                blocky_blocking_enabled: setting,
                blocky_runtime: None,
                resolved_active: false,
                active_resolved_dns: String::new(),
                resolved_runtime: ResolvedRuntimeInfo::default(),
                blocky_config_present: false,
                recent_blocked: Vec::new(),
            };
            assert_eq!(state.blocky_status(), status);
            state.blocky_service_active = false;
            assert_eq!(state.blocky_status(), BlockyStatus::Stopped);
        }
    }

    #[test]
    fn active_blocky_without_filtering_reports_disabled() {
        let mut settings = DnsSettings::default();
        settings.filtering.enabled = false;
        let state = DnsLiveState {
            settings,
            blocky_service_active: true,
            blocky_blocking_enabled: Some(true),
            blocky_runtime: None,
            resolved_active: true,
            active_resolved_dns: "127.0.0.1:5354".into(),
            resolved_runtime: ResolvedRuntimeInfo::default(),
            blocky_config_present: true,
            recent_blocked: Vec::new(),
        };
        assert_eq!(state.blocky_status(), BlockyStatus::Disabled);
    }
}
