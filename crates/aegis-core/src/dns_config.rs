mod apply;
mod filters;
mod inspect;
mod providers;
mod render;

pub use apply::{apply_dns_settings, apply_dns_settings_with_env};
pub use filters::FilterLevel;
pub use inspect::{inspect_dns_state, inspect_dns_state_with_env};
pub use providers::{DnsProvider, ProviderEndpoint};
pub use render::{NM_BLOCKY_DNS_CONF, render_blocky_config, render_resolved_dropin};
use serde::{Deserialize, Serialize};

/// High-level DNS operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsMode {
    /// Local Blocky DNS container (127.0.0.1:5354) with encrypted upstreams + HaGeZi filtering + cache.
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
            DnsMode::Blocky => "Blocky Local Proxy",
            DnsMode::DirectDot => "Direct DoT (No Blocky)",
            DnsMode::SystemDhcp => "System DHCP (ISP)",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            DnsMode::Blocky => {
                "Encrypted DNS + HaGeZi ad/tracker/malware filtering + local caching"
            }
            DnsMode::DirectDot => {
                "Disables Blocky cleanly and routes encrypted DoT via systemd-resolved (never breaks internet)"
            }
            DnsMode::SystemDhcp => {
                "Disables Blocky and uses router/ISP DNS automatically (useful for captive portals)"
            }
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
            DnsProtocol::DohAndDot => "DoH + DoT (Parallel Best)",
            DnsProtocol::DohOnly => "DoH Only (HTTPS 443)",
            DnsProtocol::DotOnly => "DoT Only (TLS 853)",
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSettings {
    pub mode: DnsMode,
    pub protocol: DnsProtocol,
    pub provider: DnsProvider,
    pub filter_level: FilterLevel,
    pub log_privacy: bool,
    pub ede_enabled: bool,
}

impl Default for DnsSettings {
    fn default() -> Self {
        Self {
            mode: DnsMode::Blocky,
            protocol: DnsProtocol::DohAndDot,
            provider: DnsProvider::Quad9AndDns4Eu,
            filter_level: FilterLevel::ProPlus,
            log_privacy: false,
            ede_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsLiveState {
    pub settings: DnsSettings,
    pub blocky_service_active: bool,
    pub blocky_blocking_enabled: Option<bool>,
    pub resolved_active: bool,
    pub active_resolved_dns: String,
    pub blocky_config_present: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockyStatus {
    Stopped,
    Filtering,
    Paused,
    /// The service is running but the blocking setting could not be read.
    ActiveUnknown,
}

impl DnsLiveState {
    pub fn blocky_status(&self) -> BlockyStatus {
        match (self.blocky_service_active, self.blocky_blocking_enabled) {
            (false, _) => BlockyStatus::Stopped,
            (true, Some(true)) => BlockyStatus::Filtering,
            (true, Some(false)) => BlockyStatus::Paused,
            (true, None) => BlockyStatus::ActiveUnknown,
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
                resolved_active: false,
                active_resolved_dns: String::new(),
                blocky_config_present: false,
            };
            assert_eq!(state.blocky_status(), status);
            state.blocky_service_active = false;
            assert_eq!(state.blocky_status(), BlockyStatus::Stopped);
        }
    }
}
