mod applications;
mod cidr;
mod connection;
mod discovery;
mod inspection;
mod paths;
mod profile;
mod tunnel;
mod validation;
mod warp;
pub(crate) use applications::ensure_bypass_slice;
pub(crate) use cidr::render_cidr_systemd_service;
pub(crate) use discovery::desktop_entry;
pub(crate) use tunnel::{inspect as inspect_tunnel, install as install_tunnel};

pub use applications::{
    set_desktop_vpn_bypass, set_desktop_vpn_bypass_with_env, set_flatpak_vpn_bypass,
    set_flatpak_vpn_bypass_with_env,
};
pub use cidr::{
    add_cidr_vpn_bypass, add_cidr_vpn_bypass_with_env, parse_cidr_exceptions,
    remove_cidr_vpn_bypass, remove_cidr_vpn_bypass_with_env, render_cidr_conf,
    render_cidr_nft_table,
};
pub use connection::{
    apply_vpn_mode, apply_vpn_mode_with_env, set_vpn_active, set_vpn_active_with_env,
};
pub use inspection::{inspect_vpn_state, inspect_vpn_state_with_env};
pub use paths::{
    flatpak_slice_dropin_dir, flatpak_slice_dropin_path, sin_warp_path, vpnbypass_slice_path,
};
pub use profile::{ImportedProfile, VpnSource, VpnTunnel, WireGuardProfile};
pub use validation::{normalize_ipv4_cidr, validate_desktop_filename, validate_flatpak_id};
pub use warp::{WARP_TERMS_URL, register_warp, require_warp_terms, warp_available};

use serde::{Deserialize, Serialize};

pub const VPN_CIDRS_CONF_PATH: &str = "/etc/aegis/vpn-bypass-cidrs.conf";
pub const VPN_CIDRS_NFT_PATH: &str = "/etc/nftables.d/aegis-vpn-cidrs.nft";
pub const VPN_CIDRS_SERVICE_PATH: &str = "/etc/systemd/system/aegis-vpn-cidrs.service";
pub const VPN_BYPASS_FWMARK: &str = "0xca6c";

/// High-level global VPN policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VpnMode {
    /// Global VPN active now AND auto-started at boot (`wg-quick@warp.service` enabled + active).
    GlobalAlwaysOn,
    /// Manual on-demand mode: does NOT auto-start at boot; user toggles Connect/Disconnect freely.
    OnDemand,
    /// Global VPN disabled (`wg-quick@warp.service` stopped and disabled at boot).
    Disabled,
}

impl VpnMode {
    pub const ALL: &'static [VpnMode] = &[
        VpnMode::GlobalAlwaysOn,
        VpnMode::OnDemand,
        VpnMode::Disabled,
    ];

    pub fn id(self) -> &'static str {
        match self {
            VpnMode::GlobalAlwaysOn => "global",
            VpnMode::OnDemand => "on-demand",
            VpnMode::Disabled => "disabled",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            VpnMode::GlobalAlwaysOn => "Global VPN (Always On)",
            VpnMode::OnDemand => "On-Demand (Manual)",
            VpnMode::Disabled => "VPN Disabled (Direct)",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            VpnMode::GlobalAlwaysOn => {
                "Auto-connects at boot and routes all system traffic through WireGuard/WARP except listed exceptions"
            }
            VpnMode::OnDemand => {
                "Does not auto-start at boot — connect or disconnect the global VPN manually whenever needed"
            }
            VpnMode::Disabled => {
                "Stops the tunnel and disables auto-start at boot (all apps use direct ISP routing)"
            }
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "global" | "always" | "always-on" | "on" | "enabled" => Some(VpnMode::GlobalAlwaysOn),
            "on-demand" | "manual" | "ondemand" => Some(VpnMode::OnDemand),
            "disabled" | "off" | "none" | "direct" => Some(VpnMode::Disabled),
            _ => None,
        }
    }
}

/// An installed Flatpak application and its VPN split-tunnel exception status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnAppEntry {
    pub app_id: String,
    pub name: String,
    /// True when `~/.config/systemd/user/app-flatpak-<id>-.scope.d/10-slice.conf` routes it to `vpnbypass.slice`.
    pub bypassed: bool,
    /// True when an active scope for this app is currently running inside `vpnbypass.slice`.
    pub running_in_bypass: bool,
}

/// A native (non-Flatpak) `.desktop` launcher entry in user space and its `sin-warp` status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnDesktopEntry {
    pub desktop_file: String,
    pub name: String,
    pub bypassed: bool,
}

/// A destination IPv4 / CIDR subnet exempted from the global VPN tunnel via nftables fwmark `0xca6c`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnCidrException {
    pub cidr: String,
    pub label: String,
}

/// Complete live snapshot of Global VPN status and configured exceptions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnLiveState {
    pub interface: String,
    pub service_unit: String,
    /// Which VPN it is, if it was set up from here.
    pub tunnel: Option<VpnTunnel>,
    pub active: bool,
    pub enabled_at_boot: bool,
    pub interface_up: bool,
    pub mode: VpnMode,
    pub bypass_slice: String,
    pub bypass_slice_active: bool,
    pub sin_warp_available: bool,
    pub running_bypass_units: Vec<String>,
    pub flatpak_apps: Vec<VpnAppEntry>,
    pub desktop_apps: Vec<VpnDesktopEntry>,
    pub cidr_exceptions: Vec<VpnCidrException>,
}

impl VpnLiveState {
    pub fn bypassed_flatpak_count(&self) -> usize {
        self.flatpak_apps.iter().filter(|a| a.bypassed).count()
    }

    pub fn bypassed_desktop_count(&self) -> usize {
        self.desktop_apps.iter().filter(|a| a.bypassed).count()
    }

    pub fn total_exception_count(&self) -> usize {
        self.bypassed_flatpak_count() + self.bypassed_desktop_count() + self.cidr_exceptions.len()
    }
}
