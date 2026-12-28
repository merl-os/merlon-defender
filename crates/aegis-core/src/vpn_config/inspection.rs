use super::cidr::parse_cidr_exceptions;
use super::discovery::{
    discover_desktop_apps, discover_flatpak_apps, discover_running_bypass_units,
};
use super::paths::sin_warp_path;
use super::{VPN_CIDRS_CONF_PATH, VpnLiveState, VpnMode};
use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use std::collections::BTreeSet;
use std::path::Path;

/// Inspects current live Global VPN (WireGuard/WARP) state and all configured exceptions.
pub fn inspect_vpn_state(cfg: &AegisConfig) -> VpnLiveState {
    inspect_vpn_state_with_env(cfg, &RealEnv)
}

pub fn inspect_vpn_state_with_env(cfg: &AegisConfig, env: &dyn SystemEnv) -> VpnLiveState {
    let service_unit = format!("wg-quick@{}.service", cfg.warp_interface);
    let active = env.service_is_active(&service_unit, false);
    let enabled_at_boot = env
        .run_cmd("systemctl", &["is-enabled", &service_unit])
        .map(|o| {
            let s = o.stdout.trim();
            s == "enabled" || s == "enabled-runtime" || s == "static"
        })
        .unwrap_or(false);
    let interface_up =
        env.path_exists(Path::new(&format!("/sys/class/net/{}", cfg.warp_interface)));

    let mode = if enabled_at_boot {
        VpnMode::GlobalAlwaysOn
    } else if active {
        VpnMode::OnDemand
    } else {
        VpnMode::Disabled
    };

    let bypass_slice_active = env.service_is_active(&cfg.bypass_slice, true);
    let home = env.home_dir();
    let sin_warp_available = env.path_exists(&sin_warp_path(&home))
        || env.path_exists(Path::new("/usr/local/bin/sin-warp"));

    let running_bypass_units = discover_running_bypass_units(cfg, env);
    let flatpak_apps = discover_flatpak_apps(cfg, &running_bypass_units, env);
    let flatpak_ids: BTreeSet<String> = flatpak_apps.iter().map(|a| a.app_id.clone()).collect();
    let desktop_apps = discover_desktop_apps(&flatpak_ids, env);

    let cidr_content = env
        .read_file(Path::new(VPN_CIDRS_CONF_PATH))
        .unwrap_or_default();
    let cidr_exceptions = parse_cidr_exceptions(&cidr_content);

    VpnLiveState {
        interface: cfg.warp_interface.clone(),
        service_unit,
        tunnel: super::inspect_tunnel(env),
        active,
        enabled_at_boot,
        interface_up,
        mode,
        bypass_slice: cfg.bypass_slice.clone(),
        bypass_slice_active,
        sin_warp_available,
        running_bypass_units,
        flatpak_apps,
        desktop_apps,
        cidr_exceptions,
    }
}
