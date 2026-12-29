use super::VpnMode;
use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::services::ServiceAction;
use crate::system::control_service;
use crate::{l10n::tr, trf};

/// Immediately connects or disconnects the global VPN tunnel (does not alter boot setting).
pub fn set_vpn_active(active: bool, cfg: &AegisConfig, prefer_pkexec: bool) -> ActionOutcome {
    set_vpn_active_with_env(active, cfg, prefer_pkexec, &RealEnv)
}

pub fn set_vpn_active_with_env(
    active: bool,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    crate::watch_guard::begin_maintenance_window_with_env(
        25,
        if active {
            tr("Connecting the VPN")
        } else {
            tr("Disconnecting the VPN")
        },
        env,
    );
    let unit = format!("wg-quick@{}.service", cfg.warp_interface);
    let (verb, action) = if active {
        ("start", ServiceAction::Start)
    } else {
        ("stop", ServiceAction::Stop)
    };
    let action_id = if active {
        "vpn-connect"
    } else {
        "vpn-disconnect"
    }
    .to_string();

    let res = control_service(action, &unit, prefer_pkexec, env);
    if res.as_ref().is_ok_and(|out| out.success) {
        crate::choices::service_changed(&unit, verb, env);
    }
    match res {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: if active {
                format!("Global VPN connected ({unit} started).")
            } else {
                format!("Global VPN disconnected ({unit} stopped — direct routing active).")
            },
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Failed to {verb} {unit}: {}",
                if o.stderr.trim().is_empty() {
                    format!("exit code {}", o.code)
                } else {
                    o.stderr.trim().to_string()
                }
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Privilege elevation failed: {e}"),
        },
    }
}

/// Applies the high-level Global VPN policy (`GlobalAlwaysOn`, `OnDemand`, or `Disabled`).
pub fn apply_vpn_mode(mode: VpnMode, cfg: &AegisConfig, prefer_pkexec: bool) -> ActionOutcome {
    apply_vpn_mode_with_env(mode, cfg, prefer_pkexec, &RealEnv)
}

pub fn apply_vpn_mode_with_env(
    mode: VpnMode,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    crate::watch_guard::begin_maintenance_window_with_env(
        25,
        &trf!("Changing the VPN mode ({mode})", mode = mode.label()),
        env,
    );
    let unit = format!("wg-quick@{}.service", cfg.warp_interface);
    let action_id = format!("vpn-mode-{}", mode.id());

    let action = match mode {
        VpnMode::GlobalAlwaysOn => ServiceAction::EnableNow,
        VpnMode::OnDemand => ServiceAction::Disable,
        VpnMode::Disabled => ServiceAction::DisableNow,
    };

    let res = control_service(action, &unit, prefer_pkexec, env);
    if res.as_ref().is_ok_and(|out| out.success) {
        crate::choices::service_changed(&unit, action.systemctl_args(&unit)[0], env);
    }
    match res {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: format!("VPN mode updated to {}: {unit}.", mode.label()),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Failed setting VPN mode ({}): {}",
                mode.label(),
                if o.stderr.trim().is_empty() {
                    format!("exit code {}", o.code)
                } else {
                    o.stderr.trim().to_string()
                }
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Privilege elevation failed: {e}"),
        },
    }
}
