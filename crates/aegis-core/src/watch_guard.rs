//! Watchdog coordination primitives:
//! 1. **Boot warm-up detection (`inspect_boot_state`)**: checks `systemctl is-system-running`
//!    (`initializing` / `starting`) and `/proc/uptime` so `aegis-watchd` knows when the OS is
//!    still bringing up network/VPN/container services and avoids false boot-time alerts.
//! 2. **Maintenance lease (`begin_maintenance_window` / `active_maintenance_window`)**: a short
//!    atomic lease in `$XDG_RUNTIME_DIR/aegis-maintenance.json` set whenever Aegis GUI/CLI
//!    intentionally restarts services or applies configuration changes (DNS, VPN, OpenSnitch,
//!    systemd services, quick actions), so `aegis-watchd` debounces and syncs cleanly without
//!    firing false degradation/recovery notifications.

use crate::env::{RealEnv, SystemEnv};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Default post-boot stabilization window (seconds) during which transient service startup
/// states do not trigger shield degradation notifications.
pub const DEFAULT_BOOT_GRACE_SECS: u64 = 90;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MaintenanceWindow {
    pub until_unix: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootState {
    pub booting: bool,
    pub systemd_state: String,
    pub uptime_secs: u64,
    pub grace_remaining_secs: u64,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn maintenance_file_path_with_env(env: &dyn SystemEnv) -> PathBuf {
    if let Some(rt) = env.env_var("XDG_RUNTIME_DIR").filter(|s| !s.is_empty()) {
        return PathBuf::from(rt).join("aegis-maintenance.json");
    }
    PathBuf::from(format!("/tmp/aegis-maintenance-{}.json", env.uid()))
}

/// Starts or extends a maintenance silence window for `duration_secs` while Aegis applies
/// an intentional configuration/service change.
pub fn begin_maintenance_window(duration_secs: u64, reason: &str) {
    begin_maintenance_window_with_env(duration_secs, reason, &RealEnv);
}

pub fn begin_maintenance_window_with_env(duration_secs: u64, reason: &str, env: &dyn SystemEnv) {
    if env.is_container_mode() {
        return;
    }
    let now = now_unix_secs();
    let requested_until = now.saturating_add(duration_secs.max(5));

    // Never shorten an already-active longer maintenance window
    let existing_until = active_maintenance_window_with_env(env)
        .map(|w| w.until_unix)
        .unwrap_or(0);
    let win = MaintenanceWindow {
        until_unix: requested_until.max(existing_until),
        reason: reason.to_string(),
    };

    let path = maintenance_file_path_with_env(env);
    let real_path = env.resolve_path(&path);
    if let Some(parent) = real_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(txt) = serde_json::to_string(&win) {
        let tmp = real_path.with_extension("json.tmp");
        if fs::write(&tmp, format!("{txt}\n")).is_ok() {
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
            let _ = fs::rename(&tmp, &real_path);
        }
    }
}

/// Returns `Some(MaintenanceWindow)` if an intentional Aegis configuration change is active.
pub fn active_maintenance_window() -> Option<MaintenanceWindow> {
    active_maintenance_window_with_env(&RealEnv)
}

pub fn active_maintenance_window_with_env(env: &dyn SystemEnv) -> Option<MaintenanceWindow> {
    let path = maintenance_file_path_with_env(env);
    let txt = env.read_file(&path).ok()?;
    let win: MaintenanceWindow = serde_json::from_str(&txt).ok()?;
    let now = now_unix_secs();
    if now < win.until_unix {
        Some(win)
    } else {
        // Clean up expired lease file quietly
        let _ = env.remove_path(&path);
        None
    }
}

/// Pure evaluator for boot stabilization logic (unit-testable).
pub fn evaluate_boot_state(systemd_state: &str, uptime_secs: u64, grace_secs: u64) -> BootState {
    let st = systemd_state.trim().to_lowercase();
    let systemd_starting = matches!(st.as_str(), "initializing" | "starting");
    let grace_remaining_secs = grace_secs.saturating_sub(uptime_secs);
    let booting = systemd_starting || grace_remaining_secs > 0;
    BootState {
        booting,
        systemd_state: if st.is_empty() { "unknown".into() } else { st },
        uptime_secs,
        grace_remaining_secs,
    }
}

pub fn inspect_boot_state() -> BootState {
    inspect_boot_state_with_env(&RealEnv)
}

pub fn inspect_boot_state_with_env(env: &dyn SystemEnv) -> BootState {
    if env.is_container_mode() {
        return evaluate_boot_state(
            "running",
            DEFAULT_BOOT_GRACE_SECS + 1,
            DEFAULT_BOOT_GRACE_SECS,
        );
    }

    let uptime_secs = env
        .read_file_trimmed(Path::new("/proc/uptime"))
        .and_then(|s| s.split_whitespace().next().map(|v| v.to_string()))
        .and_then(|v| v.parse::<f64>().ok())
        .map(|f| f.max(0.0) as u64)
        .unwrap_or(DEFAULT_BOOT_GRACE_SECS + 1);

    // Note: `systemctl is-system-running` exits non-zero for `starting`/`degraded`, so read stdout regardless of exit code.
    let systemd_state = env
        .run_cmd("systemctl", &["is-system-running"])
        .ok()
        .map(|o| o.stdout.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into());

    evaluate_boot_state(&systemd_state, uptime_secs, DEFAULT_BOOT_GRACE_SECS)
}
