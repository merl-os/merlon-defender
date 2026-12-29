//! Watchdog coordination primitives:
//! 1. **Boot warm-up detection (`inspect_boot_state`)**: checks `systemctl is-system-running`
//!    (`initializing` / `starting`) and `/proc/uptime` so `aegis-watchd` knows when the OS is
//!    still bringing up network/VPN/container services and avoids false boot-time alerts.
//! 2. **Suspend/resume detection (`ResumeDetector`)**: compares `CLOCK_MONOTONIC` (`Instant`)
//!    against `/proc/uptime` (`CLOCK_BOOTTIME`) to open a shared stabilization window on wake.
//! 3. **Maintenance lease (`begin_maintenance_window` / `active_maintenance_window`)**: a short
//!    atomic lease in `$XDG_RUNTIME_DIR/aegis-maintenance.json` set whenever Aegis GUI/CLI
//!    intentionally restarts services, applies configuration changes, or stabilizes after wake.
//! 4. **Declarative debounce policy (`check_debounce_secs`)**: central per-check confirmation
//!    durations for live watchdog transitions.

use crate::env::{RealEnv, SystemEnv};
use crate::l10n::{mark, tr};
use crate::model::{CheckResult, Severity};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Default post-boot stabilization window (seconds) during which transient service startup
/// states do not trigger shield degradation notifications.
pub const DEFAULT_BOOT_GRACE_SECS: u64 = 90;

/// Default post-suspend stabilization window (seconds) after waking from sleep.
pub const DEFAULT_RESUME_GRACE_SECS: u64 = 90;

/// Minimum delta between `CLOCK_BOOTTIME` and `CLOCK_MONOTONIC` treated as a suspend/resume jump.
pub const RESUME_SLEEP_THRESHOLD_SECS: f64 = 5.0;

/// Longest maintenance window. Any program of the account can write the file, and one without an end
/// would silence the monitor.
pub const MAX_MAINTENANCE_SECS: u64 = 600;

/// Default confirmation debounce (seconds) before a shield degradation fires a notification.
pub const DEFAULT_DEBOUNCE_SECS: u64 = 12;

/// Extended debounce (seconds) for transient Chrony NTS sync/reachability warnings.
pub const CHRONY_SYNC_DEBOUNCE_SECS: u64 = 300;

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
    let requested_until = now.saturating_add(duration_secs.clamp(5, MAX_MAINTENANCE_SECS));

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

/// Reason of the window opened after waking from sleep.
pub const RESUMING: &str = mark("Settling the network and the services after resuming");

/// Starts or extends a post-suspend stabilization window so transient network/VPN/Chrony
/// transitions after waking from sleep do not trigger false alerts.
pub fn begin_resume_grace_window(duration_secs: u64) {
    begin_resume_grace_window_with_env(duration_secs, &RealEnv);
}

pub fn begin_resume_grace_window_with_env(duration_secs: u64, env: &dyn SystemEnv) {
    begin_maintenance_window_with_env(duration_secs, tr(RESUMING), env);
}

/// Declarative per-check debounce duration (in seconds) before `aegis-watchd` notifies
/// a live degradation.
pub fn check_debounce_secs(check: &CheckResult) -> u64 {
    match check.id.as_str() {
        "chrony-nts"
            if check.status == Severity::Warn && !check.detail.contains("not using NTS") =>
        {
            CHRONY_SYNC_DEBOUNCE_SECS
        }
        _ => DEFAULT_DEBOUNCE_SECS,
    }
}

/// Reads Linux `/proc/uptime` (column 1 = `CLOCK_BOOTTIME`, which includes suspend duration).
pub fn read_boottime_secs_with_env(env: &dyn SystemEnv) -> Option<f64> {
    env.read_file_trimmed(Path::new("/proc/uptime"))
        .and_then(|s| s.split_whitespace().next().map(str::to_string))
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|f| f.is_finite() && *f >= 0.0)
}

/// Detects system suspend/resume transitions without root or D-Bus by comparing
/// `CLOCK_MONOTONIC` (`Instant`, pauses during suspend) against `/proc/uptime`
/// (`CLOCK_BOOTTIME`, keeps ticking during suspend).
#[derive(Debug, Default)]
pub struct ResumeDetector {
    last_sample: Option<(f64, f64)>,
    origin: Option<Instant>,
}

impl ResumeDetector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pure evaluator: given current `(monotonic_secs, boottime_secs)`, returns
    /// `Some(suspended_secs)` when the suspend gap exceeds `RESUME_SLEEP_THRESHOLD_SECS`.
    pub fn observe_sample(&mut self, monotonic_secs: f64, boottime_secs: f64) -> Option<u64> {
        if !monotonic_secs.is_finite() || !boottime_secs.is_finite() {
            return None;
        }
        let prev = self.last_sample.replace((monotonic_secs, boottime_secs))?;
        let d_mono = (monotonic_secs - prev.0).max(0.0);
        let d_boot = (boottime_secs - prev.1).max(0.0);
        let suspended = d_boot - d_mono;
        (suspended >= RESUME_SLEEP_THRESHOLD_SECS).then(|| suspended.round() as u64)
    }

    /// Samples the live monotonic clock and `/proc/uptime`, returning the detected
    /// sleep duration in seconds when a wake-from-suspend just occurred.
    pub fn check_resume(&mut self) -> Option<u64> {
        self.check_resume_with_env(&RealEnv)
    }

    pub fn check_resume_with_env(&mut self, env: &dyn SystemEnv) -> Option<u64> {
        if env.is_container_mode() {
            return None;
        }
        let boottime = read_boottime_secs_with_env(env)?;
        let origin = *self.origin.get_or_insert_with(Instant::now);
        let monotonic = origin.elapsed().as_secs_f64();
        self.observe_sample(monotonic, boottime)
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
    if (now + 1..=now + MAX_MAINTENANCE_SECS).contains(&win.until_unix) {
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

    let uptime_secs = read_boottime_secs_with_env(env)
        .map(|f| f as u64)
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
