//! `aegis-watchd` — Distro Background Health, Driver-Sync & Update Watchdog.
//!
//! Monitors silently in user space and sends deduplicated KDE desktop notifications for:
//!   1. Staged OS updates (`rpm-ostree` / `bootc`) ready for next reboot (with security advisory count)
//!   2. Background Flatpak app/runtime updates completed (listing updated apps & restart hint)
//!   3. NVIDIA host driver <-> Flatpak `GL.nvidia-*` runtime mismatches (plus auto-sync trigger!)
//!   4. Podman container image updates (e.g. Blocky updated in background)
//!   5. Real-time Aegis Security Shield degradations & recoveries (Warn / Critical transitions)
//!   6. Sensitive unprotected Flatpak encryption suggestions (with "Encrypt" / "Don't remind me" actions)
//!
//! It also asks about the connections that the firewall does not know, in a window of its own.

mod alerts;
mod boot;
mod firewall;
mod network;
mod notifications;
mod popups;
mod privacy_tasks;
mod shields;
mod startup;
mod state;
mod tray;
mod unlock;
mod updates;
mod vaults;
use crate::alerts::check_edr_alerts;
use crate::alerts::check_persistence_fim;
use crate::alerts::protect_autostart;
use crate::privacy_tasks::check_bluetooth_auto_off;
use crate::privacy_tasks::spawn_clipboard_autoclear_loop;
use crate::privacy_tasks::spawn_vault_monitor_loop;
use crate::shields::check_shield_transitions;
use crate::state::WatchState;
use crate::state::load_state;
use crate::state::save_state;
use crate::tray::TrayHandle;
use crate::tray::TraySnapshot;
use crate::updates::check_blocky_container_update;
use crate::updates::check_flatpak_updates;
use crate::updates::check_nvidia_flatpak_sync;
use crate::updates::check_ostree_staged;
use crate::vaults::check_flatpak_vault_suggestions;
use aegis_core::AegisEngine;
use aegis_core::model::Severity;
use aegis_core::privacy;
use aegis_core::shields::vaults::load_vault_state;
use aegis_core::watch_guard;
use aegis_core::{l10n::tr, trf};
use std::collections::BTreeMap;
use std::thread;
use std::time::Duration;
use std::time::Instant;

fn run_once(
    engine: &AegisEngine,
    state: &mut WatchState,
    bt_idle_since: &mut Option<Instant>,
    pending_degradations: &mut BTreeMap<String, (Severity, Instant)>,
    resume_detector: &mut watch_guard::ResumeDetector,
    tray: Option<&TrayHandle>,
    interactive: bool,
) -> Duration {
    if resume_detector.check_resume().is_some() {
        watch_guard::begin_resume_grace_window(watch_guard::DEFAULT_RESUME_GRACE_SECS);
    }

    let boot = watch_guard::inspect_boot_state();
    let maint = watch_guard::active_maintenance_window();
    let suppress_shield_alerts = boot.booting || maint.is_some();

    let transient_status = if let Some(ref m) = maint {
        if m.reason == tr(watch_guard::RESUMING) {
            Some(format!("{}…", m.reason))
        } else {
            Some(trf!("Applying a change: {reason}…", reason = m.reason))
        }
    } else if boot.booting {
        if boot.grace_remaining_secs > 0 {
            Some(trf!(
                "Starting the system ({seconds}s)…",
                seconds = boot.grace_remaining_secs
            ))
        } else {
            Some(tr("Starting the system services…").into())
        }
    } else {
        None
    };

    // EDR real-time threat alerts are NEVER suppressed during boot or maintenance
    let (edr_alert_count, last_alert_summary) = check_edr_alerts(state, interactive);
    check_persistence_fim(state, interactive);
    protect_autostart(state);
    check_ostree_staged(state, interactive);
    check_nvidia_flatpak_sync(state, interactive);
    check_flatpak_updates(state, interactive);
    check_blocky_container_update(state, interactive);
    let (reviews, status, has_pending) = check_shield_transitions(
        engine,
        state,
        pending_degradations,
        suppress_shield_alerts,
        interactive,
    );
    check_flatpak_vault_suggestions(engine, state, interactive);
    let priv_cfg = privacy::load_privacy_config();
    let mut bt =
        (tray.is_some() || priv_cfg.bluetooth_auto_off_mins != 0).then(privacy::inspect_bluetooth);
    check_bluetooth_auto_off(bt_idle_since, priv_cfg.bluetooth_auto_off_mins, bt.as_mut());

    if let (Some(tray_handle), Some(bt)) = (tray, bt) {
        let vst = load_vault_state(&engine.config);
        let open_vault_names = vst
            .as_ref()
            .map(|v| {
                v.vaults
                    .iter()
                    .filter(|e| e.open)
                    .map(|e| e.name.clone())
                    .collect()
            })
            .unwrap_or_default();
        let vault_autolock_enabled = vst.as_ref().map(|v| v.autolock_enabled).unwrap_or(true);
        tray_handle.update(TraySnapshot {
            reviews,
            status,
            edr_alert_count,
            last_alert_summary,
            open_vault_names,
            vault_autolock_enabled,
            transient_status,
            bluetooth_available: bt.available,
            bluetooth_powered: bt.powered,
            clipboard_autoclear_secs: priv_cfg.clipboard_autoclear_secs,
        });
    }

    // Only mark baseline initialized once boot warm-up is over
    if !boot.booting {
        state.initialized = true;
    }
    save_state(state);

    // Rapid 15s cadence while booting, applying changes, or confirming a debounced degradation
    if suppress_shield_alerts || has_pending {
        Duration::from_secs(15)
    } else {
        Duration::from_secs(60)
    }
}

#[cfg(target_env = "gnu")]
unsafe extern "C" {
    fn mallopt(option: i32, value: i32) -> i32;
    fn malloc_trim(keep: usize) -> i32;
}

/// This is always running. Without it, each of its threads would keep for itself the memory that
/// it needed once.
fn share_memory_between_threads() {
    #[cfg(target_env = "gnu")]
    unsafe {
        const M_ARENA_MAX: i32 = -8;
        mallopt(M_ARENA_MAX, 2);
    }
}

/// Gives back to the system what the last round has left free.
fn give_memory_back() {
    #[cfg(target_env = "gnu")]
    unsafe {
        malloc_trim(0);
    }
}

fn main() {
    share_memory_between_threads();
    let args: Vec<String> = std::env::args().collect();
    let once = args.iter().any(|a| a == "--once");

    let engine = AegisEngine::default();
    let mut state = load_state();
    let mut bt_idle_since: Option<Instant> = None;
    let mut pending_degradations: BTreeMap<String, (Severity, Instant)> = BTreeMap::new();
    let mut resume_detector = watch_guard::ResumeDetector::new();

    if once {
        let _ = run_once(
            &engine,
            &mut state,
            &mut bt_idle_since,
            &mut pending_degradations,
            &mut resume_detector,
            None,
            false,
        );
        return;
    }

    // Spawn native KDE Plasma System Tray icon (StatusNotifierItem + DBusMenu) immediately
    let tray = tray::spawn_tray();

    // It has to be waiting before the desktop starts the login entries
    let config = engine.config.clone();
    thread::spawn(move || startup::watch(config));

    // Start integrated Vault Monitor & Auto-Lock loop immediately so vault state is live from second 0
    spawn_vault_monitor_loop(engine.config.clone(), tray.clone());
    let config = engine.config.clone();
    thread::spawn(move || network::watch(config));
    unlock::spawn();
    thread::spawn(firewall::watch);

    // Before the desktop starts the login entries
    protect_autostart(&mut state);

    // Small startup delay on login so KDE notification daemon is ready
    thread::sleep(Duration::from_secs(5));
    spawn_clipboard_autoclear_loop();
    thread::spawn(boot::watch);

    loop {
        let next_sleep = run_once(
            &engine,
            &mut state,
            &mut bt_idle_since,
            &mut pending_degradations,
            &mut resume_detector,
            Some(&tray),
            true,
        );
        give_memory_back();
        thread::sleep(next_sleep);
    }
}
