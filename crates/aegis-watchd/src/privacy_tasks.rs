use crate::notifications::notify;
use crate::notifications::notify_page;
use crate::tray::TrayHandle;
use aegis_core::config::AegisConfig;
use aegis_core::env::RealEnv;
use aegis_core::privacy;
use aegis_core::vault_monitor::VaultMonitorEngine;
use aegis_core::{l10n::tr, trf};
use std::thread;
use std::time::Duration;
use std::time::Instant;

/// 9. Bluetooth on-demand auto-off when powered on with 0 connected devices.
pub(super) fn check_bluetooth_auto_off(
    bt_idle_since: &mut Option<Instant>,
    minutes: u64,
    status: Option<&mut privacy::BluetoothStatus>,
) {
    let Some(status) = status.filter(|_| minutes != 0) else {
        *bt_idle_since = None;
        return;
    };
    if !status.available || !status.powered || !status.connected_devices.is_empty() {
        *bt_idle_since = None;
        return;
    }

    let now = Instant::now();
    let started = bt_idle_since.get_or_insert(now);
    let threshold = Duration::from_secs(minutes.saturating_mul(60));
    if now.duration_since(*started) >= threshold {
        let res = privacy::set_bluetooth_power(false);
        *bt_idle_since = None;
        // Refresh only after a power change attempt so the tray reflects the actual state.
        *status = privacy::inspect_bluetooth();
        if res.success {
            notify(
                "low",
                "network-bluetooth-inactive",
                tr("Bluetooth turned off automatically"),
                &trf!(
                    "No connected devices for {minutes} min. Turn it on when you need it.",
                    minutes
                ),
            );
        }
    }
}

/// 10. Integrated native Vault Monitor & Auto-Lock background loop (replaces legacy external
///     `vault-autolockd` Python script and standalone KDE widget).
pub(super) fn spawn_vault_monitor_loop(config: AegisConfig, tray: TrayHandle) {
    thread::spawn(move || {
        let mut monitor = VaultMonitorEngine::new();
        loop {
            let (st, auto_closed) = monitor.tick(&config, &RealEnv);
            let open_names: Vec<String> = st
                .vaults
                .iter()
                .filter(|v| v.open)
                .map(|v| v.name.clone())
                .collect();
            tray.update_vaults(open_names, st.autolock_enabled);

            for vault_name in auto_closed {
                notify_page(
                    "low",
                    "plasmavault",
                    &trf!("Vault “{name}” closed automatically", name = vault_name),
                    tr("All the applications that used the vault were closed."),
                    "vaults",
                    true,
                );
            }

            let sleep_secs = if st.open_count > 0 { 3 } else { 5 };
            thread::sleep(Duration::from_secs(sleep_secs));
        }
    });
}
