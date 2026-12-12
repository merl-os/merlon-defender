use crate::notifications::notify;
use crate::notifications::notify_page;
use crate::tray::TrayHandle;
use aegis_core::config::AegisConfig;
use aegis_core::env::RealEnv;
use aegis_core::privacy;
use aegis_core::vault_monitor::VaultMonitorEngine;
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
                "Bluetooth apagado automáticamente",
                &format!(
                    "Sin dispositivos conectados durante {} min. Enciéndelo bajo demanda cuando lo necesites.",
                    minutes
                ),
            );
        }
    }
}

/// 10. Lightweight clipboard auto-clear background loop (spawns 0 subprocesses when disabled).
pub(super) fn spawn_clipboard_autoclear_loop() {
    thread::spawn(|| {
        let mut last_hash: u64 = 0;
        let mut last_change = Instant::now();
        loop {
            let cfg = privacy::load_privacy_config();
            if cfg.clipboard_autoclear_secs == 0 {
                last_hash = 0;
                thread::sleep(Duration::from_secs(15));
                continue;
            }

            let h = privacy::current_clipboard_hash();
            if h == 0 {
                last_hash = 0;
            } else if h != last_hash {
                last_hash = h;
                last_change = Instant::now();
            } else if last_change.elapsed() >= Duration::from_secs(cfg.clipboard_autoclear_secs) {
                let _ = privacy::clear_clipboard_now();
                last_hash = 0;
            }

            thread::sleep(Duration::from_secs(5));
        }
    });
}

/// 11. Integrated native Vault Monitor & Auto-Lock background loop (replaces legacy external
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
                    &format!("Bóveda '{vault_name}' cerrada automáticamente"),
                    "Se cerraron todas las aplicaciones que accedían a la bóveda.",
                    "vaults",
                    "Abrir Bóvedas",
                    true,
                );
            }

            let sleep_secs = if st.open_count > 0 { 3 } else { 5 };
            thread::sleep(Duration::from_secs(sleep_secs));
        }
    });
}
