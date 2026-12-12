use crate::notifications::notify;
use crate::state::WatchState;
use crate::tray;
use aegis_core::AegisEngine;
use aegis_core::sys::run_cmd;
use aegis_core::vault_manager;
use std::collections::BTreeSet;
use std::thread;

/// 6. Suggest encrypting newly detected sensitive Flatpak apps (respecting permanent dismissals).
pub(super) fn check_flatpak_vault_suggestions(
    engine: &AegisEngine,
    state: &mut WatchState,
    interactive: bool,
) {
    let suggestions = engine.pending_vault_suggestions();
    let pending_ids: BTreeSet<String> = suggestions.iter().map(|s| s.app_id.clone()).collect();

    // Prune apps that are now encrypted, uninstalled, or dismissed
    state
        .notified_vault_suggestions
        .retain(|id| pending_ids.contains(id));

    for app in suggestions {
        if !state.notified_vault_suggestions.insert(app.app_id.clone()) {
            continue;
        }

        let app_id = app.app_id.clone();
        let app_name = app.name.clone();
        let title = format!("Encrypt {app_name} with Aegis Vault?");
        let body = format!(
            "{app_name} ({app_id}) stores sensitive sessions/data unencrypted in ~/.var/app/{app_id}."
        );

        if !interactive {
            notify(
                "normal",
                "plasmavault",
                &title,
                &format!(
                    "{body}\nRun `aegisctl vault encrypt {app_id}` or `aegisctl vault dismiss {app_id}`."
                ),
            );
            continue;
        }

        // Detached thread so interactive `notify-send -A ...` never blocks the 60s watchdog loop
        thread::spawn(move || {
            let Ok(out) = run_cmd(
                "notify-send",
                &[
                    "-a",
                    "Aegis Vault",
                    "-u",
                    "normal",
                    "-i",
                    "plasmavault",
                    "-A",
                    "default=Abrir Bóvedas",
                    "-A",
                    "encrypt=Cifrar app",
                    "-A",
                    "dismiss=No volver a recordar",
                    &title,
                    &body,
                ],
            ) else {
                return;
            };

            match out.stdout.trim() {
                "default" => {
                    tray::open_aegis_page("vaults");
                }
                "encrypt" => {
                    let res = vault_manager::encrypt_flatpak_app(&app_id, None);
                    notify(
                        if res.success { "normal" } else { "critical" },
                        if res.success {
                            "security-high"
                        } else {
                            "dialog-warning"
                        },
                        if res.success {
                            "Flatpak Vault Created"
                        } else {
                            "Flatpak Encryption Notice"
                        },
                        &res.message,
                    );
                }
                "dismiss" => {
                    let res = vault_manager::dismiss_flatpak_suggestion(&app_id);
                    if res.success {
                        notify(
                            "low",
                            "plasmavault",
                            "Vault reminder muted",
                            &format!("Aegis will no longer remind you to encrypt {app_name}."),
                        );
                    }
                }
                _ => {}
            }
        });
    }
}
