use crate::notifications::notify;
use crate::state::WatchState;
use crate::tray;
use aegis_core::AegisEngine;
use aegis_core::icons;
use aegis_core::sys::run_cmd;
use aegis_core::vault_manager;
use aegis_core::{l10n::tr, trf};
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
        let title = trf!("Protect {app}?", app = app_name);
        let body = trf!(
            "{app} keeps its data unencrypted. You can create a vault.\n{id}",
            app = app_name,
            id = app_id
        );
        if !interactive {
            crate::notifications::notify_page(
                "normal",
                "plasmavault",
                &title,
                &body,
                "vaults",
                false,
            );
            continue;
        }
        let (notice, delivered) = crate::notifications::record(
            &title,
            &body,
            "vaults",
            "normal",
            "plasmavault",
            Vec::new(),
        );
        if delivered {
            continue;
        }
        // Detached thread so interactive `notify-send -A ...` never blocks the 60s watchdog loop
        thread::spawn(move || {
            let Ok(out) = run_cmd(
                "notify-send",
                &[
                    "-a",
                    tr("Security"),
                    "-u",
                    "normal",
                    "-i",
                    "plasmavault",
                    "-A",
                    &format!("default={}", tr("See details")),
                    "-A",
                    &format!("encrypt={}", tr("Encrypt application")),
                    "-A",
                    &format!("dismiss={}", tr("Do not remind me again")),
                    "--",
                    &notice.title,
                    &notice.body,
                ],
            ) else {
                return;
            };

            match out.stdout.trim() {
                "default" => {
                    tray::open_notice(notice.time, "vaults");
                }
                "encrypt" => {
                    let res = vault_manager::encrypt_flatpak_app(&app_id, None);
                    notify(
                        if res.success { "normal" } else { "critical" },
                        if res.success {
                            icons::OK
                        } else {
                            "dialog-warning"
                        },
                        if res.success {
                            tr("Vault created")
                        } else {
                            tr("The vault could not be created")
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
                            tr("Reminder turned off"),
                            &trf!(
                                "We will not suggest encrypting {app} again.",
                                app = app_name
                            ),
                        );
                    }
                }
                _ => {}
            }
        });
    }
}
