//! Who can read an open vault: why its row asks for review and the control that limits it.

use super::refresh_after_change;
use crate::ui_helpers::{AppCtx, RefreshSlot};
use adw::prelude::*;
use aegis_core::shields::vaults::VaultEntry;
use aegis_core::vault_manager::access::{self, Mode};
use aegis_core::vault_manager::{FlatpakAppVaultInfo, FlatpakVaultMode};
use gtk4 as gtk;
use libadwaita as adw;
use std::path::Path;

const TITLE: &str = "Acceso a los datos";
const MODES: [Mode; 3] = [Mode::Monitor, Mode::Interactive, Mode::Strict];

fn name(mode: Mode) -> &'static str {
    match mode {
        Mode::Monitor => "Monitorización",
        Mode::Interactive => "Interactivo",
        Mode::Strict => "Estricto",
    }
}

fn effect(mode: Mode) -> &'static str {
    match mode {
        Mode::Monitor => {
            "Otros programas pueden leer los datos mientras la bóveda está abierta. Aegis puede avisarte, pero no lo impide."
        }
        Mode::Interactive => {
            "Aegis te pregunta cuando otro programa intenta abrir los datos. El permiso dura 30 segundos."
        }
        Mode::Strict => "Solo la aplicación puede abrir sus datos.",
    }
}

/// The mode saved for the next opening. `None` when Aegis cannot limit this vault: it only
/// does so for applications whose key is in its wallet.
pub(super) fn configured(app: Option<&FlatpakAppVaultInfo>) -> Option<Result<Mode, String>> {
    app.filter(|a| a.managed_by_wallet && a.mode == FlatpakVaultMode::DirectVault)
        .map(|a| access::mode(&a.app_id))
}

/// Why other programs can read the vault now. Like the audit, it only covers application
/// vaults: a vault for files is meant to be opened from any program.
pub(super) fn exposure(
    v: &VaultEntry,
    app: Option<&FlatpakAppVaultInfo>,
    configured: Option<Mode>,
) -> Option<&'static str> {
    let of_application = Path::new(&v.mount_point)
        .parent()
        .is_some_and(|dir| dir.ends_with(".var/app"));
    // The monitor takes a few seconds to publish that a vault has closed.
    let open = v.open && app.is_none_or(|a| a.vault_open);
    if !open || v.access_mode != Some(Mode::Monitor) || !of_application {
        return None;
    }
    Some(match configured {
        Some(Mode::Interactive | Mode::Strict) => {
            "Se abrió sin el límite de acceso elegido. Ciérrala y vuelve a abrirla desde Aegis."
        }
        _ => "Otros programas pueden leer sus datos mientras está abierta.",
    })
}

/// The reason with the way to fix it, for the tooltip of the status.
pub(super) fn advice(reason: &str, configured: Option<Mode>) -> String {
    if configured == Some(Mode::Monitor) {
        format!("{reason}\nDespliega la bóveda y cambia «{TITLE}» para limitarlo.")
    } else {
        reason.to_owned()
    }
}

pub(super) fn row(
    ctx: &AppCtx,
    refresh: &RefreshSlot,
    vault: &VaultEntry,
    app: Option<&FlatpakAppVaultInfo>,
    configured: Option<Result<Mode, String>>,
) -> gtk::Widget {
    let (Some(app), Some(current)) = (app, configured) else {
        return adw::ActionRow::builder()
            .title(TITLE)
            .subtitle(if app.is_some() {
                "Solo se puede limitar si la clave de la bóveda está en la cartera de Aegis."
            } else {
                "Cualquier programa puede leer los archivos mientras la bóveda está abierta. Solo se puede limitar en las aplicaciones cifradas."
            })
            .build()
            .upcast();
    };
    let current = current.ok();
    let saved = MODES
        .iter()
        .position(|mode| Some(*mode) == current)
        .map_or(gtk::INVALID_LIST_POSITION, |index| index as u32);
    let row = adw::ComboRow::builder()
        .title(TITLE)
        .subtitle(current.map_or("Configuración dañada. Selecciona un modo.", effect))
        .model(&gtk::StringList::new(&MODES.map(name)))
        .selected(saved)
        .build();
    let busy = vault.open || app.running;
    let running = app.running;
    let (device, id, app_name) = (vault.device.clone(), app.app_id.clone(), app.name.clone());
    let (ctx, refresh) = (ctx.clone(), refresh.clone());
    row.connect_selected_notify(move |row| {
        let index = row.selected();
        if index == saved {
            return;
        }
        let Some(&mode) = MODES.get(index as usize) else {
            return;
        };
        let apply = {
            let (ctx, refresh, row) = (ctx.clone(), refresh.clone(), row.downgrade());
            let (device, id) = (device.clone(), id.clone());
            move || {
                if let Some(row) = row.upgrade() {
                    row.set_sensitive(false);
                }
                let done = ctx.clone();
                ctx.spawn_action(
                    move || access::change_mode(&device, &id, mode, busy),
                    move |out| {
                        if let Some(row) = row.upgrade().filter(|_| !out.success) {
                            row.set_selected(saved);
                            row.set_sensitive(true);
                        }
                        done.toast(&out.message);
                        refresh_after_change(&refresh, out.success);
                    },
                );
            }
        };
        if !busy {
            apply();
            return;
        }
        let (heading, body, confirm) = confirmation(&app_name, mode, running);
        let dialog = adw::AlertDialog::new(Some(&heading), Some(&body));
        dialog.add_response("cancel", "Cancelar");
        dialog.add_response("apply", confirm);
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        let row = row.downgrade();
        dialog.choose(
            &ctx.window,
            None::<&gtk::gio::Cancellable>,
            move |response| {
                if response == "apply" {
                    apply();
                } else if let Some(row) = row.upgrade() {
                    row.set_selected(saved);
                }
            },
        );
    });
    row.upcast()
}

fn confirmation(app: &str, mode: Mode, running: bool) -> (String, String, &'static str) {
    let mode = name(mode);
    if running {
        (
            format!("¿Salir de {app} para cambiar el acceso?"),
            format!(
                "Guarda los cambios en {app}. Aegis solicitará el cierre de la aplicación, cerrará la bóveda y guardará el modo {mode} para la próxima apertura."
            ),
            "Salir y cambiar",
        )
    } else {
        (
            "¿Cerrar la bóveda para cambiar el acceso?".into(),
            format!(
                "Aegis cerrará la bóveda de {app} y guardará el modo {mode} para la próxima apertura."
            ),
            "Cerrar y cambiar",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::example_app;
    use super::*;

    fn open_vault(mount_point: &str, mode: Option<Mode>) -> VaultEntry {
        VaultEntry {
            name: "Flatpak: Ejemplo".into(),
            device: "example.enc".into(),
            mount_point: mount_point.into(),
            backend: "gocryptfs".into(),
            open: true,
            access_mode: mode,
            apps: vec![],
            closing_in: None,
        }
    }

    const APP: &str = "/home/test/.var/app/org.example.desktop";

    #[test]
    fn only_open_application_vaults_without_a_limit_are_exposed() {
        let v = open_vault(APP, Some(Mode::Monitor));
        assert!(exposure(&v, None, Some(Mode::Monitor)).is_some());
        assert!(exposure(&v, None, None).is_some());
        for mode in [Some(Mode::Strict), Some(Mode::Interactive), None] {
            assert_eq!(exposure(&open_vault(APP, mode), None, mode), None);
        }
        let files = open_vault("/home/test/Vaults/docs", Some(Mode::Monitor));
        assert_eq!(exposure(&files, None, None), None);
    }

    #[test]
    fn a_vault_that_has_just_closed_is_not_exposed() {
        let mut v = open_vault(APP, Some(Mode::Monitor));
        let mut app = example_app();
        assert_eq!(exposure(&v, Some(&app), Some(Mode::Strict)), None);
        app.vault_open = true;
        assert!(exposure(&v, Some(&app), Some(Mode::Strict)).is_some());
        v.open = false;
        assert_eq!(exposure(&v, Some(&app), Some(Mode::Strict)), None);
    }

    #[test]
    fn a_vault_opened_without_its_saved_limit_is_not_told_to_change_the_mode() {
        let v = open_vault(APP, Some(Mode::Monitor));
        let bypassed = exposure(&v, None, Some(Mode::Strict)).unwrap();
        assert_ne!(Some(bypassed), exposure(&v, None, Some(Mode::Monitor)));
        assert_eq!(advice(bypassed, Some(Mode::Strict)), bypassed);
        assert!(advice("x", Some(Mode::Monitor)).contains(TITLE));
    }

    #[test]
    fn the_mode_can_only_be_set_with_the_key_in_the_wallet() {
        let mut app = example_app();
        assert!(configured(Some(&app)).is_some());
        app.managed_by_wallet = false;
        assert!(configured(Some(&app)).is_none());
        assert!(configured(None).is_none());
    }
}
