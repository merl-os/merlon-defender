mod keys;
use crate::diagnostics::status_text;
use crate::ui_helpers::{RefreshSlot, clear_box};
use aegis_core::boot_trust::{
    Inventory, Review,
    secure_boot::{Certificate, Comparison, Overview, State, Store},
};
use aegis_core::model::Severity;
use chrono::{NaiveDateTime, Utc};
use gtk4::{self as gtk, gio, glib};
use libadwaita::{self as adw, prelude::*};
use std::{cell::RefCell, rc::Rc};

fn reference_path() -> std::path::PathBuf {
    glib::user_data_dir().join("aegis/boot-reference.json")
}

pub(super) fn collect() -> Overview {
    Overview::collect(&reference_path())
}

fn state_text(state: &State) -> (&'static str, Severity, &'static str) {
    match state {
        State::Enabled => (
            "Activo",
            Severity::Ok,
            "El firmware comprueba qué software puede arrancar.",
        ),
        State::Disabled => (
            "Desactivado",
            Severity::Warn,
            "El firmware no exige la validación del arranque. Revisa la configuración UEFI.",
        ),
        State::Setup => (
            "Configuración",
            Severity::Warn,
            "UEFI permite cambiar las claves sin autenticar los cambios. Revisa la clave de plataforma.",
        ),
        State::Audit => (
            "Auditoría",
            Severity::Warn,
            "El firmware registra fallos de validación sin impedir el arranque.",
        ),
        State::ShimDisabled => (
            "Revisar",
            Severity::Warn,
            "Secure Boot está activo en UEFI, pero el cargador shim tiene la validación desactivada.",
        ),
        State::Unknown => (
            "Sin verificar",
            Severity::Unknown,
            "No se pudo confirmar el estado. Comprueba el acceso a las variables UEFI y a mokutil.",
        ),
    }
}

fn reference_text(data: &Overview) -> String {
    if let Err(e) = &data.reference {
        return if e.kind() == std::io::ErrorKind::NotFound {
            "Sin referencia. Guárdala solo si confías en el estado actual.".into()
        } else {
            "No se pudo leer la referencia local. Comprueba el archivo y sus permisos.".into()
        };
    }
    let names = |status| {
        data.databases
            .iter()
            .filter(|db| db.comparison == status)
            .map(|db| {
                if db.store == Store::Mok {
                    "MOK"
                } else {
                    db.store.id()
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let changed = names(Comparison::Changed);
    let unknown = names(Comparison::Unknown);
    let mut notes = Vec::new();
    if !changed.is_empty() {
        notes.push(format!("Cambios en {changed}. Revisa si los esperabas."));
    }
    if !unknown.is_empty() {
        notes.push(format!("Sin comparar · {unknown}."));
    }
    if notes.is_empty() {
        "Las cinco listas de arranque coinciden con la referencia.".into()
    } else {
        notes.join(" ")
    }
}

fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn expiry(cert: &Certificate) -> Option<NaiveDateTime> {
    NaiveDateTime::parse_from_str(&cert.expires, "%Y-%m-%d %H:%M:%SZ").ok()
}

fn expired(cert: &Certificate) -> bool {
    expiry(cert).is_some_and(|date| date < Utc::now().naive_utc())
}

fn summary(data: &Overview) -> String {
    let mut certs = 0;
    let mut hashes = 0;
    let mut past = 0;
    let mut partial = false;
    let mut parts = Vec::new();
    for db in &data.databases {
        let Some(entries) = &db.entries else {
            partial = true;
            continue;
        };
        partial |= entries.unrecognized > 0;
        if db.store == Store::Revoked {
            parts.push(count(entries.count(), "revocación", "revocaciones"));
        } else {
            certs += entries.certificates.len();
            past += entries.certificates.iter().filter(|c| expired(c)).count();
            hashes += entries.hashes.len();
        }
    }
    if certs > 0 || !partial {
        parts.insert(0, count(certs, "certificado", "certificados"));
    }
    if past > 0 {
        parts.insert(1, format!("{past} con fecha vencida"));
    }
    if hashes > 0 {
        parts.push(count(hashes, "huella", "huellas"));
    }
    if partial {
        parts.push("Información incompleta".into());
    }
    parts.join(" · ")
}

#[derive(Clone)]
pub(super) struct Controls {
    state: adw::ActionRow,
    state_status: gtk::Box,
    reference_status: gtk::Box,
    keys: adw::ActionRow,
    reference: adw::ExpanderRow,
    save: gtk::Button,
    compare: gtk::Button,
    current: Rc<RefCell<Option<Overview>>>,
}

impl Controls {
    pub fn update(&self, data: Overview) {
        // Secure Boot decides whether the whole group is correct, so it gets the green check.
        let (label, severity, text) = state_text(&data.state);
        self.state.set_subtitle(text);
        clear_box(&self.state_status);
        self.state_status.append(&status_text(label, severity));
        clear_box(&self.reference_status);
        if data
            .databases
            .iter()
            .any(|d| d.comparison == Comparison::Changed)
        {
            self.reference_status
                .append(&status_text("Por revisar", Severity::Warn));
        }
        self.keys.set_subtitle(&summary(&data));
        self.reference.set_subtitle(&reference_text(&data));
        self.save.set_visible(
            data.reference
                .as_ref()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
        );
        self.compare.set_visible(data.reference.is_ok());
        self.current.replace(Some(data));
    }
}

pub(super) fn group(refresh: RefreshSlot) -> (adw::PreferencesGroup, Controls) {
    let group = adw::PreferencesGroup::builder()
        .title("Integridad del arranque")
        .build();
    let state = adw::ActionRow::builder()
        .title("Secure Boot")
        .subtitle("Consultando el firmware…")
        .build();
    let icon = gtk::Image::from_icon_name("security-high-symbolic");
    icon.set_pixel_size(32);
    state.add_prefix(&icon);
    let state_status = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    state.add_suffix(&state_status);
    group.add(&state);
    let keys = adw::ActionRow::builder()
        .title("Claves y revocaciones")
        .build();
    let lock = gtk::Image::from_icon_name("changes-prevent-symbolic");
    lock.set_pixel_size(32);
    keys.add_prefix(&lock);
    let open = gtk::Button::with_label("Ver claves");
    open.set_valign(gtk::Align::Center);
    keys.add_suffix(&open);
    keys.set_activatable_widget(Some(&open));
    let current = Rc::new(RefCell::new(None));
    let snapshot = current.clone();
    open.connect_clicked(move |button| {
        if let Some(data) = snapshot.borrow().as_ref() {
            keys::show(button, data);
        }
    });
    group.add(&keys);
    let reference = adw::ExpanderRow::builder()
        .title("Referencia local")
        .use_markup(false)
        .build();
    let history = gtk::Image::from_icon_name("document-open-recent-symbolic");
    history.set_pixel_size(32);
    reference.add_prefix(&history);
    let reference_status = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    reference.add_suffix(&reference_status);
    group.add(&reference);
    let (save, compare) = inventory_actions(&reference, refresh);
    (
        group,
        Controls {
            state,
            state_status,
            reference_status,
            keys,
            reference,
            save,
            compare,
            current,
        },
    )
}

fn comparison(review: &Review) -> String {
    let pending: Vec<_> = review
        .pending
        .iter()
        .map(|(_, text)| text.clone())
        .collect();
    let sections: Vec<_> = [
        ("Por revisar", &pending),
        ("Por la actualización del sistema", &review.update),
    ]
    .into_iter()
    .filter(|(_, lines)| !lines.is_empty())
    .map(|(title, lines)| format!("{title}\n{}", lines.join("\n")))
    .collect();
    if sections.is_empty() {
        "Sin cambios en los datos disponibles".into()
    } else {
        sections.join("\n\n")
    }
}

fn inventory_actions(
    reference: &adw::ExpanderRow,
    refresh: RefreshSlot,
) -> (gtk::Button, gtk::Button) {
    let report = gtk::TextView::builder()
        .editable(false)
        .monospace(true)
        .wrap_mode(gtk::WrapMode::WordChar)
        .build();
    let scroll = gtk::ScrolledWindow::builder()
        .child(&report)
        .height_request(280)
        .visible(false)
        .build();
    let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    buttons.set_halign(gtk::Align::Center);
    buttons.set_margin_top(12);
    buttons.set_margin_bottom(12);
    let save = gtk::Button::with_label("Guardar referencia");
    let compare = gtk::Button::with_label("Comparar");
    let inspect = gtk::Button::with_label("Consultar inventario");
    for (mode, button) in [&inspect, &save, &compare].into_iter().enumerate() {
        let refresh = refresh.clone();
        let controls = buttons.clone();
        let view = report.clone();
        let panel = scroll.clone();
        button.connect_clicked(move |_| {
            controls.set_sensitive(false);
            panel.set_visible(true);
            view.buffer().set_text("Consultando el sistema…");
            let controls = controls.clone();
            let view = view.clone();
            let path = reference_path();
            let refresh = refresh.clone();
            glib::spawn_future_local(async move {
                let result = gio::spawn_blocking(move || -> std::io::Result<String> {
                    let current = Inventory::collect();
                    match mode {
                        1 => {
                            std::fs::create_dir_all(path.parent().unwrap())?;
                            current.save(&path).map_err(|e| {
                                std::io::Error::new(e.kind(), format!("{} · {e}", path.display()))
                            })?;
                            Ok(format!("Referencia guardada en {}", path.display()))
                        }
                        2 => Ok(comparison(&current.review(&Inventory::load(&path)?))),
                        _ => Ok(current
                            .fields
                            .iter()
                            .map(|(key, value)| format!("{key} · {value}"))
                            .chain(
                                current
                                    .modules
                                    .iter()
                                    .map(|(name, signer)| format!("Módulo {name} · {signer}")),
                            )
                            .collect::<Vec<_>>()
                            .join("\n")),
                    }
                })
                .await;
                if mode == 1
                    && let Some(reload) = refresh.borrow().as_ref()
                {
                    reload();
                }
                let text = match result {
                    Ok(Ok(text)) => text,
                    Ok(Err(e)) => e.to_string(),
                    Err(_) => "Error al consultar el sistema".into(),
                };
                view.buffer().set_text(&text);
                controls.set_sensitive(true);
            });
        });
        buttons.append(button);
    }
    reference.add_row(
        &adw::ActionRow::builder()
            .title("Inventario del sistema")
            .subtitle("Incluye el arranque, las claves, los módulos y los servicios.")
            .build(),
    );
    reference.add_row(&buttons);
    reference.add_row(&scroll);
    (save, compare)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::boot_trust::secure_boot::{Database, Entries, STORES};

    fn sample() -> Overview {
        Overview {
            state: State::Enabled,
            lockdown: None,
            reference: Ok(()),
            databases: STORES
                .into_iter()
                .map(|store| Database {
                    store,
                    comparison: Comparison::Same,
                    entries: Some(Entries::default()),
                })
                .collect(),
        }
    }

    #[test]
    fn only_a_full_comparison_reports_a_match() {
        let mut data = sample();
        assert!(reference_text(&data).contains("coinciden"));
        data.databases[2].comparison = Comparison::Changed;
        data.databases[3].comparison = Comparison::Unknown;
        let note = reference_text(&data);
        assert!(note.contains("db") && note.contains("MOK") && !note.contains("coinciden"));
        data.reference = Err(std::io::ErrorKind::PermissionDenied.into());
        assert!(reference_text(&data).contains("permisos"));
        data.reference = Err(std::io::ErrorKind::NotFound.into());
        assert!(reference_text(&data).contains("Sin referencia"));
    }

    #[test]
    fn a_comparison_puts_what_needs_review_first() {
        let mut review = Review::default();
        assert!(comparison(&review).starts_with("Sin cambios"));
        review.update.push("Kernel · a → b".into());
        assert!(!comparison(&review).contains("Por revisar"));
        review
            .pending
            .push(("db".into(), "db SHA256 · c → d".into()));
        assert_eq!(
            comparison(&review),
            "Por revisar\ndb SHA256 · c → d\n\nPor la actualización del sistema\nKernel · a → b"
        );
    }

    #[test]
    fn expired_certificates_are_separate_from_revocations() {
        let mut data = sample();
        let cert = Certificate {
            subject: "Demo".into(),
            issuer: "Demo".into(),
            fingerprint: String::new(),
            expires: "2001-02-01 10:11:12Z".into(),
        };
        data.databases[1]
            .entries
            .as_mut()
            .unwrap()
            .certificates
            .push(cert);
        data.databases[4]
            .entries
            .as_mut()
            .unwrap()
            .hashes
            .push("test".into());
        assert_eq!(
            summary(&data),
            "1 certificado · 1 con fecha vencida · 1 revocación"
        );
        data.databases[1].entries = None;
        assert_eq!(summary(&data), "1 revocación · Información incompleta");
    }
}
