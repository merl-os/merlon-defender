use super::{count, expired, expiry};
use crate::diagnostics::{status_text, value_text};
use aegis_core::boot_trust::secure_boot::{Certificate, Comparison, Database, Overview, Store};
use aegis_core::model::Severity;
use gtk4 as gtk;
use libadwaita::{self as adw, prelude::*};

fn store_text(store: Store) -> (&'static str, &'static str) {
    match store {
        Store::Platform => (
            "Clave de plataforma · PK",
            "Controla quién puede cambiar las claves de actualización.",
        ),
        Store::Exchange => (
            "Claves de actualización · KEK",
            "Permiten actualizar las listas de firmas permitidas y revocadas.",
        ),
        Store::Allowed => (
            "Firmas permitidas · db",
            "Identifican software que el firmware puede autorizar al arrancar.",
        ),
        Store::Mok => (
            "Claves de Linux · MOK",
            "Pueden autorizar software de Linux, incluidos módulos del kernel.",
        ),
        Store::Revoked => (
            "Revocaciones · dbx",
            "El firmware bloquea las firmas e imágenes de esta lista.",
        ),
    }
}

fn certificate_row(cert: &Certificate) -> adw::ActionRow {
    let name = cert
        .subject
        .split(',')
        .find_map(|s| s.trim().strip_prefix("CN="))
        .unwrap_or(&cert.subject);
    let row = adw::ActionRow::builder()
        .title(name)
        .use_markup(false)
        .activatable(true)
        .build();
    let date = expiry(cert)
        .map(|d| d.format("%d/%m/%Y").to_string())
        .unwrap_or_else(|| cert.expires.clone());
    row.set_subtitle(&format!("Fin de validez · {date}"));
    if expired(cert) {
        // The firmware ignores this date and it does not revoke the key, so it is not a problem.
        row.add_suffix(&value_text("Fecha vencida"));
    }
    row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
    let cert = cert.clone();
    row.connect_activated(move |row| {
        let dialog = adw::Dialog::builder()
            .title("Certificado de arranque")
            .content_width(660)
            .content_height(530)
            .build();
        let toolbar = adw::ToolbarView::new();
        toolbar.add_top_bar(&adw::HeaderBar::new());
        let page = adw::PreferencesPage::new();
        let identity = adw::PreferencesGroup::new();
        let end = expiry(&cert)
            .map(|d| d.format("%d/%m/%Y · %H:%M UTC").to_string())
            .unwrap_or_else(|| cert.expires.clone());
        for (title, text) in [
            ("Titular", &cert.subject),
            ("Emisor", &cert.issuer),
            ("Fin de validez", &end),
        ] {
            identity.add(
                &adw::ActionRow::builder()
                    .title(title)
                    .subtitle(text)
                    .use_markup(false)
                    .build(),
            );
        }
        page.add(&identity);
        let fingerprint = adw::PreferencesGroup::builder()
            .title("Huella SHA-256")
            .build();
        let copy = gtk::Button::with_label("Copiar huella");
        let text = cert.fingerprint.clone();
        copy.connect_clicked(move |button| {
            button.clipboard().set_text(&text);
            button.set_label("Copiada");
        });
        fingerprint.set_header_suffix(Some(&copy));
        let formatted = cert
            .fingerprint
            .as_bytes()
            .chunks(32)
            .map(|line| {
                line.chunks(8)
                    .map(String::from_utf8_lossy)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let label = gtk::Label::builder()
            .label(&formatted)
            .selectable(true)
            .wrap(true)
            .wrap_mode(gtk::pango::WrapMode::WordChar)
            .xalign(0.)
            .build();
        label.add_css_class("monospace");
        label.add_css_class("caption");
        label.set_margin_top(6);
        fingerprint.add(&label);
        page.add(&fingerprint);
        toolbar.set_content(Some(&page));
        dialog.set_child(Some(&toolbar));
        dialog.present(Some(row));
    });
    row
}

fn database_row(db: &Database, has_reference: bool) -> adw::ExpanderRow {
    let (title, description) = store_text(db.store);
    let row = adw::ExpanderRow::builder()
        .title(title)
        .use_markup(false)
        .build();
    let Some(entries) = &db.entries else {
        row.set_subtitle("No se pudo leer esta lista. Comprueba el acceso a las variables UEFI.");
        row.add_suffix(&value_text("Sin verificar"));
        return row;
    };
    let past = entries.certificates.iter().filter(|c| expired(c)).count();
    if past > 0 && db.store != Store::Revoked {
        row.set_subtitle(&format!(
            "{description}\n{past} con fecha de validez vencida."
        ));
    } else {
        row.set_subtitle(description);
    }
    match db.comparison {
        Comparison::Changed => row.add_suffix(&status_text("Cambios", Severity::Warn)),
        Comparison::Unknown if has_reference => row.add_suffix(&value_text("Sin comparar")),
        _ if entries.count() == 0 => row.add_suffix(&status_text("Vacía", Severity::Warn)),
        _ => row.add_suffix(&value_text(&entries.count().to_string())),
    }
    for cert in &entries.certificates {
        row.add_row(&certificate_row(cert));
    }
    if !entries.hashes.is_empty() {
        let hashes = gtk::TextView::builder()
            .editable(false)
            .monospace(true)
            .wrap_mode(gtk::WrapMode::Char)
            .left_margin(12)
            .right_margin(12)
            .top_margin(8)
            .bottom_margin(8)
            .build();
        hashes.buffer().set_text(&entries.hashes.join("\n"));
        let scroll = gtk::ScrolledWindow::builder()
            .child(&hashes)
            .height_request(180)
            .build();
        let details = adw::ActionRow::builder().title("Huellas SHA-256").build();
        row.add_row(&details);
        row.add_row(&scroll);
    }
    if entries.unrecognized > 0 {
        row.add_row(
            &adw::ActionRow::builder()
                .title(count(
                    entries.unrecognized,
                    "entrada sin identificar",
                    "entradas sin identificar",
                ))
                .subtitle("Formato no reconocido o certificado que OpenSSL no pudo leer.")
                .build(),
        );
    }
    row
}

pub(super) fn show(parent: &gtk::Button, data: &Overview) {
    let dialog = adw::Dialog::builder()
        .title("Claves de Secure Boot")
        .content_width(780)
        .content_height(750)
        .build();
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&adw::HeaderBar::new());
    let page = adw::PreferencesPage::new();
    let group = adw::PreferencesGroup::builder()
        .title("Certificados y revocaciones")
        .build();
    for db in &data.databases {
        group.add(&database_row(db, data.reference.is_ok()));
    }
    let past = data.databases.iter().any(|db| {
        db.store != Store::Revoked
            && db
                .entries
                .as_ref()
                .is_some_and(|e| e.certificates.iter().any(expired))
    });
    let text = if past {
        "Una fecha vencida no implica revocación. Abre el certificado para comparar su huella SHA-256 con la del proveedor."
    } else {
        "Abre un certificado para ver el emisor y comparar su huella SHA-256 con la del proveedor."
    };
    let hint = gtk::Label::builder()
        .xalign(0.)
        .wrap(true)
        .label(text)
        .build();
    hint.add_css_class("caption");
    hint.set_margin_top(12);
    group.add(&hint);
    page.add(&group);
    let system = adw::PreferencesGroup::new();
    let (mode, note) = match data.lockdown.as_deref() {
        Some("integrity") => (
            "Integridad",
            "El kernel limita los cambios en su código y sus datos.",
        ),
        Some("confidentiality") => (
            "Confidencialidad",
            "También se restringe la lectura de la memoria del kernel.",
        ),
        Some("none") => (
            "Desactivado",
            "Las restricciones adicionales de Lockdown están desactivadas.",
        ),
        _ => (
            "Sin verificar",
            "No se pudo consultar el modo de protección del kernel.",
        ),
    };
    system.add(
        &adw::ActionRow::builder()
            .title(format!("Protección del kernel · {mode}"))
            .subtitle(note)
            .build(),
    );
    page.add(&system);
    toolbar.set_content(Some(&page));
    dialog.set_child(Some(&toolbar));
    dialog.present(Some(parent));
}
