use super::{expired, expiry};
use crate::diagnostics::{status_text, value_text};
use aegis_core::boot_trust::secure_boot::{Certificate, Comparison, Database, Overview, Store};
use aegis_core::model::Severity;
use aegis_core::{l10n::tr, trf, trn};
use gtk4 as gtk;
use libadwaita::{self as adw, prelude::*};

fn store_text(store: Store) -> (&'static str, &'static str) {
    match store {
        Store::Platform => (
            tr("Platform key · PK"),
            tr("Controls who can change the update keys."),
        ),
        Store::Exchange => (
            tr("Update keys · KEK"),
            tr("They allow updating the lists of allowed and revoked signatures."),
        ),
        Store::Allowed => (
            tr("Allowed signatures · db"),
            tr("They identify software that the firmware can authorize at boot."),
        ),
        Store::Mok => (
            tr("Linux keys · MOK"),
            tr("They can authorize Linux software, including kernel modules."),
        ),
        Store::Revoked => (
            tr("Revocations · dbx"),
            tr("The firmware blocks the signatures and images of this list."),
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
        .map(|d| d.format(tr("%Y-%m-%d")).to_string())
        .unwrap_or_else(|| cert.expires.clone());
    row.set_subtitle(&trf!("Valid until · {date}", date));
    if expired(cert) {
        // The firmware ignores this date and it does not revoke the key, so it is not a problem.
        row.add_suffix(&value_text(tr("Expired")));
    }
    row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
    let cert = cert.clone();
    row.connect_activated(move |row| {
        let dialog = adw::Dialog::builder()
            .title(tr("Boot certificate"))
            .content_width(660)
            .content_height(530)
            .build();
        let toolbar = adw::ToolbarView::new();
        toolbar.add_top_bar(&adw::HeaderBar::new());
        let page = adw::PreferencesPage::new();
        let identity = adw::PreferencesGroup::new();
        let end = expiry(&cert)
            .map(|d| d.format(tr("%Y-%m-%d · %H:%M UTC")).to_string())
            .unwrap_or_else(|| cert.expires.clone());
        for (title, text) in [
            (tr("Owner"), &cert.subject),
            (tr("Issuer"), &cert.issuer),
            (tr("Valid until"), &end),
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
            .title(tr("SHA-256 fingerprint"))
            .build();
        let copy = gtk::Button::with_label(tr("Copy fingerprint"));
        let text = cert.fingerprint.clone();
        copy.connect_clicked(move |button| {
            button.clipboard().set_text(&text);
            button.set_label(tr("Copied"));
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
        row.set_subtitle(tr(
            "This list could not be read. Check the access to the UEFI variables.",
        ));
        row.add_suffix(&value_text(tr("Not verified")));
        return row;
    };
    let past = entries.certificates.iter().filter(|c| expired(c)).count();
    if past > 0 && db.store != Store::Revoked {
        row.set_subtitle(&trf!(
            "{about}\n{expired} past their expiry date.",
            about = description,
            expired = past
        ));
    } else {
        row.set_subtitle(description);
    }
    match db.comparison {
        Comparison::Changed => row.add_suffix(&status_text(tr("Changes"), Severity::Warn)),
        Comparison::Unknown if has_reference => row.add_suffix(&value_text(tr("Not compared"))),
        _ if entries.count() == 0 => row.add_suffix(&status_text(tr("Empty"), Severity::Warn)),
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
        let details = adw::ActionRow::builder()
            .title(tr("SHA-256 fingerprints"))
            .build();
        row.add_row(&details);
        row.add_row(&scroll);
    }
    if entries.unrecognized > 0 {
        row.add_row(
            &adw::ActionRow::builder()
                .title(trn!(
                    entries.unrecognized,
                    "1 unidentified entry",
                    "{n} unidentified entries"
                ))
                .subtitle(tr(
                    "Unknown format, or a certificate that OpenSSL could not read.",
                ))
                .build(),
        );
    }
    row
}

pub(super) fn show(parent: &gtk::Button, data: &Overview) {
    let dialog = adw::Dialog::builder()
        .title(tr("Secure Boot keys"))
        .content_width(780)
        .content_height(750)
        .build();
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&adw::HeaderBar::new());
    let page = adw::PreferencesPage::new();
    let group = adw::PreferencesGroup::builder()
        .title(tr("Certificates and revocations"))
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
        tr(
            "An expired date does not mean revocation. Open the certificate to compare its SHA-256 fingerprint with the one of the vendor.",
        )
    } else {
        tr(
            "Open a certificate to see the issuer and compare its SHA-256 fingerprint with the one of the vendor.",
        )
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
            tr("Integrity"),
            tr("The kernel limits changes to its code and its data."),
        ),
        Some("confidentiality") => (
            tr("Confidentiality"),
            tr("Reading the memory of the kernel is also restricted."),
        ),
        Some("none") => (
            tr("Off"),
            tr("The additional Lockdown restrictions are off."),
        ),
        _ => (
            tr("Not verified"),
            tr("The protection mode of the kernel could not be read."),
        ),
    };
    system.add(
        &adw::ActionRow::builder()
            .title(trf!("Kernel protection · {mode}", mode))
            .subtitle(note)
            .build(),
    );
    page.add(&system);
    toolbar.set_content(Some(&page));
    dialog.set_child(Some(&toolbar));
    dialog.present(Some(parent));
}
