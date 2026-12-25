mod keys;
use crate::diagnostics::status_text;
use crate::ui_helpers::{RefreshSlot, clear_box};
use aegis_core::boot_trust::{
    Inventory, Review,
    secure_boot::{Certificate, Comparison, Overview, State, Store},
};
use aegis_core::model::Severity;
use aegis_core::{l10n::tr, trf, trn};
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
            tr("Active"),
            Severity::Ok,
            tr("The firmware checks which software can boot."),
        ),
        State::Disabled => (
            tr("Off"),
            Severity::Warn,
            tr("The firmware does not require boot validation. Check the UEFI settings."),
        ),
        State::Setup => (
            tr("Setup"),
            Severity::Warn,
            tr(
                "UEFI allows changing the keys without authenticating the changes. Check the platform key.",
            ),
        ),
        State::Audit => (
            tr("Audit"),
            Severity::Warn,
            tr("The firmware records validation failures without preventing the boot."),
        ),
        State::ShimDisabled => (
            tr("Review"),
            Severity::Warn,
            tr("Secure Boot is active in UEFI, but the shim loader has validation turned off."),
        ),
        State::Unknown => (
            tr("Not verified"),
            Severity::Unknown,
            tr(
                "The status could not be confirmed. Check the access to the UEFI variables and to mokutil.",
            ),
        ),
    }
}

fn reference_text(data: &Overview) -> String {
    if let Err(e) = &data.reference {
        return if e.kind() == std::io::ErrorKind::NotFound {
            tr("No reference. Save it only if you trust the current state.").into()
        } else {
            tr("The local reference could not be read. Check the file and its permissions.").into()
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
        notes.push(trf!(
            "Changes in {items}. Check whether you expected them.",
            items = changed
        ));
    }
    if !unknown.is_empty() {
        notes.push(trf!("Not compared · {items}.", items = unknown));
    }
    if notes.is_empty() {
        tr("The five boot lists match the reference.").into()
    } else {
        notes.join(" ")
    }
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
            parts.push(trn!(entries.count(), "1 revocation", "{n} revocations"));
        } else {
            certs += entries.certificates.len();
            past += entries.certificates.iter().filter(|c| expired(c)).count();
            hashes += entries.hashes.len();
        }
    }
    if certs > 0 || !partial {
        parts.insert(0, trn!(certs, "1 certificate", "{n} certificates"));
    }
    if past > 0 {
        parts.insert(1, trf!("{expired} expired", expired = past));
    }
    if hashes > 0 {
        parts.push(trn!(hashes, "1 fingerprint", "{n} fingerprints"));
    }
    if partial {
        parts.push(tr("Incomplete information").into());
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
                .append(&status_text(tr("To review"), Severity::Warn));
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
        .title(tr("Boot integrity"))
        .build();
    let state = adw::ActionRow::builder()
        .title("Secure Boot")
        .subtitle(tr("Reading the firmware…"))
        .build();
    let icon = gtk::Image::from_icon_name("security-high-symbolic");
    icon.set_pixel_size(32);
    state.add_prefix(&icon);
    let state_status = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    state.add_suffix(&state_status);
    group.add(&state);
    let keys = adw::ActionRow::builder()
        .title(tr("Keys and revocations"))
        .build();
    let lock = gtk::Image::from_icon_name("changes-prevent-symbolic");
    lock.set_pixel_size(32);
    keys.add_prefix(&lock);
    let open = gtk::Button::with_label(tr("See keys"));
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
        .title(tr("Local reference"))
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
        (tr("To review"), &pending),
        (tr("From the system update"), &review.update),
    ]
    .into_iter()
    .filter(|(_, lines)| !lines.is_empty())
    .map(|(title, lines)| format!("{title}\n{}", lines.join("\n")))
    .collect();
    if sections.is_empty() {
        tr("No changes in the available data").into()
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
    let save = gtk::Button::with_label(tr("Save reference"));
    let compare = gtk::Button::with_label(tr("Compare"));
    let inspect = gtk::Button::with_label(tr("See inventory"));
    for (mode, button) in [&inspect, &save, &compare].into_iter().enumerate() {
        let refresh = refresh.clone();
        let controls = buttons.clone();
        let view = report.clone();
        let panel = scroll.clone();
        button.connect_clicked(move |_| {
            controls.set_sensitive(false);
            panel.set_visible(true);
            view.buffer().set_text(tr("Reading the system…"));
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
                            Ok(trf!("Reference saved in {path}", path = path.display()))
                        }
                        2 => Ok(comparison(&current.review(&Inventory::load(&path)?))),
                        _ => Ok(current
                            .fields
                            .iter()
                            .map(|(key, value)| format!("{key} · {value}"))
                            .chain(current.modules.iter().map(|(name, signer)| {
                                trf!("Module {name} · {signer}", name, signer)
                            }))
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
                    Err(_) => tr("The system could not be read").into(),
                };
                view.buffer().set_text(&text);
                controls.set_sensitive(true);
            });
        });
        buttons.append(button);
    }
    reference.add_row(
        &adw::ActionRow::builder()
            .title(tr("System inventory"))
            .subtitle(tr(
                "It includes the boot, the keys, the modules and the services.",
            ))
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
        assert!(reference_text(&data).contains("match"));
        data.databases[2].comparison = Comparison::Changed;
        data.databases[3].comparison = Comparison::Unknown;
        let note = reference_text(&data);
        assert!(note.contains("db") && note.contains("MOK") && !note.contains("match"));
        data.reference = Err(std::io::ErrorKind::PermissionDenied.into());
        assert!(reference_text(&data).contains("permission"));
        data.reference = Err(std::io::ErrorKind::NotFound.into());
        assert!(reference_text(&data).contains("No reference"));
    }

    #[test]
    fn a_comparison_puts_what_needs_review_first() {
        let mut review = Review::default();
        assert!(comparison(&review).starts_with("No changes"));
        review.update.push("Kernel · a → b".into());
        assert!(!comparison(&review).contains("To review"));
        review
            .pending
            .push(("db".into(), "db SHA256 · c → d".into()));
        assert_eq!(
            comparison(&review),
            "To review\ndb SHA256 · c → d\n\nFrom the system update\nKernel · a → b"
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
        assert_eq!(summary(&data), "1 certificate · 1 expired · 1 revocation");
        data.databases[1].entries = None;
        assert_eq!(summary(&data), "1 revocation · Incomplete information");
    }
}
