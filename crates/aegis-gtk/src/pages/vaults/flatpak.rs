use super::status::{APP_ONLY, Status};
use crate::diagnostics::{explain_status, row_status};
use crate::ui_helpers::{AppCtx, RefreshSlot};
use crate::ui_helpers::{Field, prompt_fields, prompt_single_input};
use adw::prelude::*;
use aegis_core::vault_manager::{self, FlatpakAppVaultInfo, format_bytes};
use aegis_core::{
    l10n::{tr, trc},
    trf,
};
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::RefCell;
use std::rc::Rc;

struct Row {
    widget: adw::ExpanderRow,
    search_text: String,
    status: Status,
}

pub(super) struct Catalog {
    group: adw::PreferencesGroup,
    search: gtk::SearchEntry,
    filter: gtk::DropDown,
    list: gtk::ListBox,
    empty: adw::ActionRow,
    rows: RefCell<Vec<Row>>,
    expanded: super::Expanded,
    pub reset: gtk::Button,
}

impl Catalog {
    pub fn new(page: &adw::PreferencesPage) -> Rc<Self> {
        let group = adw::PreferencesGroup::builder()
            .title(tr("Flatpak applications"))
            .build();
        let reset = gtk::Button::with_label(tr("Restore recommendations"));
        reset.add_css_class("flat");
        reset.set_visible(false);
        group.set_header_suffix(Some(&reset));
        let body = gtk::Box::new(gtk::Orientation::Vertical, 12);
        let controls = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let search = gtk::SearchEntry::builder()
            .placeholder_text(tr("Find by name or identifier"))
            .hexpand(true)
            .build();
        controls.append(&search);
        let filter = gtk::DropDown::from_strings(&[
            trc("applications", "All"),
            trc("applications", "Encrypted"),
            tr("Not encrypted"),
            tr("Recommended"),
        ]);
        filter.set_tooltip_text(Some(tr("Filter applications by encryption status")));
        controls.append(&filter);
        body.append(&controls);
        let list = gtk::ListBox::new();
        list.add_css_class("boxed-list");
        list.set_selection_mode(gtk::SelectionMode::None);
        let empty = adw::ActionRow::builder()
            .title(tr("Looking for applications…"))
            .build();
        list.set_placeholder(Some(&empty));
        body.append(&list);
        group.add(&body);
        page.add(&group);

        let catalog = Rc::new(Self {
            group,
            search,
            filter,
            list,
            empty,
            reset,
            rows: RefCell::new(Vec::new()),
            expanded: Default::default(),
        });
        let weak = Rc::downgrade(&catalog);
        catalog.search.connect_search_changed(move |_| {
            if let Some(view) = weak.upgrade() {
                view.apply_filter();
            }
        });
        let weak = Rc::downgrade(&catalog);
        catalog.filter.connect_selected_notify(move |_| {
            if let Some(view) = weak.upgrade() {
                view.apply_filter();
            }
        });
        catalog
    }

    fn apply_filter(&self) {
        let query = self.search.text().trim().to_lowercase();
        let filter = self.filter.selected();
        let rows = self.rows.borrow();
        for row in rows.iter() {
            row.widget
                .set_visible(row.status.matches(filter) && row.search_text.contains(&query));
        }
        let (title, subtitle) = if rows.is_empty() {
            (
                tr("No Flatpak applications were found"),
                tr("Check that Flatpak is available and refresh the page."),
            )
        } else if query.is_empty() && filter == 3 {
            (
                tr("No pending recommendations"),
                tr("You can see the rest of the applications in “All”."),
            )
        } else {
            (
                tr("No results"),
                tr("Try another name or change the filter."),
            )
        };
        self.empty.set_title(title);
        self.empty.set_subtitle(subtitle);
    }

    pub fn render(
        &self,
        ctx: &AppCtx,
        refresh: &RefreshSlot,
        mut apps: Vec<FlatpakAppVaultInfo>,
        wallet_ready: bool,
    ) {
        let encrypted = apps
            .iter()
            .filter(|a| Status::for_app(a).encrypted())
            .count();
        let pending = apps
            .iter()
            .filter(|a| Status::for_app(a) == Status::Recommended)
            .count();
        self.group.set_title(&trf!(
            "Flatpak applications · {encrypted} of {total} encrypted",
            total = apps.len(),
            encrypted
        ));
        self.group.set_description(Some(tr(
            "Only the data of the application kept in the vault is encrypted.",
        )));
        self.reset
            .set_visible(apps.iter().any(|a| a.suggestion_dismissed));
        let recommended = trf!("Recommended ({pending})", pending);
        if let Some(model) = self.filter.model().and_downcast::<gtk::StringList>()
            && model.string(3).as_deref() != Some(&recommended)
        {
            let selected = self.filter.selected();
            model.splice(3, 1, &[&recommended]);
            self.filter.set_selected(selected);
        }
        apps.sort_by_key(Status::for_app);
        let mut rows = self.rows.borrow_mut();
        for row in rows.drain(..) {
            self.list.remove(&row.widget);
        }
        for app in apps {
            let status = Status::for_app(&app);
            let widget = app_row(ctx, refresh, &app, status, wallet_ready);
            self.expanded.track(&app.app_id, &widget);
            self.list.append(&widget);
            let search_text = format!("{} {}", app.name, app.app_id).to_lowercase();
            rows.push(Row {
                widget,
                status,
                search_text,
            });
        }
        drop(rows);
        self.apply_filter();
    }
}

fn app_row(
    ctx: &AppCtx,
    rh: &RefreshSlot,
    app: &FlatpakAppVaultInfo,
    status: Status,
    wallet_ready: bool,
) -> adw::ExpanderRow {
    let row = adw::ExpanderRow::builder()
        .use_markup(false)
        .title(&app.name)
        .build();
    row.add_prefix(&super::icon(
        Some(&app.app_id),
        "application-x-executable-symbolic",
    ));
    let (label, severity) = status.label(app);
    let status_box = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    row_status(&status_box, label, severity);
    row.set_subtitle(&trf!(
        "{id} · about {size}",
        id = app.app_id,
        size = format_bytes(app.data_size_bytes)
    ));
    if status == Status::Encrypted && app.running && !app.vault_open {
        row.set_subtitle(tr(APP_ONLY));
        explain_status(&status_box, tr(APP_ONLY));
    }
    let info = adw::ActionRow::builder()
        .title(tr("Application data"))
        .subtitle(&app.mount_point)
        .use_markup(false)
        .build();
    row.add_row(&info);
    if status == Status::Interrupted {
        row.set_subtitle(if app.running {
            tr("There is still unencrypted data. Close the application to finish.")
        } else {
            tr("There is still unencrypted data.")
        });
        let resume = gtk::Button::with_label(tr("Resume…"));
        resume.set_valign(gtk::Align::Center);
        resume.set_sensitive(!app.running);
        let (ctx, rh) = (ctx.clone(), Rc::clone(rh));
        let (id, name) = (app.app_id.clone(), app.name.clone());
        resume.connect_clicked(move |_| {
            prompt_encrypt_app(
                ctx.clone(),
                id.clone(),
                name.clone(),
                wallet_ready,
                Rc::clone(&rh),
            );
        });
        row.add_suffix(&resume);
        row.add_suffix(&status_box);
        return row;
    }
    if status == Status::Encrypting {
        row.add_suffix(&status_box);
        return row;
    }
    if status == Status::Review {
        row.set_subtitle(if app.running {
            tr("Close the application to review the files outside the vault.")
        } else {
            tr("There are files outside the vault.")
        });
        row.add_suffix(&review_button(ctx, rh, app));
        row.add_suffix(&status_box);
        return row;
    }
    if status == Status::Recommended {
        let recommendation = adw::ActionRow::builder()
            .title(tr("Encryption recommendation"))
            .subtitle(tr("You can hide this notice and restore it later."))
            .build();
        let dis_btn = gtk::Button::with_label(tr("Dismiss"));
        dis_btn.add_css_class("flat");
        dis_btn.set_valign(gtk::Align::Center);
        let id2 = app.app_id.clone();
        let c3 = ctx.clone();
        let rh3 = Rc::clone(rh);
        dis_btn.connect_clicked(move |_| {
            let id = id2.clone();
            let c4 = c3.clone();
            let rh4 = Rc::clone(&rh3);
            c3.spawn_action(
                move || vault_manager::dismiss_flatpak_suggestion(&id),
                move |out| {
                    c4.toast(&out.message);
                    if let Some(ref f) = *rh4.borrow() {
                        f();
                    }
                },
            );
        });
        recommendation.add_suffix(&dis_btn);
        row.add_row(&recommendation);
    }
    if status.encrypted() && app.managed_by_wallet {
        let launch = gtk::Button::with_label(tr("Open privately"));
        launch.set_valign(gtk::Align::Center);
        let reason = vault_manager::private::incompatible_reason(&app.app_id);
        launch.set_sensitive(reason.is_none() && !app.running && !app.vault_open);
        let note = if let Some(reason) = reason {
            reason
        } else if app.running || app.vault_open {
            tr("Close the application and the desktop vault to start a private session.")
        } else if app.app_id == "com.valvesoftware.Steam" {
            tr("Steam uses a private portal. Some KDE features may not be available.")
        } else {
            tr("The processes started by the portal can save data outside the vault.")
        };
        let session = adw::ActionRow::builder()
            .title(tr("Experimental private session"))
            .subtitle(note)
            .build();
        session.add_suffix(&launch);
        row.add_row(&session);
        let id = app.app_id.clone();
        let context = ctx.clone();
        launch.connect_clicked(move |button| {
            button.set_sensitive(false);
            let weak = button.downgrade();
            let id = id.clone();
            let done = context.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            // Run on a dedicated thread instead of `gio::spawn_blocking` so long-lived
            // private Flatpak sessions never starve GLib's small blocking thread pool.
            std::thread::spawn(move || {
                let ctl = resolve_aegisctl_bin();
                let ok = std::process::Command::new(ctl)
                    .args(["vault", "run-private", &id])
                    .status()
                    .is_ok_and(|s| s.success());
                let _ = tx.send(ok);
            });
            gtk::glib::timeout_add_local(
                std::time::Duration::from_millis(250),
                move || match rx.try_recv() {
                    Ok(ok) => {
                        if let Some(button) = weak.upgrade() {
                            button.set_sensitive(true);
                        }
                        if !ok {
                            done.toast(tr("The private run failed or was cancelled. No desktop mount was attempted."));
                        }
                        gtk::glib::ControlFlow::Break
                    }
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        if let Some(button) = weak.upgrade() {
                            button.set_sensitive(true);
                        }
                        gtk::glib::ControlFlow::Break
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {
                        gtk::glib::ControlFlow::Continue
                    }
                },
            );
        });
    }
    let is_enc = status.encrypted();
    let btn = if is_enc {
        let remove = gtk::Button::with_label(tr("Remove encryption…"));
        let protection = adw::ActionRow::builder()
            .title(tr("Data encryption"))
            .subtitle(tr("If you remove it, the data will be kept unencrypted."))
            .build();
        protection.add_suffix(&remove);
        row.add_row(&protection);
        remove
    } else {
        let encrypt = gtk::Button::with_label(tr("Encrypt"));
        if status == Status::Recommended {
            encrypt.add_css_class("suggested-action");
        }
        row.add_suffix(&encrypt);
        encrypt
    };
    row.add_suffix(&status_box);
    btn.set_valign(gtk::Align::Center);
    let id = app.app_id.clone();
    let dname = app.name.clone();

    let c2 = ctx.clone();
    let rh2 = Rc::clone(rh);
    btn.connect_clicked(move |_| {
        if is_enc {
            prompt_decrypt_app(
                c2.clone(),
                id.clone(),
                dname.clone(),
                wallet_ready,
                Rc::clone(&rh2),
            );
        } else {
            prompt_encrypt_app(
                c2.clone(),
                id.clone(),
                dname.clone(),
                wallet_ready,
                Rc::clone(&rh2),
            );
        }
    });
    row
}

pub(super) fn review_button(
    ctx: &AppCtx,
    rh: &RefreshSlot,
    app: &FlatpakAppVaultInfo,
) -> gtk::Button {
    let launch = gtk::Button::with_label(tr("Review…"));
    launch.set_valign(gtk::Align::Center);
    launch.set_tooltip_text(Some(
        tr("Cleans up what is left of the integration and lets you review the files before moving them."),
    ));
    launch.set_sensitive(!app.running);
    let context = ctx.clone();
    let refresh = Rc::clone(rh);
    let id = app.app_id.clone();
    launch.connect_clicked(move |button| {
        button.set_sensitive(false);
        let done = context.clone();
        let refresh = Rc::clone(&refresh);
        let id = id.clone();
        context.spawn_bg(
            move || vault_manager::recovery::review(&id),
            move |result| {
                if let Err(message) = result {
                    done.toast(&message);
                }
                if let Some(ref f) = *refresh.borrow() {
                    f();
                }
            },
        );
    });
    launch
}

fn prompt_encrypt_app(
    ctx: AppCtx,
    app_id: String,
    display_name: String,
    wallet_ready: bool,
    refresh_holder: RefreshSlot,
) {
    let body = if wallet_ready {
        trf!(
            "Enter your master key to encrypt the data of {app} ({id}) with a key of its own. Close the application before continuing.",
            app = display_name,
            id = app_id
        )
    } else {
        trf!(
            "Create a master key for your wallet and encrypt the data of {app} ({id}). Close the application before continuing.",
            app = display_name,
            id = app_id
        )
    };
    let c2 = ctx.clone();
    prompt_fields(
        &ctx.window,
        &trf!("Encrypt {app}", app = display_name),
        &body,
        [if wallet_ready {
            Field::Password(tr("Master key"))
        } else {
            Field::NewPassword(tr("New master key"))
        }],
        tr("Encrypt application"),
        move |[pw]| {
            let id = app_id.clone();
            let c3 = c2.clone();
            let rh = Rc::clone(&refresh_holder);
            c2.toast(&trf!("Encrypting {app}…", app = display_name));
            c2.spawn_action(
                move || vault_manager::encrypt_flatpak_app(&id, Some(pw)),
                move |out| {
                    c3.toast(&out.message);
                    super::refresh_after_change(&rh, out.success);
                },
            );
        },
    );
}

fn prompt_decrypt_app(
    ctx: AppCtx,
    app_id: String,
    display_name: String,
    wallet_ready: bool,
    refresh_holder: RefreshSlot,
) {
    let body = trf!(
        "Enter your {secret} to decrypt the data of {app} ({id}) and restore it as plain text. Close the application before continuing.",
        secret = if wallet_ready {
            tr("Master key")
        } else {
            tr("vault password")
        },
        app = display_name,
        id = app_id
    );
    let c2 = ctx.clone();
    prompt_single_input(
        &ctx.window,
        &trf!("Decrypt {app}", app = display_name),
        &body,
        if wallet_ready {
            tr("Master key")
        } else {
            tr("Vault password")
        },
        tr("Decrypt application"),
        true,
        move |pw| {
            let id = app_id.clone();
            let c3 = c2.clone();
            let rh = Rc::clone(&refresh_holder);
            c2.toast(&trf!("Decrypting {app}…", app = display_name));
            c2.spawn_action(
                move || vault_manager::decrypt_flatpak_app(&id, Some(pw)),
                move |out| {
                    c3.toast(&out.message);
                    super::refresh_after_change(&rh, out.success);
                },
            );
        },
    );
}

fn resolve_aegisctl_bin() -> std::path::PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        let sib = exe.with_file_name("aegisctl");
        if sib.is_file() {
            return sib;
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let local = std::path::PathBuf::from(home).join(".local/bin/aegisctl");
        if local.is_file() {
            return local;
        }
    }
    std::path::PathBuf::from("aegisctl")
}
