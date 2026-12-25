use super::status::APP_ONLY;
use super::{Expanded, access, icon};
use crate::diagnostics::{explain_status, needs_review, row_status, status_text};
use crate::ui_helpers::{AppCtx, RefreshSlot, clear_box, clear_listbox, set_css_class};
use adw::prelude::*;
use aegis_core::model::Severity;
use aegis_core::shields::vaults::{VaultEntry, VaultMonitorState};
use aegis_core::vault_manager::{self, FlatpakAppVaultInfo, access::Mode};
use aegis_core::vault_monitor::VaultAutolockConfig;
use aegis_core::{
    l10n::{tr, trc},
    trf, trn,
};
use gtk4 as gtk;
use libadwaita as adw;

pub(super) struct Panel {
    group: adw::PreferencesGroup,
    list: gtk::ListBox,
    autolock: adw::ActionRow,
    status: gtk::Box,
    expanded: Expanded,
    pub new_vault: gtk::Button,
    pub close_all: gtk::Button,
    pub toggle: gtk::Button,
}

impl Panel {
    pub fn new(page: &adw::PreferencesPage) -> Self {
        let controls = adw::PreferencesGroup::new();
        let autolock = adw::ActionRow::builder()
            .title(tr("Automatic closing"))
            .build();
        autolock.add_prefix(&icon(None, "alarm-symbolic"));
        let status = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        let toggle = gtk::Button::with_label(tr("Pause"));
        toggle.set_valign(gtk::Align::Center);
        autolock.add_suffix(&status);
        autolock.add_suffix(&toggle);
        controls.add(&autolock);
        page.add(&controls);

        let group = adw::PreferencesGroup::builder()
            .title(tr("Reading the vaults…"))
            .build();
        let actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let close_all = gtk::Button::with_label(tr("Close all"));
        close_all.set_visible(false);
        close_all.set_tooltip_text(Some(tr(
            "The vaults with running Flatpak applications will stay open.",
        )));
        let new_vault = gtk::Button::with_label(tr("New vault"));
        actions.append(&close_all);
        actions.append(&new_vault);
        group.set_header_suffix(Some(&actions));
        let list = gtk::ListBox::new();
        list.add_css_class("boxed-list");
        list.set_selection_mode(gtk::SelectionMode::None);
        group.add(&list);
        page.add(&group);
        Self {
            group,
            list,
            autolock,
            status,
            expanded: Expanded::default(),
            new_vault,
            close_all,
            toggle,
        }
    }

    pub fn render(
        &self,
        ctx: &AppCtx,
        refresh: &RefreshSlot,
        apps: &[FlatpakAppVaultInfo],
        state: Option<&VaultMonitorState>,
        config: &VaultAutolockConfig,
    ) {
        clear_listbox(&self.list);
        clear_box(&self.status);
        self.close_all
            .set_visible(state.is_some_and(|s| s.open_count > 0));
        self.toggle.set_visible(state.is_some());
        let Some(state) = state else {
            self.group.set_title(tr("Vaults"));
            self.autolock
                .set_subtitle(tr("The monitor could not be read."));
            self.status
                .append(&status_text(tr("Not verified"), Severity::Unknown));
            self.list.append(
                &adw::ActionRow::builder()
                    .title(tr("Vault status not available"))
                    .subtitle(tr(
                        "Check that aegis-watchd is running and refresh the page.",
                    ))
                    .build(),
            );
            return;
        };
        if state.autolock_enabled {
            self.toggle.set_label(tr("Pause"));
            self.status.append(&status_text(tr("Active"), Severity::Ok));
            self.autolock.set_subtitle(&trf!(
                "{idle} s after the last use · {unused} s if it is opened and not used",
                idle = config.idle_seconds.max(3),
                unused = config.grace_seconds.max(5)
            ));
        } else {
            self.toggle.set_label(tr("Resume"));
            self.status
                .append(&status_text(tr("Paused"), Severity::Warn));
            self.autolock
                .set_subtitle(tr("The vaults will stay open until you close them."));
        }
        let total = state.vaults.len();
        set_css_class(&self.new_vault, "suggested-action", total == 0);
        if total == 0 {
            self.group.set_title(tr("Vaults"));
            self.list.append(&adw::ActionRow::builder().title(tr("You have no vaults yet"))
                .subtitle(tr("Create one for your files, or encrypt the data of an application in “Applications”.")).build());
            return;
        }
        self.group.set_title(&trf!(
            "Open on the desktop · {open} of {total}",
            open = state.open_count,
            total
        ));
        let mut rows: Vec<_> = state
            .vaults
            .iter()
            .map(|vault| {
                let app = apps.iter().find(|app| app.mount_point == vault.mount_point);
                let activity = Activity::of(vault, app);
                (activity, vault, app)
            })
            .collect();
        rows.sort_by_cached_key(|(activity, v, _)| (*activity, title(v).to_lowercase()));
        for (activity, vault, app) in rows {
            let row = adw::ExpanderRow::builder()
                .use_markup(false)
                .title(title(vault))
                .build();
            row.add_prefix(&icon(
                app.map(|a| a.app_id.as_str()),
                if vault.open {
                    "folder-open-symbolic"
                } else {
                    "folder-symbolic"
                },
            ));
            let location = adw::ActionRow::builder()
                .use_markup(false)
                .title(tr("Location"))
                .subtitle(&vault.mount_point)
                .build();
            let configured = access::configured(app);
            let mode = configured.as_ref().and_then(|m| m.as_ref().ok()).copied();
            row.add_row(&access::row(ctx, refresh, vault, app, configured));
            row.add_row(&location);
            let exposure = access::exposure(vault, app, mode);
            let mut detail = activity.description(vault, app);
            let mut reason = detail.clone();
            if let Some(exposure) = exposure {
                detail = format!("{detail}\n{exposure}");
                reason = access::advice(exposure, mode);
            }
            row.set_subtitle(&detail);
            let running = app.filter(|a| a.running);
            let action = if vault.open || running.is_some() {
                close_button(ctx, refresh, &vault.device, running)
            } else if let Some(app) = app.filter(|_| activity == Activity::Review) {
                location.add_suffix(&open_button(ctx, refresh, &vault.device));
                super::flatpak::review_button(ctx, refresh, app)
            } else {
                open_button(ctx, refresh, &vault.device)
            };
            let (label, severity) = activity.status(exposure.is_some());
            let status = gtk::Box::new(gtk::Orientation::Horizontal, 0);
            row_status(&status, label, severity);
            if needs_review(severity) {
                explain_status(&status, &reason);
            }
            row.add_suffix(&action);
            row.add_suffix(&status);
            if !vault.backend.is_empty() {
                row.add_row(
                    &adw::ActionRow::builder()
                        .use_markup(false)
                        .title(tr("Encryption"))
                        .subtitle(&vault.backend)
                        .build(),
                );
            }
            for process in &vault.apps {
                row.add_row(
                    &adw::ActionRow::builder()
                        .use_markup(false)
                        .title(&process.name)
                        .subtitle(trf!(
                            "{processes} · {handles} references",
                            processes = process_count(process.processes),
                            handles = process.handles
                        ))
                        .build(),
                );
            }
            self.expanded.track(&vault.device, &row);
            self.list.append(&row);
        }
    }
}

fn title(v: &VaultEntry) -> &str {
    v.name.strip_prefix("Flatpak: ").unwrap_or(&v.name)
}

fn process_count(n: usize) -> String {
    trn!(n, "1 process", "{n} processes")
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Activity {
    AppOnly,
    InUse,
    Open,
    Review,
    Closed,
}

impl Activity {
    fn of(v: &VaultEntry, app: Option<&FlatpakAppVaultInfo>) -> Self {
        let busy = app.is_some_and(|a| a.running) || !v.apps.is_empty();
        match (v.open, busy) {
            (false, true) => Self::AppOnly,
            (true, true) => Self::InUse,
            (true, false) => Self::Open,
            (false, false) if app.is_some_and(|a| a.mount_occupied) => Self::Review,
            (false, false) => Self::Closed,
        }
    }

    /// An open vault is normal use. Only access that Aegis does not control needs review, and
    /// then the status names that problem instead of the use.
    fn status(self, exposed: bool) -> (&'static str, Severity) {
        match self {
            Self::AppOnly => (tr("App running"), Severity::Warn),
            Self::InUse | Self::Open if exposed => (tr("Unlimited access"), Severity::Warn),
            Self::InUse => (tr("In use"), Severity::Ok),
            Self::Open => (trc("vault", "Open"), Severity::Ok),
            Self::Review => (tr("To review"), Severity::Warn),
            Self::Closed => (tr("Closed"), Severity::Ok),
        }
    }

    fn description(self, v: &VaultEntry, app: Option<&FlatpakAppVaultInfo>) -> String {
        match self {
            Self::AppOnly => tr(APP_ONLY).into(),
            Self::Review => tr("There are files outside the vault.").into(),
            Self::Closed => match app {
                Some(a) => trf!(
                    "Flatpak data · about {size}",
                    size = vault_manager::format_bytes(a.data_size_bytes)
                ),
                None => v.mount_point.clone(),
            },
            Self::Open | Self::InUse => {
                let mut parts = Vec::new();
                match v.access_mode {
                    Some(Mode::Strict) => parts.push(tr("Strict access").to_owned()),
                    Some(Mode::Interactive) => parts.push(tr("Interactive access").to_owned()),
                    Some(Mode::Monitor) | None => {}
                }
                if !v.apps.is_empty() {
                    let own_name = app.and_then(|a| a.app_id.rsplit('.').next());
                    let names = v
                        .apps
                        .iter()
                        .filter(|a| {
                            own_name.is_none() || a.name.strip_suffix(" (Flatpak)") != own_name
                        })
                        .map(|a| a.name.trim_end_matches(" (Flatpak)"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    if !names.is_empty() {
                        parts.push(names);
                    }
                    parts.push(process_count(v.apps.iter().map(|a| a.processes).sum()));
                } else if self == Self::InUse {
                    parts.push(tr("Application running").into());
                } else {
                    parts.push(if v.closing_in.is_some() {
                        tr("Automatic closing pending").into()
                    } else {
                        tr("No applications using it").into()
                    });
                }
                parts.join(" · ")
            }
        }
    }
}

fn open_button(ctx: &AppCtx, refresh: &RefreshSlot, device: &str) -> gtk::Button {
    let button = gtk::Button::with_label(tr("Open"));
    button.set_valign(gtk::Align::Center);
    let device = device.to_owned();
    let ctx = ctx.clone();
    let refresh = refresh.clone();
    button.connect_clicked(move |b| {
        b.set_sensitive(false);
        let button = b.clone();
        let d = device.clone();
        let done = ctx.clone();
        let refresh = refresh.clone();
        ctx.toast(tr("Opening the vault…"));
        ctx.spawn_action(
            move || vault_manager::open_vault_by_device(&d),
            move |out| {
                button.set_sensitive(true);
                done.toast(&out.message);
                super::refresh_after_change(&refresh, out.success);
            },
        );
    });
    button
}

fn close_button(
    ctx: &AppCtx,
    rh: &RefreshSlot,
    device: &str,
    running: Option<&FlatpakAppVaultInfo>,
) -> gtk::Button {
    let button = gtk::Button::with_label(if running.is_some() {
        tr("Quit and close…")
    } else {
        tr("Close")
    });
    button.set_valign(gtk::Align::Center);
    let ctx = ctx.clone();
    let rh = rh.clone();
    let device = device.to_owned();
    let app = running.map(|a| (a.app_id.clone(), a.name.clone()));
    button.connect_clicked(move |button| {
        let run = {
            let ctx = ctx.clone();
            let button = button.clone();
            let device = device.clone();
            let id = app.as_ref().map(|(id, _)| id.clone());
            let rh = rh.clone();
            move || {
                button.set_sensitive(false);
                let done = ctx.clone();
                let button = button.clone();
                let device = device.clone();
                let id = id.clone();
                let rh = rh.clone();
                ctx.spawn_action(
                    move || match id {
                        Some(id) => vault_manager::close_after_app_exit(&device, &id),
                        None => vault_manager::close_vault_by_device(&device),
                    },
                    move |out| {
                        button.set_sensitive(true);
                        done.toast(&out.message);
                        super::refresh_after_change(&rh, out.success);
                    },
                );
            }
        };
        let Some((_, name)) = &app else {
            run();
            return;
        };
        let dialog = adw::AlertDialog::new(
            Some(tr("Quit the application and close the vault?")),
            Some(&trf!(
                "Save your changes in {app}. Security will ask the application to close and wait for it to finish before unmounting the vault."
            , app = name)),
        );
        dialog.add_response("cancel", tr("Cancel"));
        dialog.add_response("quit", tr("Quit and close"));
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        dialog.connect_response(None, move |_, response| {
            if response == "quit" { run() }
        });
        dialog.present(Some(&ctx.window));
    });
    button
}

#[cfg(test)]
mod tests {
    use super::super::example_app;
    use super::*;
    use aegis_core::shields::vaults::VaultAppEntry;

    fn vault() -> VaultEntry {
        VaultEntry {
            name: "Flatpak: Ejemplo".into(),
            device: "example.enc".into(),
            mount_point: "/example".into(),
            backend: "gocryptfs".into(),
            open: false,
            access_mode: None,
            apps: vec![],
            closing_in: None,
        }
    }

    #[test]
    fn app_still_running_after_unmount_takes_priority_over_review() {
        let mut app = example_app();
        let v = vault();
        assert_eq!(title(&v), "Ejemplo");
        assert_eq!(Activity::of(&v, Some(&app)), Activity::Closed);
        app.mount_occupied = true;
        assert_eq!(Activity::of(&v, Some(&app)), Activity::Review);
        app.running = true;
        assert_eq!(Activity::of(&v, Some(&app)), Activity::AppOnly);
        assert!(Activity::AppOnly < Activity::Closed);
    }

    #[test]
    fn distinguish_idle_and_busy_vaults_even_without_a_flatpak() {
        let mut v = vault();
        v.open = true;
        assert_eq!(Activity::of(&v, None), Activity::Open);
        v.apps.push(VaultAppEntry {
            name: "Editor".into(),
            processes: 1,
            handles: 2,
        });
        assert_eq!(Activity::of(&v, None), Activity::InUse);
        assert!(Activity::InUse < Activity::Open && Activity::Open < Activity::Review);
        assert_eq!(Activity::InUse.description(&v, None), "Editor · 1 process");
    }

    #[test]
    fn open_vaults_need_review_only_without_access_control() {
        for activity in [Activity::InUse, Activity::Open] {
            let (normal, severity) = activity.status(false);
            assert_eq!(severity, Severity::Ok);
            let (exposed, severity) = activity.status(true);
            assert_eq!(severity, Severity::Warn);
            assert_ne!(normal, exposed);
        }
        assert_eq!(Activity::Review.status(false).1, Severity::Warn);
        assert_eq!(Activity::Closed.status(false).1, Severity::Ok);
    }

    #[test]
    fn process_summary_keeps_other_apps_and_counts_the_flatpak_itself() {
        let mut v = vault();
        v.open = true;
        v.access_mode = Some(Mode::Strict);
        v.apps.push(VaultAppEntry {
            name: "desktop (Flatpak)".into(),
            processes: 2,
            handles: 3,
        });
        v.apps.push(VaultAppEntry {
            name: "Editor".into(),
            processes: 1,
            handles: 2,
        });
        assert_eq!(
            Activity::InUse.description(&v, Some(&example_app())),
            "Strict access · Editor · 3 processes"
        );
    }
}
