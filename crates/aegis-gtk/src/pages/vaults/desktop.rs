use crate::ui_helpers::{AppCtx, RefreshSlot, prompt_single_input};
use adw::prelude::*;
use aegis_core::{l10n::tr, trf};
use aegis_core::{
    vault_monitor,
    wallet::{WalletStatus, desktop},
};
use gtk4 as gtk;
use libadwaita as adw;
use std::{cell::Cell, rc::Rc};

pub(super) struct Controls {
    options: adw::PreferencesGroup,
    row: adw::ActionRow,
    button: gtk::Button,
    linked: Rc<Cell<bool>>,
    choices: adw::ExpanderRow,
    list: gtk::ListBox,
}

impl Controls {
    pub(super) fn new(
        ctx: &AppCtx,
        group: &adw::PreferencesGroup,
        page: &adw::PreferencesPage,
        refresh: &RefreshSlot,
    ) -> Self {
        let row = adw::ActionRow::builder()
            .title(tr("Unlock with the desktop"))
            .visible(false)
            .build();
        let button = gtk::Button::with_label(tr("Link"));
        button.set_valign(gtk::Align::Center);
        row.add_suffix(&button);
        row.add_prefix(&super::icon(None, "system-lock-screen-symbolic"));
        group.add(&row);
        let options = adw::PreferencesGroup::builder()
            .title(tr("Opening"))
            .build();
        page.add(&options);
        let choices = adw::ExpanderRow::builder()
            .title(tr("When to open each vault"))
            .visible(false)
            .build();
        let list = gtk::ListBox::new();
        list.set_selection_mode(gtk::SelectionMode::None);
        choices.add_row(&list);
        options.add(&choices);
        let linked = Rc::new(Cell::new(false));
        let state = linked.clone();
        let ctx = ctx.clone();
        let refresh = refresh.clone();
        button.connect_clicked(move |btn| {
            let context=ctx.clone();
            let button=btn.clone();
            let refresh=refresh.clone();
            let save=move |password:Option<String>| {
                let button=button.clone();
                button.set_sensitive(false);
                let ctx=context.clone();
                let refresh=refresh.clone();
                gtk::glib::spawn_future_local(async move {
                    let link=password.is_some();
                    let result=gtk::gio::spawn_blocking(move || match password {
                        Some(pw)=>desktop::link(&pw),
                        None=>desktop::unlink(),
                    }).await;
                    button.set_sensitive(true);
                    if matches!(result,Ok(Ok(()))) {
                        ctx.toast(if link {tr("Wallet linked to the desktop")} else {tr("Key removed from the keyring")});
                    } else {
                        ctx.toast(tr("Check the master key and unlock the desktop keyring."));
                    }
                    if let Some(f)=refresh.borrow().as_ref() {f();}
                });
            };
            if state.get() {
                save(None);
            } else {
                prompt_single_input(
                    &ctx.window,
                    tr("Link the wallet to the desktop"),
                    tr("The desktop keyring will keep the master key. Other applications with access to that keyring could read it. Then you can choose which vaults to open when the session is unlocked."),
                    tr("Master key"),
                    tr("Link"),
                    true,
                    move |pw|save(Some(pw)),
                );
            }
        });
        Self {
            options,
            row,
            button,
            linked,
            choices,
            list,
        }
    }

    pub(super) fn render(
        &self,
        ctx: &AppCtx,
        ws: &WalletStatus,
        linked: Option<bool>,
        apps: &[aegis_core::vault_manager::FlatpakAppVaultInfo],
        settings: &vault_monitor::VaultAutolockConfig,
    ) {
        self.row.set_visible(ws.initialized);
        self.linked.set(linked == Some(true));
        self.button.set_sensitive(linked.is_some());
        self.button.set_label(if self.linked.get() {
            tr("Unlink")
        } else {
            tr("Link")
        });
        self.row.set_subtitle(match linked {
            Some(true) => tr("Keyring linked. If you change the master key, link it again."),
            Some(false) => tr("Open your vaults without repeating the master key in an unlocked session."),
            None => tr("Keyring not available. Use the master key, or refresh this page after unlocking it."),
        });
        while let Some(child) = self.list.first_child() {
            self.list.remove(&child);
        }
        use vault_monitor::OpenMode::*;
        let visible = ws.initialized && !ws.managed_vaults.is_empty();
        self.choices.set_visible(visible);
        self.options.set_visible(visible);
        let subtitle = if let Some(report) = aegis_core::vault_manager::session::last_unlock() {
            trf!(
                "Last attempt {time} · {opened} opened · {already} already open · {pending} pending",
                time = report
                    .timestamp
                    .with_timezone(&chrono::Local)
                    .format("%H:%M"),
                opened = report.opened,
                already = report.already_open,
                pending = report.skipped
            )
        } else {
            tr("Choose whether it opens with the application, when the session is unlocked, or manually.")
                .to_string()
        };
        self.choices.set_subtitle(&subtitle);
        self.list.append(&adw::ActionRow::builder()
            .title(tr("Opening options"))
            .subtitle(tr("On demand opens the vault when the application starts. Manual asks for the key. To open it when the session is unlocked, link the keyring."))
            .build());
        let mut managed: Vec<_> = ws
            .managed_vaults
            .iter()
            .map(|id| {
                let name = apps
                    .iter()
                    .find(|app| &app.app_id == id)
                    .map_or(id.as_str(), |app| app.name.as_str());
                (name, id)
            })
            .collect();
        managed.sort_by_cached_key(|(name, _)| name.to_lowercase());
        for (name, id) in managed {
            let current = settings.mode(id);
            let linked = self.linked.get();
            let mut modes = vec![OnDemand, Manual];
            let mut labels = vec![tr("On demand"), tr("Manual")];
            if linked || current == Session {
                modes.push(Session);
                labels.push(if linked {
                    tr("At unlock")
                } else {
                    tr("No keyring (paused)")
                });
            }
            let previous = Cell::new(modes.iter().position(|m| *m == current).unwrap() as u32);
            let row = adw::ComboRow::builder()
                .use_markup(false)
                .title(name)
                .model(&gtk::StringList::new(&labels))
                .selected(previous.get())
                .build();
            let context = ctx.clone();
            let id = id.clone();
            row.connect_selected_notify(move |s| {
                let index = s.selected();
                if index == previous.get() {
                    return;
                }
                let Some(&mode) = modes.get(index as usize) else {
                    return;
                };
                if mode == Session && !linked {
                    s.set_selected(previous.get());
                    context.toast(tr("Link the keyring to turn this option on."));
                    return;
                }
                let mut config = vault_monitor::load_autolock_config();
                config.set_mode(&id, mode);
                if vault_monitor::save_autolock_config(&config).is_err() {
                    s.set_selected(previous.get());
                    context.toast(tr("The opening preference could not be saved."));
                } else {
                    previous.set(index);
                }
            });
            self.list.append(&row);
        }
    }
}

/// KDE may finish updating logind and mounting vaults after the screen closes.
/// Refresh once after the monitor's next tick, and only on a visible vault page.
pub(super) fn refresh_on_unlock(ctx: &AppCtx, page: &gtk::Box, refresh: &Rc<dyn Fn()>) {
    let Some(bus) = ctx
        .window
        .application()
        .and_then(|app| app.dbus_connection())
    else {
        return;
    };
    let weak_page = page.downgrade();
    let refresh = Rc::downgrade(refresh);
    let id = bus.signal_subscribe(
        Some("org.freedesktop.ScreenSaver"),
        Some("org.freedesktop.ScreenSaver"),
        Some("ActiveChanged"),
        Some("/ScreenSaver"),
        None,
        gtk::gio::DBusSignalFlags::NONE,
        move |_, _, _, _, _, args| {
            if args.get::<(bool,)>() != Some((false,))
                || !weak_page.upgrade().is_some_and(|p| p.is_mapped())
            {
                return;
            }
            let page = weak_page.clone();
            let refresh = refresh.clone();
            gtk::glib::timeout_add_local_once(std::time::Duration::from_secs(6), move || {
                if page.upgrade().is_some_and(|p| p.is_mapped())
                    && let Some(refresh) = refresh.upgrade()
                {
                    refresh();
                }
            });
        },
    );
    let subscription = Cell::new(Some(id));
    page.connect_destroy(move |_| {
        if let Some(id) = subscription.take() {
            bus.signal_unsubscribe(id);
        }
    });
}
