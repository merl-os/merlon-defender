use crate::ui_helpers::{AppCtx, RefreshSlot, prompt_single_input};
use adw::prelude::*;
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
    access: adw::ExpanderRow,
    policies: gtk::ListBox,
}

impl Controls {
    pub(super) fn new(
        ctx: &AppCtx,
        group: &adw::PreferencesGroup,
        page: &adw::PreferencesPage,
        refresh: &RefreshSlot,
    ) -> Self {
        let row = adw::ActionRow::builder()
            .title("Desbloqueo con el escritorio")
            .visible(false)
            .build();
        let button = gtk::Button::with_label("Vincular");
        button.set_valign(gtk::Align::Center);
        row.add_suffix(&button);
        row.add_prefix(&super::icon(None, "system-lock-screen-symbolic"));
        group.add(&row);
        let options = adw::PreferencesGroup::builder()
            .title("Apertura y permisos")
            .build();
        page.add(&options);
        let choices = adw::ExpanderRow::builder()
            .title("Cuándo abrir cada bóveda")
            .visible(false)
            .build();
        let list = gtk::ListBox::new();
        list.set_selection_mode(gtk::SelectionMode::None);
        choices.add_row(&list);
        options.add(&choices);
        let access = adw::ExpanderRow::builder()
            .title("Acceso a los datos de Flatpak")
            .subtitle("Elige cómo se controla el acceso a cada aplicación cifrada.")
            .build();
        let policies = gtk::ListBox::new();
        policies.set_selection_mode(gtk::SelectionMode::None);
        access.add_row(&policies);
        options.add(&access);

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
                        ctx.toast(if link {"Cartera vinculada al escritorio"} else {"Clave retirada del llavero"});
                    } else {
                        ctx.toast("Comprueba la clave maestra y desbloquea el llavero del escritorio.");
                    }
                    if let Some(f)=refresh.borrow().as_ref() {f();}
                });
            };
            if state.get() {
                save(None);
            } else {
                prompt_single_input(
                    &ctx.window,
                    "Vincular la cartera al escritorio",
                    "El llavero del escritorio guardará la clave maestra. Otras aplicaciones con acceso a ese llavero podrían leerla. Después podrás elegir qué bóvedas abrir al desbloquear la sesión.",
                    "Clave maestra de Aegis",
                    "Vincular",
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
            access,
            policies,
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
        use access::Mode::*;
        use aegis_core::vault_manager::{FlatpakVaultMode, access};
        while let Some(row) = self.policies.first_child() {
            self.policies.remove(&row);
        }
        self.policies.append(&adw::ActionRow::builder()
            .title("Modos de acceso")
            .subtitle("Monitorización solo avisa. Interactivo pide permiso durante 30 s. Estricto limita el acceso a la aplicación.")
            .build());
        let mut has_policies = false;
        for app in apps
            .iter()
            .filter(|a| a.managed_by_wallet && a.mode == FlatpakVaultMode::DirectVault)
        {
            has_policies = true;
            let modes = [Monitor, Interactive, Strict];
            let current = access::mode(&app.app_id).ok();
            let index = modes
                .iter()
                .position(|m| Some(*m) == current)
                .map_or(gtk::INVALID_LIST_POSITION, |i| i as u32);
            let row = adw::ComboRow::builder()
                .use_markup(false)
                .title(&app.name)
                .subtitle(if app.running || app.vault_open {
                    "Cierra la aplicación y la bóveda para cambiar el acceso."
                } else if current.is_none() {
                    "Configuración dañada. Selecciona un modo."
                } else {
                    &app.app_id
                })
                .model(&gtk::StringList::new(&[
                    "Monitorización",
                    "Interactivo",
                    "Estricto",
                ]))
                .selected(index)
                .sensitive(!app.running && !app.vault_open)
                .build();
            let previous = Rc::new(Cell::new(index));
            let id = app.app_id.clone();
            let context = ctx.clone();
            row.connect_selected_notify(move |s| {
                let index = s.selected();
                if previous.get() == index {
                    return;
                }
                let Some(&next) = modes.get(index as usize) else {
                    return;
                };
                let id = id.clone();
                let weak = s.downgrade();
                let old = previous.replace(index);
                let restore = previous.clone();
                let done = context.clone();
                s.set_sensitive(false);
                context.spawn_bg(
                    move || access::set_mode(&id, next),
                    move |result| {
                        if let Some(row) = weak.upgrade() {
                            if let Err(message) = result {
                                restore.set(old);
                                row.set_selected(old);
                                done.toast(&message);
                            } else {
                                done.toast("Política guardada para la próxima apertura con Aegis.");
                            }
                            row.set_sensitive(true);
                        }
                    },
                );
            });
            self.policies.append(&row);
        }
        self.access.set_visible(has_policies);
        self.row.set_visible(ws.initialized);
        self.linked.set(linked == Some(true));
        self.button.set_sensitive(linked.is_some());
        self.button.set_label(if self.linked.get() {
            "Desvincular"
        } else {
            "Vincular"
        });
        self.row.set_subtitle(match linked {
            Some(true) => "Llavero vinculado. Si cambias la clave maestra, vuelve a vincularlo.",
            Some(false) => "Abre tus bóvedas sin repetir la clave maestra en una sesión desbloqueada.",
            None => "Llavero no disponible. Usa la clave maestra o actualiza esta página tras desbloquearlo.",
        });
        while let Some(child) = self.list.first_child() {
            self.list.remove(&child);
        }
        use vault_monitor::OpenMode::*;
        let visible = ws.initialized && !ws.managed_vaults.is_empty();
        self.choices.set_visible(visible);
        self.options.set_visible(visible || has_policies);
        let subtitle = if let Some(report) = aegis_core::vault_manager::session::last_unlock() {
            format!(
                "Último intento {} · {} abiertas · {} ya abiertas · {} pendientes",
                report
                    .timestamp
                    .with_timezone(&chrono::Local)
                    .format("%H:%M"),
                report.opened,
                report.already_open,
                report.skipped
            )
        } else {
            "Elige si se abre con la aplicación, al desbloquear la sesión o de forma manual."
                .to_string()
        };
        self.choices.set_subtitle(&subtitle);
        self.list.append(&adw::ActionRow::builder()
            .title("Opciones de apertura")
            .subtitle("Bajo demanda abre la bóveda al iniciar la aplicación. Manual pide la clave. Para abrir al desbloquear la sesión, vincula el llavero.")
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
            let mut labels = vec!["Bajo demanda", "Manual"];
            if linked || current == Session {
                modes.push(Session);
                labels.push(if linked {
                    "Al desbloquear"
                } else {
                    "Sin llavero (en pausa)"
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
                    context.toast("Vincula el llavero para activar esta opción.");
                    return;
                }
                let mut config = vault_monitor::load_autolock_config();
                config.set_mode(&id, mode);
                if vault_monitor::save_autolock_config(&config).is_err() {
                    s.set_selected(previous.get());
                    context.toast("No se pudo guardar la preferencia de apertura.");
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
