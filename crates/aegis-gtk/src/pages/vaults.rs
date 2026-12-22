mod backup;
mod desktop;
mod flatpak;
mod monitor;
use crate::ui_helpers::Field;
use crate::ui_helpers::{AppCtx, prompt_two_inputs, status_pill};
use adw::prelude::*;
use aegis_core::shields::vaults::{VaultMonitorState, load_vault_state};
use aegis_core::vault_manager::{self, FlatpakAppVaultInfo};
use aegis_core::vault_monitor;
use aegis_core::wallet::{self, WalletStatus};
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

pub struct VaultsPage {
    pub widget: gtk::Box,
    refresh_fn: Rc<dyn Fn()>,
}

impl VaultsPage {
    pub fn build(ctx: AppCtx) -> Self {
        let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
        root.add_css_class("aegis-vaults");
        let stack = adw::ViewStack::builder().vexpand(true).build();
        let section = |name: &str, title: &str, icon: &str| {
            let item = adw::PreferencesPage::new();
            stack
                .add_titled(&item, Some(name), title)
                .set_icon_name(Some(icon));
            item
        };
        let page = section("vaults", "Mis bóvedas", "changes-prevent-symbolic");
        let applications = section("apps", "Aplicaciones", "view-grid-symbolic");
        let settings = section("wallet", "Cartera y acceso", "preferences-system-symbolic");
        let switcher = adw::ViewSwitcher::builder()
            .stack(&stack)
            .policy(adw::ViewSwitcherPolicy::Wide)
            .halign(gtk::Align::Center)
            .margin_top(8)
            .margin_bottom(6)
            .build();
        root.append(&switcher);
        root.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        root.append(&stack);
        for section in [&applications, &settings] {
            page.bind_property("sensitive", section, "sensitive")
                .sync_create()
                .build();
        }

        let wallet_state: Rc<RefCell<Option<WalletStatus>>> = Rc::new(RefCell::new(None));
        let health = crate::diagnostics::HealthBanner::attach(
            &page,
            ctx.clone(),
            "vaults",
            crate::audit_cache::View::Vaults,
        );

        let refresh_holder: crate::ui_helpers::RefreshSlot = Rc::new(RefCell::new(None));
        let monitor = monitor::Panel::new(&page);
        let btn_new_vault = monitor.new_vault.clone();
        let btn_close_all = monitor.close_all.clone();
        let btn_toggle_autolock = monitor.toggle.clone();
        let catalog = flatpak::Catalog::new(&applications);
        let btn_reset_sugs = catalog.reset.clone();

        let wallet_group = adw::PreferencesGroup::builder()
            .title("Clave maestra")
            .build();
        let wallet_row = adw::ActionRow::builder()
            .title("Cartera de Aegis")
            .subtitle("Consultando…")
            .build();
        wallet_row.add_prefix(&icon(None, "changes-prevent-symbolic"));
        let wallet_badge_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        wallet_badge_box.set_valign(gtk::Align::Center);
        let btn_wallet_action = gtk::Button::with_label("Configurar cartera");
        btn_wallet_action.set_valign(gtk::Align::Center);
        wallet_row.add_suffix(&wallet_badge_box);
        wallet_row.add_suffix(&btn_wallet_action);
        wallet_group.add(&wallet_row);
        settings.add(&wallet_group);
        let export_button = backup::attach(&ctx, &settings, &refresh_holder);
        let desktop_controls =
            desktop::Controls::new(&ctx, &wallet_group, &settings, &refresh_holder);

        let render_all = {
            let ctx = ctx.clone();
            let wallet_state = Rc::clone(&wallet_state);
            let wallet_row = wallet_row.clone();
            let wallet_badge_box = wallet_badge_box.clone();
            let btn_wallet_action = btn_wallet_action.clone();
            let rh = Rc::clone(&refresh_holder);

            Rc::new(
                move |ws: WalletStatus,
                      linked: Option<bool>,
                      vst: Option<VaultMonitorState>,
                      apps: Vec<FlatpakAppVaultInfo>,
                      config: vault_monitor::VaultAutolockConfig| {
                    while let Some(ch) = wallet_badge_box.first_child() {
                        wallet_badge_box.remove(&ch);
                    }
                    export_button.set_sensitive(ws.initialized);
                    desktop_controls.render(&ctx, &ws, linked, &apps, &config);
                    if ws.initialized {
                        wallet_badge_box.append(&status_pill("Configurada", "aegis-pill-ok"));
                        wallet_row.set_title("Cartera de Aegis");
                        wallet_row.set_subtitle(&match ws.managed_vaults.len() {
                            0 => "Aún no hay bóvedas vinculadas.".into(),
                            1 => "Guarda la clave de una bóveda.".into(),
                            n => format!("Guarda las claves de {n} bóvedas."),
                        });
                        btn_wallet_action.set_label("Cambiar clave");
                        btn_wallet_action.remove_css_class("suggested-action");
                    } else {
                        wallet_row.set_title("Cartera maestra sin configurar");
                        wallet_row.set_subtitle("Protege tus bóvedas con una sola clave.");
                        btn_wallet_action.set_label("Configurar cartera");
                        btn_wallet_action.add_css_class("suggested-action");
                    }
                    *wallet_state.borrow_mut() = Some(ws.clone());

                    monitor.render(&ctx, &rh, &apps, vst.as_ref(), &config);
                    catalog.render(&ctx, &rh, apps, ws.initialized);
                },
            )
        };

        let refresh_fn: Rc<dyn Fn()> = {
            let loader = crate::ui_helpers::PageLoader::new(&page);
            let ctx = ctx.clone();
            let render_all = Rc::clone(&render_all);
            let health = health.clone();
            let rh = Rc::clone(&refresh_holder);
            Rc::new(move || {
                health.refresh(&ctx, rh.borrow().clone());
                let eng = Arc::clone(&ctx.engine);
                let ra = Rc::clone(&render_all);
                loader.load(
                    &ctx,
                    move || {
                        let ws = eng.wallet_status();
                        let vs = load_vault_state(&eng.config);
                        let fp = eng.flatpak_vault_apps();
                        let linked = if ws.initialized {
                            wallet::desktop::linked().ok()
                        } else {
                            None
                        };
                        (ws, vs, fp, linked, vault_monitor::load_autolock_config())
                    },
                    move |(ws, vs, fp, linked, config)| ra(ws, linked, vs, fp, config),
                );
            })
        };
        *refresh_holder.borrow_mut() = Some(Rc::clone(&refresh_fn));
        desktop::refresh_on_unlock(&ctx, &root, &refresh_fn);

        // Wallet Init / Change Master Password button (native AdwAlertDialog!)
        {
            let ctx = ctx.clone();
            let wallet_state = Rc::clone(&wallet_state);
            let rf = Rc::clone(&refresh_fn);
            btn_wallet_action.connect_clicked(move |_| {
                let state = wallet_state.borrow();
                let Some(state) = state.as_ref() else { return };
                let initialized = state.initialized;
                if initialized {
                    let c2 = ctx.clone();
                    let rf2 = Rc::clone(&rf);
                    prompt_two_inputs(
                        &ctx.window,
                        "Cambiar la clave maestra",
                        "Introduce la clave actual y elige una nueva. Las claves individuales de tus bóvedas se conservarán.",
                        [Field::Password("Clave maestra actual"), Field::NewPassword("Nueva clave maestra")],
                        "Cambiar clave",
                        move |old_pw, new_pw| {
                            if new_pw.is_empty() {
                                c2.toast("La nueva clave maestra no puede estar vacía");
                                return;
                            }
                            let c3 = c2.clone();
                            let rf3 = Rc::clone(&rf2);
                            c2.toast("Actualizando la clave maestra…");
                            c2.spawn_action(
                                move || {
                                    wallet::change_master_password_interactive(
                                        Some(old_pw),
                                        Some(new_pw),
                                    )
                                },
                                move |out| {
                                    c3.toast(&out.message);
                                    rf3();
                                },
                            );
                        },
                    );
                } else {
                    let c2 = ctx.clone();
                    let rf2 = Rc::clone(&rf);
                    crate::ui_helpers::prompt_fields(
                        &ctx.window,
                        "Configurar la cartera",
                        "Elige una clave maestra para proteger las claves individuales de tus bóvedas.",
                        [Field::NewPassword("Nueva clave maestra")],
                        "Configurar cartera",
                        move |[pw1]| {
                            let c3 = c2.clone();
                            let rf3 = Rc::clone(&rf2);
                            c2.toast("Configurando la cartera…");
                            c2.spawn_action(
                                move || wallet::init_wallet_interactive(Some(pw1)),
                                move |out| {
                                    c3.toast(&out.message);
                                    rf3();
                                },
                            );
                        },
                    );
                }
            });
        }

        // New custom vault button
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_holder);
            let wallet_state = wallet_state.clone();
            btn_new_vault.connect_clicked(move |_| {
                let field = if wallet_state.borrow().as_ref().is_some_and(|s| s.initialized) {
                    Field::Password("Clave maestra")
                } else {
                    Field::NewPassword("Nueva clave maestra")
                };
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                prompt_two_inputs(
                    &ctx.window,
                    "Crear nueva bóveda cifrada",
                    "La carpeta se creará en ~/Vaults. Si aún no tienes cartera, elige una clave maestra para configurarla.",
                    [Field::Text("Nombre de la bóveda"), field],
                    "Crear bóveda",
                    move |name, pw| {
                        let c3 = c2.clone();
                        let rf3 = Rc::clone(&rf2);
                        if pw.is_empty() {c2.toast("Introduce la clave maestra."); return;}
                        c2.toast(&format!("Creando bóveda {name}..."));
                        c2.spawn_action(
                            move || vault_manager::create_vault(&name, Some(pw)),
                            move |out| {
                                c3.toast(&out.message);
                                refresh_after_change(&rf3, out.success);
                            },
                        );
                    },
                );
            });
        }

        // Toggle integrated auto-lock & Close All Vaults buttons
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_holder);
            btn_toggle_autolock.connect_clicked(move |_| {
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                ctx.spawn_action(vault_monitor::toggle_autolock, move |out| {
                    c2.toast(&out.message);
                    refresh_after_change(&rf2, out.success);
                });
            });
        }
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_holder);
            btn_close_all.connect_clicked(move |_| {
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                ctx.toast("Cerrando todas las bóvedas abiertas...");
                ctx.spawn_action(vault_monitor::close_all_open_vaults, move |out| {
                    c2.toast(&out.message);
                    refresh_after_change(&rf2, out.success);
                });
            });
        }

        // Reset dismissed suggestions
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_fn);
            btn_reset_sugs.connect_clicked(move |_| {
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                ctx.spawn_action(
                    move || vault_manager::reset_flatpak_suggestion(None),
                    move |out| {
                        c2.toast(&out.message);
                        rf2();
                    },
                );
            });
        }

        Self {
            widget: root,
            refresh_fn,
        }
    }

    pub fn refresh(&self) {
        (self.refresh_fn)();
    }
}

// The monitor publishes mount and auto-lock changes on its next polling cycle.
fn refresh_after_change(slot: &crate::ui_helpers::RefreshSlot, success: bool) {
    if let Some(refresh) = slot.borrow().as_ref() {
        refresh();
        if success {
            let weak = Rc::downgrade(refresh);
            gtk::glib::timeout_add_local_once(std::time::Duration::from_secs(6), move || {
                if let Some(refresh) = weak.upgrade() {
                    refresh();
                }
            });
        }
    }
}

fn icon(app_id: Option<&str>, fallback: &str) -> gtk::Image {
    let image = gtk::Image::new();
    let theme = gtk::IconTheme::for_display(&image.display());
    let name = app_id.filter(|id| theme.has_icon(id)).unwrap_or(fallback);
    image.set_icon_name(Some(name));
    image.set_pixel_size(36);
    image
}

/// Keep details open across reloads, even when the list is reordered.
#[derive(Default)]
struct Expanded(Rc<RefCell<std::collections::HashSet<String>>>);

impl Expanded {
    fn track(&self, id: &str, row: &adw::ExpanderRow) {
        row.set_expanded(self.0.borrow().contains(id));
        let ids = self.0.clone();
        let id = id.to_owned();
        row.connect_expanded_notify(move |row| {
            if row.is_expanded() {
                ids.borrow_mut().insert(id.clone());
            } else {
                ids.borrow_mut().remove(&id);
            }
        });
    }
}

#[cfg(test)]
fn example_app() -> FlatpakAppVaultInfo {
    FlatpakAppVaultInfo {
        app_id: "org.example.desktop".into(),
        name: "Ejemplo".into(),
        version: String::new(),
        installation: "user".into(),
        mode: vault_manager::FlatpakVaultMode::DirectVault,
        vault_device: Some("example.enc".into()),
        vault_name: Some("Flatpak: Ejemplo".into()),
        mount_point: "/example".into(),
        vault_open: false,
        mount_occupied: false,
        launcher_wrapped: true,
        data_size_bytes: 0,
        running: false,
        recommended_to_encrypt: false,
        suggestion_dismissed: false,
        managed_by_wallet: true,
    }
}
