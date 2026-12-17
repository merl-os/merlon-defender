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
    pub widget: adw::PreferencesPage,
    refresh_fn: Rc<dyn Fn()>,
}

impl VaultsPage {
    pub fn build(ctx: AppCtx) -> Self {
        let page = adw::PreferencesPage::new();
        page.set_title("Bóvedas y Flatpaks");
        page.set_icon_name(Some("changes-prevent-symbolic"));

        let wallet_state: Rc<RefCell<Option<WalletStatus>>> = Rc::new(RefCell::new(None));
        let health = crate::diagnostics::HealthBanner::attach(
            &page,
            ctx.clone(),
            "vaults",
            crate::audit_cache::View::Vaults,
        );

        // 1. oo7 Master Wallet Group
        let wallet_group = adw::PreferencesGroup::new();
        wallet_group.set_title("Cartera y acceso");
        wallet_group.set_description(Some(
            "La clave maestra protege las claves individuales de tus bóvedas.",
        ));

        let wallet_row = adw::ActionRow::builder().use_markup(false).build();
        wallet_row.set_title("Estado de la cartera");
        wallet_row.set_subtitle("Consultando...");
        let wallet_badge_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        wallet_badge_box.set_valign(gtk::Align::Center);
        let btn_wallet_action = gtk::Button::with_label("Inicializar cartera");
        btn_wallet_action.set_valign(gtk::Align::Center);
        let btn_new_vault = gtk::Button::with_label("+ Nueva bóveda");
        btn_new_vault.set_valign(gtk::Align::Center);
        wallet_row.add_suffix(&wallet_badge_box);
        wallet_row.add_suffix(&btn_wallet_action);
        wallet_group.set_header_suffix(Some(&btn_new_vault));
        wallet_group.add(&wallet_row);
        let refresh_holder: crate::ui_helpers::RefreshSlot = Rc::new(RefCell::new(None));
        let desktop_controls = desktop::Controls::new(&ctx, &wallet_group, &refresh_holder);
        page.add(&wallet_group);

        // 2. Open / Monitored Vaults (integrated native monitor from aegis-watchd)
        let open_group = adw::PreferencesGroup::new();
        open_group.set_title("Mis bóvedas");
        open_group.set_description(Some(
            "Abre o cierra una bóveda y consulta qué aplicaciones la utilizan.",
        ));
        let mon_header_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        mon_header_box.set_valign(gtk::Align::Center);
        let btn_toggle_autolock = gtk::Button::with_label("Pausar autocierre");
        btn_toggle_autolock.add_css_class("flat");
        let btn_close_all = gtk::Button::with_label("Cerrar todas");
        btn_close_all.set_visible(false);
        btn_close_all.set_tooltip_text(Some(
            "Las bóvedas con aplicaciones Flatpak activas se mantendrán abiertas.",
        ));
        mon_header_box.append(&btn_toggle_autolock);
        mon_header_box.append(&btn_close_all);
        open_group.set_header_suffix(Some(&mon_header_box));
        let open_list = gtk::ListBox::new();
        open_list.add_css_class("boxed-list");
        open_list.set_selection_mode(gtk::SelectionMode::None);
        open_group.add(&open_list);
        page.add(&open_group);

        // 3. Sensitive App Suggestions
        let sug_group = adw::PreferencesGroup::new();
        sug_group.set_title("Cifrado recomendado");
        let btn_reset_sugs = gtk::Button::with_label("Restablecer descartadas");
        btn_reset_sugs.add_css_class("flat");
        btn_reset_sugs.set_valign(gtk::Align::Center);
        sug_group.set_header_suffix(Some(&btn_reset_sugs));
        let sug_list = gtk::ListBox::new();
        sug_list.add_css_class("boxed-list");
        sug_list.set_selection_mode(gtk::SelectionMode::None);
        sug_group.add(&sug_list);
        page.add(&sug_group);

        // 4. Universal Flatpak Vaulting
        let fp_group = adw::PreferencesGroup::new();
        fp_group.set_title("Aplicaciones Flatpak");
        fp_group.set_description(Some(
            "Cifra los datos privados de cada aplicación. Los archivos externos quedan fuera de la bóveda.",
        ));
        let fp_list = gtk::ListBox::new();
        fp_list.add_css_class("boxed-list");
        fp_list.set_selection_mode(gtk::SelectionMode::None);
        let search = gtk::SearchEntry::builder()
            .placeholder_text("Buscar por nombre o identificador")
            .margin_bottom(8)
            .build();
        let query = search.downgrade();
        fp_list.set_filter_func(move |item| {
            let Some(search) = query.upgrade() else {
                return true;
            };
            let query = search.text().trim().to_lowercase();
            item.downcast_ref::<adw::ActionRow>().is_none_or(|row| {
                row.title().to_lowercase().contains(&query)
                    || row
                        .subtitle()
                        .is_none_or(|text| text.to_lowercase().contains(&query))
            })
        });
        let list = fp_list.downgrade();
        search.connect_search_changed(move |_| {
            if let Some(list) = list.upgrade() {
                list.invalidate_filter();
            }
        });
        fp_group.add(&search);
        fp_group.add(&fp_list);
        page.add(&fp_group);

        let render_all = {
            let ctx = ctx.clone();
            let wallet_state = Rc::clone(&wallet_state);
            let wallet_row = wallet_row.clone();
            let wallet_badge_box = wallet_badge_box.clone();
            let btn_wallet_action = btn_wallet_action.clone();
            let open_list = open_list.clone();
            let btn_toggle_autolock = btn_toggle_autolock.clone();
            let btn_close_all = btn_close_all.clone();
            let sug_group = sug_group.clone();
            let sug_list = sug_list.clone();
            let fp_list = fp_list.clone();
            let rh = Rc::clone(&refresh_holder);

            Rc::new(
                move |ws: WalletStatus,
                      linked: Option<bool>,
                      vst: Option<VaultMonitorState>,
                      apps: Vec<FlatpakAppVaultInfo>| {
                    while let Some(ch) = wallet_badge_box.first_child() {
                        wallet_badge_box.remove(&ch);
                    }
                    desktop_controls.render(&ctx, &ws, linked, &apps);
                    if ws.initialized {
                        wallet_badge_box.append(&status_pill("ACTIVA · oo7", "aegis-pill-ok"));
                        wallet_row.set_title("Cartera de Aegis");
                        wallet_row.set_subtitle(&format!(
                            "Bóvedas vinculadas: {}",
                            ws.managed_vaults.len()
                        ));
                        btn_wallet_action.set_label("Cambiar clave");
                        btn_wallet_action.remove_css_class("suggested-action");
                    } else {
                        wallet_row.set_title("Cartera maestra sin configurar");
                        wallet_row.set_subtitle("Protege tus bóvedas con una sola clave.");
                        btn_wallet_action.set_label("Inicializar cartera");
                        btn_wallet_action.add_css_class("suggested-action");
                    }
                    *wallet_state.borrow_mut() = Some(ws.clone());

                    monitor::render(
                        &ctx,
                        &rh,
                        &open_list,
                        &btn_toggle_autolock,
                        &btn_close_all,
                        &apps,
                        vst,
                    );
                    flatpak::render_suggestions(
                        &ctx,
                        &rh,
                        &sug_group,
                        &sug_list,
                        &apps,
                        ws.initialized,
                    );
                    flatpak::render_apps(&ctx, &rh, &fp_list, apps, ws.initialized);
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
                        (ws, vs, fp, linked)
                    },
                    move |(ws, vs, fp, linked)| ra(ws, linked, vs, fp),
                );
            })
        };
        *refresh_holder.borrow_mut() = Some(Rc::clone(&refresh_fn));
        desktop::refresh_on_unlock(&ctx, &page, &refresh_fn);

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
                        "Cambiar Contraseña Maestra (oo7)",
                        "Introduce tu Contraseña Maestra actual y la nueva contraseña maestra (las claves internas de cada bóveda no cambian).",
                    [Field::Password("Contraseña Maestra actual"), Field::Password("Nueva Contraseña Maestra")],
                        "Cambiar contraseña",
                        move |old_pw, new_pw| {
                            if new_pw.is_empty() {
                                c2.toast("La nueva contraseña maestra no puede estar vacía");
                                return;
                            }
                            let c3 = c2.clone();
                            let rf3 = Rc::clone(&rf2);
                            c2.toast("Actualizando Contraseña Maestra...");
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
                    prompt_two_inputs(
                        &ctx.window,
                        "Inicializar Cartera Maestra (oo7)",
                        "Elige una Contraseña Maestra fuerte. Todas tus futuras bóvedas usarán claves aleatorias de 256 bits guardadas aquí.",
                    [Field::Password("Nueva Contraseña Maestra"), Field::Password("Repite la Contraseña Maestra")],
                        "Inicializar cartera",
                        move |pw1, pw2| {
                            if pw1 != pw2 {
                                c2.toast("Las contraseñas no coinciden");
                                return;
                            }
                            let c3 = c2.clone();
                            let rf3 = Rc::clone(&rf2);
                            c2.toast("Inicializando cartera oo7...");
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
            let rf = Rc::clone(&refresh_fn);
            btn_new_vault.connect_clicked(move |_| {
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                prompt_two_inputs(
                    &ctx.window,
                    "Crear nueva bóveda cifrada",
                    "Introduce el nombre de la nueva bóveda (en ~/Vaults/<nombre>) y tu Contraseña Maestra o contraseña de bóveda.",
                    [Field::Text("Nombre de la bóveda (ej. Documentos)"), Field::Password("Contraseña Maestra / contraseña")],
                    "Crear bóveda",
                    move |name, pw| {
                        let c3 = c2.clone();
                        let rf3 = Rc::clone(&rf2);
                        let pass = if pw.is_empty() { None } else { Some(pw) };
                        c2.toast(&format!("Creando bóveda {name}..."));
                        c2.spawn_action(
                            move || vault_manager::create_vault(&name, pass),
                            move |out| {
                                c3.toast(&out.message);
                                rf3();
                            },
                        );
                    },
                );
            });
        }

        // Toggle integrated auto-lock & Close All Vaults buttons
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_fn);
            btn_toggle_autolock.connect_clicked(move |_| {
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                ctx.spawn_action(vault_monitor::toggle_autolock, move |out| {
                    c2.toast(&out.message);
                    rf2();
                });
            });
        }
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_fn);
            btn_close_all.connect_clicked(move |_| {
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                ctx.toast("Cerrando todas las bóvedas abiertas...");
                ctx.spawn_action(vault_monitor::close_all_open_vaults, move |out| {
                    c2.toast(&out.message);
                    rf2();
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
            widget: page,
            refresh_fn,
        }
    }

    pub fn refresh(&self) {
        (self.refresh_fn)();
    }
}
