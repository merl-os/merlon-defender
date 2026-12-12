use crate::ui_helpers::Field;
use crate::ui_helpers::{
    AppCtx, clear_listbox, prompt_single_input, prompt_two_inputs, status_pill,
};
use adw::prelude::*;
use aegis_core::shields::vaults::{VaultMonitorState, load_vault_state};
use aegis_core::vault_manager::{self, FlatpakAppVaultInfo, FlatpakVaultMode, format_bytes};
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

        // 1. oo7 Master Wallet Group
        let wallet_group = adw::PreferencesGroup::new();
        wallet_group.set_title("Cartera maestra de claves (oo7)");
        wallet_group.set_description(Some(
            "Almacena una clave aleatoria única de 256 bits por cada bóveda protegida por una sola Contraseña Maestra",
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
        wallet_row.add_suffix(&btn_new_vault);
        wallet_group.add(&wallet_row);
        page.add(&wallet_group);

        // 2. Open / Monitored Vaults (integrated native monitor from aegis-watchd)
        let open_group = adw::PreferencesGroup::new();
        open_group.set_title("Monitor integrado de bóvedas (gocryptfs)");
        open_group.set_description(Some(
            "Estado en vivo y autocierre automático integrado en Aegis (sin widgets externos)",
        ));
        let mon_header_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        mon_header_box.set_valign(gtk::Align::Center);
        let btn_toggle_autolock = gtk::Button::with_label("Pausar autocierre");
        btn_toggle_autolock.add_css_class("flat");
        let btn_close_all = gtk::Button::with_label("Cerrar todas");
        btn_close_all.set_visible(false);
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
        sug_group.set_title("Apps sensibles sugeridas para cifrar");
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
        fp_group.set_title("Cifrado universal de aplicaciones Flatpak");
        fp_group.set_description(Some(
            "Guarda los datos de cada aplicación Flatpak en una bóveda cifrada independiente.",
        ));
        let fp_list = gtk::ListBox::new();
        fp_list.add_css_class("boxed-list");
        fp_list.set_selection_mode(gtk::SelectionMode::None);
        fp_group.add(&fp_list);
        page.add(&fp_group);

        let refresh_holder: crate::ui_helpers::RefreshSlot = Rc::new(RefCell::new(None));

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
                      vst: Option<VaultMonitorState>,
                      apps: Vec<FlatpakAppVaultInfo>| {
                    while let Some(ch) = wallet_badge_box.first_child() {
                        wallet_badge_box.remove(&ch);
                    }
                    if ws.initialized {
                        wallet_badge_box.append(&status_pill("ACTIVA · oo7", "aegis-pill-ok"));
                        wallet_row.set_title("Cartera maestra Aegis (AES-256 / PBKDF2)");
                        wallet_row.set_subtitle(&format!("Archivo: {}", ws.keyring_path));
                        btn_wallet_action.set_label("Cambiar clave maestra");
                        btn_wallet_action.remove_css_class("suggested-action");
                    } else {
                        wallet_badge_box.append(&status_pill("NO INICIALIZADA", "aegis-pill-warn"));
                        wallet_row.set_title("Cartera maestra sin configurar");
                        wallet_row.set_subtitle(
                            "Inicialízala para gestionar todas tus bóvedas con una sola Contraseña Maestra",
                        );
                        btn_wallet_action.set_label("Inicializar cartera");
                        btn_wallet_action.add_css_class("suggested-action");
                    }
                    *wallet_state.borrow_mut() = Some(ws.clone());

                    // Vault monitor entries
                    clear_listbox(&open_list);
                    if let Some(ref st) = vst {
                        btn_toggle_autolock.set_label(if st.autolock_enabled {
                            "Autocierre: ON (pausar)"
                        } else {
                            "Autocierre: PAUSADO (activar)"
                        });
                        btn_close_all.set_visible(st.open_count > 0);
                        if st.open_count > 0 {
                            btn_close_all.set_label(&format!("Cerrar todas ({})", st.open_count));
                        }
                        if st.vaults.is_empty() {
                            let r = adw::ActionRow::builder().use_markup(false).build();
                            r.set_title("Sin bóvedas registradas en Plasma Vaults");
                            open_list.append(&r);
                        } else {
                            for v in &st.vaults {
                                let row = adw::ActionRow::builder().use_markup(false).build();
                                row.set_title(&v.name);
                                if v.open {
                                    let procs = if v.apps.is_empty() {
                                        if let Some(secs) = v.closing_in {
                                            format!("sin apps · cerrando en {secs} s")
                                        } else {
                                            "sin procesos activos".to_string()
                                        }
                                    } else {
                                        let names: Vec<String> = v
                                            .apps
                                            .iter()
                                            .map(|a| format!("{} ({} proc)", a.name, a.processes))
                                            .collect();
                                        format!("en uso por: {}", names.join(", "))
                                    };
                                    row.set_subtitle(&format!("{} · {procs}", v.mount_point));
                                    row.add_suffix(&status_pill("ABIERTA", "aegis-pill-warn"));

                                    let close_btn = gtk::Button::with_label("Cerrar");
                                    close_btn.set_valign(gtk::Align::Center);
                                    let dev = v.device.clone();
                                    let c2 = ctx.clone();
                                    let rh2 = Rc::clone(&rh);
                                    close_btn.connect_clicked(move |b| {
                                        b.set_sensitive(false);
                                        let d = dev.clone();
                                        let c3 = c2.clone();
                                        let rh3 = Rc::clone(&rh2);
                                        c2.toast("Cerrando bóveda...");
                                        c2.spawn_action(
                                            move || vault_manager::close_vault_by_device(&d),
                                            move |out| {
                                                c3.toast(&out.message);
                                                if let Some(ref f) = *rh3.borrow() {
                                                    f();
                                                }
                                            },
                                        );
                                    });
                                    row.add_suffix(&close_btn);
                                } else {
                                    row.set_subtitle(&format!(
                                        "{} · Cifrada y cerrada",
                                        v.mount_point
                                    ));
                                    row.add_suffix(&status_pill("CERRADA", "aegis-pill-ok"));

                                    let open_btn = gtk::Button::with_label("Abrir");
                                    open_btn.set_valign(gtk::Align::Center);
                                    let dev = v.device.clone();
                                    let c2 = ctx.clone();
                                    let rh2 = Rc::clone(&rh);
                                    open_btn.connect_clicked(move |b| {
                                        b.set_sensitive(false);
                                        let d = dev.clone();
                                        let c3 = c2.clone();
                                        let rh3 = Rc::clone(&rh2);
                                        c2.toast("Abriendo bóveda...");
                                        c2.spawn_action(
                                            move || vault_manager::open_vault_by_device(&d),
                                            move |out| {
                                                c3.toast(&out.message);
                                                if let Some(ref f) = *rh3.borrow() {
                                                    f();
                                                }
                                            },
                                        );
                                    });
                                    row.add_suffix(&open_btn);
                                }
                                open_list.append(&row);
                            }
                        }
                    } else {
                        btn_close_all.set_visible(false);
                        let r = adw::ActionRow::builder().use_markup(false).build();
                        r.set_title("Monitor de bóvedas esperando a aegis-watchd");
                        r.set_subtitle(
                            "El monitor integrado se activa automáticamente con `aegis-watchd.service`",
                        );
                        open_list.append(&r);
                    }

                    // Pending suggestions
                    clear_listbox(&sug_list);
                    let pending: Vec<&FlatpakAppVaultInfo> = apps
                        .iter()
                        .filter(|a| {
                            a.recommended_to_encrypt
                                && !a.suggestion_dismissed
                                && matches!(a.mode, FlatpakVaultMode::Unprotected)
                        })
                        .collect();
                    sug_group.set_visible(!pending.is_empty());
                    for app in pending {
                        let row = adw::ActionRow::builder().use_markup(false).build();
                        row.set_title(&app.name);
                        row.set_subtitle(&format!(
                            "{} · {} sin cifrar",
                            app.app_id,
                            format_bytes(app.data_size_bytes)
                        ));
                        row.add_suffix(&status_pill("RECOMENDADA", "aegis-pill-warn"));

                        let enc_btn = gtk::Button::with_label("Cifrar");
                        enc_btn.add_css_class("suggested-action");
                        enc_btn.set_valign(gtk::Align::Center);
                        let id1 = app.app_id.clone();
                        let name1 = app.name.clone();
                        let wallet_ready = ws.initialized;
                        let c2 = ctx.clone();
                        let rh2 = Rc::clone(&rh);
                        enc_btn.connect_clicked(move |_| {
                            prompt_encrypt_app(
                                c2.clone(),
                                id1.clone(),
                                name1.clone(),
                                wallet_ready,
                                Rc::clone(&rh2),
                            );
                        });

                        let dis_btn = gtk::Button::with_label("No recordar");
                        dis_btn.add_css_class("flat");
                        dis_btn.set_valign(gtk::Align::Center);
                        let id2 = app.app_id.clone();
                        let c3 = ctx.clone();
                        let rh3 = Rc::clone(&rh);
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

                        row.add_suffix(&dis_btn);
                        row.add_suffix(&enc_btn);
                        sug_list.append(&row);
                    }

                    // Full Flatpak apps list
                    clear_listbox(&fp_list);
                    if apps.is_empty() {
                        let r = adw::ActionRow::builder().use_markup(false).build();
                        r.set_title("No se han encontrado aplicaciones Flatpak instaladas");
                        fp_list.append(&r);
                    } else {
                        for app in apps {
                            let row = adw::ActionRow::builder().use_markup(false).build();
                            row.set_title(&app.name);
                            let size_txt = format_bytes(app.data_size_bytes);
                            let (badge_txt, badge_css, is_enc) = match app.mode {
                                FlatpakVaultMode::DirectVault => {
                                    if app.vault_open {
                                        ("CIFRADA · ABIERTA", "aegis-pill-warn", true)
                                    } else {
                                        ("CIFRADA · CERRADA", "aegis-pill-ok", true)
                                    }
                                }
                                FlatpakVaultMode::Unprotected => {
                                    ("SIN CIFRAR", "aegis-pill-muted", false)
                                }
                            };
                            row.set_subtitle(&format!("{} · {size_txt}", app.app_id));
                            row.add_suffix(&status_pill(badge_txt, badge_css));

                            let btn = if is_enc {
                                gtk::Button::with_label("Descifrar")
                            } else {
                                let b = gtk::Button::with_label("Cifrar");
                                b.add_css_class("suggested-action");
                                b
                            };
                            btn.set_valign(gtk::Align::Center);
                            let id = app.app_id.clone();
                            let dname = app.name.clone();
                            let wallet_ready = ws.initialized;
                            let c2 = ctx.clone();
                            let rh2 = Rc::clone(&rh);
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
                            row.add_suffix(&btn);
                            fp_list.append(&row);
                        }
                    }
                },
            )
        };

        let refresh_fn: Rc<dyn Fn()> = {
            let loader = crate::ui_helpers::PageLoader::new(&page);
            let ctx = ctx.clone();
            let render_all = Rc::clone(&render_all);
            Rc::new(move || {
                let eng = Arc::clone(&ctx.engine);
                let ra = Rc::clone(&render_all);
                loader.load(
                    &ctx,
                    move || {
                        let ws = eng.wallet_status();
                        let vs = load_vault_state(&eng.config);
                        let fp = eng.flatpak_vault_apps();
                        (ws, vs, fp)
                    },
                    move |(ws, vs, fp)| ra(ws, vs, fp),
                );
            })
        };
        *refresh_holder.borrow_mut() = Some(Rc::clone(&refresh_fn));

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

fn prompt_encrypt_app(
    ctx: AppCtx,
    app_id: String,
    display_name: String,
    wallet_ready: bool,
    refresh_holder: crate::ui_helpers::RefreshSlot,
) {
    let body = if wallet_ready {
        format!(
            "Introduce tu Contraseña Maestra de la cartera oo7 para cifrar los datos de {display_name} ({app_id}) con una clave aleatoria única de 256 bits. Asegúrate de cerrar la app antes."
        )
    } else {
        format!(
            "Introduce una contraseña para cifrar los datos de {display_name} ({app_id}). Asegúrate de cerrar la app antes."
        )
    };
    let c2 = ctx.clone();
    prompt_single_input(
        &ctx.window,
        &format!("Cifrar {display_name}"),
        &body,
        if wallet_ready {
            "Contraseña Maestra (oo7)"
        } else {
            "Contraseña de la bóveda"
        },
        "Cifrar aplicación",
        true,
        move |pw| {
            let id = app_id.clone();
            let c3 = c2.clone();
            let rh = Rc::clone(&refresh_holder);
            c2.toast(&format!("Cifrando {display_name}..."));
            c2.spawn_action(
                move || vault_manager::encrypt_flatpak_app(&id, Some(pw)),
                move |out| {
                    c3.toast(&out.message);
                    if let Some(ref f) = *rh.borrow() {
                        f();
                    }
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
    refresh_holder: crate::ui_helpers::RefreshSlot,
) {
    let body = format!(
        "Introduce tu {} para descifrar y restaurar los datos de {display_name} ({app_id}) a texto plano. Asegúrate de cerrar la app antes.",
        if wallet_ready {
            "Contraseña Maestra (oo7)"
        } else {
            "contraseña de la bóveda"
        }
    );
    let c2 = ctx.clone();
    prompt_single_input(
        &ctx.window,
        &format!("Descifrar {display_name}"),
        &body,
        if wallet_ready {
            "Contraseña Maestra (oo7)"
        } else {
            "Contraseña de la bóveda"
        },
        "Descifrar aplicación",
        true,
        move |pw| {
            let id = app_id.clone();
            let c3 = c2.clone();
            let rh = Rc::clone(&refresh_holder);
            c2.toast(&format!("Descifrando {display_name}..."));
            c2.spawn_action(
                move || vault_manager::decrypt_flatpak_app(&id, Some(pw)),
                move |out| {
                    c3.toast(&out.message);
                    if let Some(ref f) = *rh.borrow() {
                        f();
                    }
                },
            );
        },
    );
}
