use crate::ui_helpers::Field;
use crate::ui_helpers::{
    AppCtx, clear_listbox, prompt_single_input, prompt_two_inputs, status_pill,
};
use adw::prelude::*;
use aegis_core::vpn_config::{self, VpnLiveState, VpnMode};
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

pub struct VpnPage {
    pub widget: adw::PreferencesPage,
    refresh_fn: Rc<dyn Fn()>,
}

impl VpnPage {
    pub fn build(ctx: AppCtx) -> Self {
        let page = adw::PreferencesPage::new();
        page.set_title("VPN y Excepciones");
        page.set_icon_name(Some("network-vpn-symbolic"));

        let live_state: Rc<RefCell<Option<VpnLiveState>>> = Rc::new(RefCell::new(None));
        let syncing = Rc::new(Cell::new(false));
        let health = crate::diagnostics::HealthBanner::attach(
            &page,
            ctx.clone(),
            "vpn",
            crate::audit_cache::View::Vpn,
        );

        // 1. Live VPN Tunnel Status & Global Policy
        let status_group = adw::PreferencesGroup::new();
        status_group.set_title("Túnel VPN global (Cloudflare WARP / WireGuard)");

        let status_row = adw::ActionRow::builder().use_markup(false).build();
        status_row.set_title("Túnel WireGuard");
        status_row.set_subtitle("Comprobando estado...");

        let badge_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        badge_box.set_valign(gtk::Align::Center);
        let btn_toggle_vpn = gtk::Button::with_label("Desconectar");
        btn_toggle_vpn.set_valign(gtk::Align::Center);
        status_row.add_suffix(&badge_box);
        status_row.add_suffix(&btn_toggle_vpn);

        let mode_labels: Vec<&str> = VpnMode::ALL.iter().map(|m| m.label()).collect();
        let mode_row = adw::ComboRow::builder().use_markup(false).build();
        mode_row.set_title("Política de arranque global");
        mode_row.set_subtitle(
            "Elige si la VPN se activa siempre al iniciar sesión, bajo demanda manual o desactivada",
        );
        mode_row.set_model(Some(&gtk::StringList::new(&mode_labels)));

        let live_bypass_row = adw::ActionRow::builder().use_markup(false).build();
        live_bypass_row.set_title("Procesos saliendo fuera de la VPN ahora mismo");
        live_bypass_row.set_subtitle("Ninguno activo en vpnbypass.slice");
        let live_pills = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        live_pills.set_valign(gtk::Align::Center);
        live_bypass_row.add_suffix(&live_pills);

        status_group.add(&status_row);
        status_group.add(&mode_row);
        status_group.add(&live_bypass_row);
        page.add(&status_group);

        // 2. Flatpak App Exceptions (1-click, no root!)
        let fp_group = adw::PreferencesGroup::new();
        fp_group.set_title("Excepciones de aplicaciones Flatpak");
        fp_group.set_description(Some(
            "Activa el interruptor para que una app salga directo por tu red física (vpnbypass.slice, sin contraseña de root). Reinicia la app si ya estaba abierta.",
        ));
        let fp_list = gtk::ListBox::new();
        fp_list.add_css_class("boxed-list");
        fp_list.set_selection_mode(gtk::SelectionMode::None);
        fp_group.add(&fp_list);
        page.add(&fp_group);

        // 3. IP / CIDR Exceptions (nftables fwmark 0xca6c)
        let cidr_group = adw::PreferencesGroup::new();
        cidr_group.set_title("Excepciones por IP o subred CIDR");
        cidr_group.set_description(Some(
            "Destinos IPv4/CIDR que saltan el túnel mediante nftables (fwmark 0xca6c, persistente al reiniciar). Las redes locales LAN ya están excluidas automáticamente.",
        ));
        let btn_add_cidr = gtk::Button::with_label("+ Añadir IP / CIDR");
        btn_add_cidr.add_css_class("suggested-action");
        btn_add_cidr.set_valign(gtk::Align::Center);
        cidr_group.set_header_suffix(Some(&btn_add_cidr));

        let cidr_list = gtk::ListBox::new();
        cidr_list.add_css_class("boxed-list");
        cidr_list.set_selection_mode(gtk::SelectionMode::None);
        cidr_group.add(&cidr_list);
        page.add(&cidr_group);

        // 4. Native .desktop Launcher Exceptions (sin-warp)
        let desk_group = adw::PreferencesGroup::new();
        desk_group.set_title("Lanzadores nativos (.desktop con sin-warp)");
        desk_group.set_description(Some(
            "Usa sin-warp para ejecutar aplicaciones nativas fuera del túnel, sin permisos de administrador.",
        ));
        let btn_add_desk = gtk::Button::with_label("+ Añadir .desktop");
        btn_add_desk.set_valign(gtk::Align::Center);
        desk_group.set_header_suffix(Some(&btn_add_desk));

        let desk_list = gtk::ListBox::new();
        desk_list.add_css_class("boxed-list");
        desk_list.set_selection_mode(gtk::SelectionMode::None);
        desk_group.add(&desk_list);
        page.add(&desk_group);

        let refresh_holder: crate::ui_helpers::RefreshSlot = Rc::new(RefCell::new(None));

        let render_state = {
            let ctx = ctx.clone();
            let status_row = status_row.clone();
            let badge_box = badge_box.clone();
            let btn_toggle_vpn = btn_toggle_vpn.clone();
            let mode_row = mode_row.clone();
            let live_bypass_row = live_bypass_row.clone();
            let live_pills = live_pills.clone();
            let fp_list = fp_list.clone();
            let cidr_list = cidr_list.clone();
            let desk_list = desk_list.clone();
            let syncing = Rc::clone(&syncing);
            let rh = Rc::clone(&refresh_holder);

            Rc::new(move |st: &VpnLiveState| {
                syncing.set(true);

                while let Some(ch) = badge_box.first_child() {
                    badge_box.remove(&ch);
                }
                let connected = st.active && st.interface_up;
                if connected {
                    badge_box.append(&status_pill("CONECTADA", "aegis-pill-ok"));
                } else if st.active {
                    badge_box.append(&status_pill("INICIANDO", "aegis-pill-warn"));
                } else {
                    badge_box.append(&status_pill("DESCONECTADA", "aegis-pill-warn"));
                }

                status_row.set_title(&format!(
                    "{} · interfaz `{}`",
                    st.service_unit, st.interface
                ));
                status_row.set_subtitle(&format!(
                    "{} · {} excepciones configuradas ({} apps Flatpak, {} lanzadores, {} IP/CIDR)",
                    st.mode.label(),
                    st.total_exception_count(),
                    st.bypassed_flatpak_count(),
                    st.bypassed_desktop_count(),
                    st.cidr_exceptions.len()
                ));

                if st.active {
                    btn_toggle_vpn.set_label("Desconectar VPN");
                    btn_toggle_vpn.add_css_class("destructive-action");
                    btn_toggle_vpn.remove_css_class("suggested-action");
                } else {
                    btn_toggle_vpn.set_label("Conectar VPN");
                    btn_toggle_vpn.remove_css_class("destructive-action");
                    btn_toggle_vpn.add_css_class("suggested-action");
                }

                let m_idx = VpnMode::ALL.iter().position(|m| *m == st.mode).unwrap_or(0) as u32;
                mode_row.set_selected(m_idx);

                // Live bypassing units
                while let Some(ch) = live_pills.first_child() {
                    live_pills.remove(&ch);
                }
                if st.running_bypass_units.is_empty() {
                    live_bypass_row.set_subtitle(&format!(
                        "{} activo · sin procesos abiertos fuera de la VPN ahora mismo",
                        st.bypass_slice
                    ));
                } else {
                    live_bypass_row.set_subtitle(&format!(
                        "{} unidad(es) en ejecución dentro de {}",
                        st.running_bypass_units.len(),
                        st.bypass_slice
                    ));
                    for unit in &st.running_bypass_units {
                        let pretty = unit
                            .strip_prefix("app-flatpak-")
                            .and_then(|s| s.rsplit_once('-').map(|(id, _)| id))
                            .unwrap_or(unit.as_str());
                        live_pills.append(&status_pill(pretty, "aegis-pill-warn"));
                    }
                }

                // Flatpak SwitchRows
                clear_listbox(&fp_list);
                if st.flatpak_apps.is_empty() {
                    let row = adw::ActionRow::builder().use_markup(false).build();
                    row.set_title("No se han detectado aplicaciones Flatpak");
                    fp_list.append(&row);
                } else {
                    for app in &st.flatpak_apps {
                        let sw = adw::SwitchRow::builder().use_markup(false).build();
                        sw.set_title(&app.name);
                        if app.running_in_bypass {
                            sw.set_subtitle(&format!("{} · EN VIVO fuera de VPN", app.app_id));
                        } else if app.bypassed {
                            sw.set_subtitle(&format!("{} · Directo (sin VPN)", app.app_id));
                        } else {
                            sw.set_subtitle(&format!("{} · Protegida por VPN", app.app_id));
                        }
                        sw.set_active(app.bypassed);

                        let app_id = app.app_id.clone();
                        let c2 = ctx.clone();
                        let rh2 = Rc::clone(&rh);
                        sw.connect_active_notify(move |s| {
                            let bypass = s.is_active();
                            let id = app_id.clone();
                            let eng = Arc::clone(&c2.engine);
                            let c3 = c2.clone();
                            let rh3 = Rc::clone(&rh2);
                            c2.spawn_action(
                                move || {
                                    vpn_config::set_flatpak_vpn_bypass(&id, bypass, &eng.config)
                                },
                                move |out| {
                                    c3.toast(&out.message);
                                    if let Some(ref f) = *rh3.borrow() {
                                        f();
                                    }
                                },
                            );
                        });
                        fp_list.append(&sw);
                    }
                }

                // CIDR list
                clear_listbox(&cidr_list);
                if st.cidr_exceptions.is_empty() {
                    let row = adw::ActionRow::builder().use_markup(false).build();
                    row.set_title("Sin reglas IP / CIDR personalizadas");
                    row.set_subtitle(
                        "Pulsa «+ Añadir IP / CIDR» para excluir un banco, servidor de juego o pasarela",
                    );
                    cidr_list.append(&row);
                } else {
                    for entry in &st.cidr_exceptions {
                        let row = adw::ActionRow::builder().use_markup(false).build();
                        row.set_title(&entry.cidr);
                        row.set_subtitle(if entry.label.is_empty() {
                            "Salida directa (fwmark 0xca6c)"
                        } else {
                            &entry.label
                        });
                        row.add_suffix(&status_pill("DIRECTO", "aegis-pill-warn"));

                        let rm_btn = gtk::Button::from_icon_name("user-trash-symbolic");
                        rm_btn.add_css_class("flat");
                        rm_btn.set_valign(gtk::Align::Center);
                        rm_btn.set_tooltip_text(Some("Eliminar excepción"));
                        let cidr = entry.cidr.clone();
                        let c2 = ctx.clone();
                        let rh2 = Rc::clone(&rh);
                        rm_btn.connect_clicked(move |b| {
                            b.set_sensitive(false);
                            let target = cidr.clone();
                            let eng = Arc::clone(&c2.engine);
                            let c3 = c2.clone();
                            let rh3 = Rc::clone(&rh2);
                            c2.toast(&format!("Eliminando excepción {target} vía Polkit..."));
                            c2.spawn_action(
                                move || {
                                    vpn_config::remove_cidr_vpn_bypass(&target, &eng.config, true)
                                },
                                move |out| {
                                    c3.toast(&out.message);
                                    if let Some(ref f) = *rh3.borrow() {
                                        f();
                                    }
                                },
                            );
                        });
                        row.add_suffix(&rm_btn);
                        cidr_list.append(&row);
                    }
                }

                // Native .desktop list
                clear_listbox(&desk_list);
                if st.desktop_apps.is_empty() {
                    let row = adw::ActionRow::builder().use_markup(false).build();
                    row.set_title(
                        "No hay lanzadores nativos personalizados en ~/.local/share/applications",
                    );
                    row.set_subtitle(
                        "Usa «+ Añadir .desktop» para crear una excepción de cualquier app del sistema",
                    );
                    desk_list.append(&row);
                } else {
                    for d in &st.desktop_apps {
                        let sw = adw::SwitchRow::builder().use_markup(false).build();
                        sw.set_title(&d.name);
                        sw.set_subtitle(&format!(
                            "{} · {}",
                            d.desktop_file,
                            if d.bypassed {
                                "Lanzada fuera de VPN (sin-warp)"
                            } else {
                                "Protegida por VPN"
                            }
                        ));
                        sw.set_active(d.bypassed);

                        let fname = d.desktop_file.clone();
                        let c2 = ctx.clone();
                        let rh2 = Rc::clone(&rh);
                        sw.connect_active_notify(move |s| {
                            let bypass = s.is_active();
                            let f = fname.clone();
                            let eng = Arc::clone(&c2.engine);
                            let c3 = c2.clone();
                            let rh3 = Rc::clone(&rh2);
                            c2.spawn_action(
                                move || vpn_config::set_desktop_vpn_bypass(&f, bypass, &eng.config),
                                move |out| {
                                    c3.toast(&out.message);
                                    if let Some(ref f) = *rh3.borrow() {
                                        f();
                                    }
                                },
                            );
                        });
                        desk_list.append(&sw);
                    }
                }

                syncing.set(false);
            })
        };

        let refresh_fn: Rc<dyn Fn()> = {
            let loader = crate::ui_helpers::PageLoader::new(&page);
            let ctx = ctx.clone();
            let live_state = Rc::clone(&live_state);
            let render_state = Rc::clone(&render_state);
            let health = health.clone();
            let rh = Rc::clone(&refresh_holder);
            Rc::new(move || {
                health.refresh(&ctx, rh.borrow().clone());
                let eng = Arc::clone(&ctx.engine);
                let ls = Rc::clone(&live_state);
                let rs = Rc::clone(&render_state);
                loader.load(
                    &ctx,
                    move || eng.vpn_state(),
                    move |st| {
                        rs(&st);
                        *ls.borrow_mut() = Some(st);
                    },
                );
            })
        };
        *refresh_holder.borrow_mut() = Some(Rc::clone(&refresh_fn));

        // Connect / Disconnect VPN button
        {
            let ctx = ctx.clone();
            let live_state = Rc::clone(&live_state);
            let rf = Rc::clone(&refresh_fn);
            btn_toggle_vpn.connect_clicked(move |btn| {
                btn.set_sensitive(false);
                let state = live_state.borrow();
                let Some(state) = state.as_ref() else { return };
                let target_active = !state.active;
                let eng = Arc::clone(&ctx.engine);
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                let b2 = btn.clone();
                ctx.toast(if target_active {
                    "Conectando VPN global vía Polkit..."
                } else {
                    "Desconectando VPN global vía Polkit..."
                });
                ctx.spawn_action(
                    move || vpn_config::set_vpn_active(target_active, &eng.config, true),
                    move |out| {
                        b2.set_sensitive(true);
                        c2.toast(&out.message);
                        rf2();
                    },
                );
            });
        }

        // Mode dropdown handler
        {
            let ctx = ctx.clone();
            let live_state = Rc::clone(&live_state);
            let syncing = Rc::clone(&syncing);
            let rf = Rc::clone(&refresh_fn);
            mode_row.connect_selected_notify(move |cb| {
                if syncing.get() {
                    return;
                }
                let mode = VpnMode::ALL
                    .get(cb.selected() as usize)
                    .copied()
                    .unwrap_or(VpnMode::GlobalAlwaysOn);
                if live_state
                    .borrow()
                    .as_ref()
                    .is_none_or(|st| st.mode == mode)
                {
                    return;
                }
                let eng = Arc::clone(&ctx.engine);
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                ctx.toast(&format!("Cambiando política VPN a {}...", mode.label()));
                ctx.spawn_action(
                    move || vpn_config::apply_vpn_mode(mode, &eng.config, true),
                    move |out| {
                        c2.toast(&out.message);
                        rf2();
                    },
                );
            });
        }

        // Add IP/CIDR native Adwaita dialog
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_fn);
            btn_add_cidr.connect_clicked(move |_| {
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                prompt_two_inputs(
                    &ctx.window,
                    "Añadir excepción IP / CIDR",
                    "Introduce una dirección IPv4 o subred CIDR que deba salir fuera de la VPN global.",
                    [Field::Text("Ej. 185.76.11.0/24 o 1.2.3.4"), Field::Text("Etiqueta opcional (ej. Banco, Trabajo, Juego)")],
                    "Añadir excepción",
                    move |cidr, label| {
                        let eng = Arc::clone(&c2.engine);
                        let c3 = c2.clone();
                        let rf3 = Rc::clone(&rf2);
                        c2.toast(&format!("Aplicando regla nftables para {cidr}..."));
                        c2.spawn_action(
                            move || {
                                vpn_config::add_cidr_vpn_bypass(&cidr, &label, &eng.config, true)
                            },
                            move |out| {
                                c3.toast(&out.message);
                                rf3();
                            },
                        );
                    },
                );
            });
        }

        // Add native .desktop native Adwaita dialog
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_fn);
            btn_add_desk.connect_clicked(move |_| {
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                prompt_single_input(
                    &ctx.window,
                    "Añadir lanzador nativo (.desktop)",
                    "Nombre del fichero .desktop en ~/.local/share/applications o /usr/share/applications.",
                    "Ej. rquickshare.desktop",
                    "Añadir excepción",
                    false,
                    move |fname| {
                        let eng = Arc::clone(&c2.engine);
                        let c3 = c2.clone();
                        let rf3 = Rc::clone(&rf2);
                        c2.spawn_action(
                            move || vpn_config::set_desktop_vpn_bypass(&fname, true, &eng.config),
                            move |out| {
                                c3.toast(&out.message);
                                rf3();
                            },
                        );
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
