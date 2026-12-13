use crate::ui_helpers::{AppCtx, RefreshSlot, clear_listbox, status_pill};
use adw::prelude::*;
use aegis_core::shields::vaults::VaultMonitorState;
use aegis_core::vault_manager::{self, access::Mode};
use gtk4 as gtk;
use libadwaita as adw;
use std::rc::Rc;

pub(super) fn render(
    ctx: &AppCtx,
    rh: &RefreshSlot,
    open_list: &gtk::ListBox,
    btn_toggle_autolock: &gtk::Button,
    btn_close_all: &gtk::Button,
    vst: Option<VaultMonitorState>,
) {
    clear_listbox(open_list);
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
                    let (label, style) = match v.access_mode {
                        Some(Mode::Strict) => ("ESTRICTO", "aegis-pill-ok"),
                        Some(Mode::Interactive) => ("INTERACTIVO", "aegis-pill-ok"),
                        Some(Mode::Monitor) => ("SOLO MONITOR", "aegis-pill-warn"),
                        None => ("ABIERTA", "aegis-pill-warn"),
                    };
                    row.add_suffix(&status_pill(label, style));

                    let close_btn = gtk::Button::with_label("Cerrar");
                    close_btn.set_valign(gtk::Align::Center);
                    let dev = v.device.clone();
                    let c2 = ctx.clone();
                    let rh2 = Rc::clone(rh);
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
                    row.set_subtitle(&format!("{} · Cifrada y cerrada", v.mount_point));
                    row.add_suffix(&status_pill("CERRADA", "aegis-pill-ok"));

                    let open_btn = gtk::Button::with_label("Abrir");
                    open_btn.set_valign(gtk::Align::Center);
                    let dev = v.device.clone();
                    let c2 = ctx.clone();
                    let rh2 = Rc::clone(rh);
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
        r.set_subtitle("El monitor integrado se activa automáticamente con `aegis-watchd.service`");
        open_list.append(&r);
    }
}
