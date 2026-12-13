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
    apps: &[vault_manager::FlatpakAppVaultInfo],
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
                let running = apps
                    .iter()
                    .find(|app| app.mount_point == v.mount_point && app.running);
                if v.open {
                    let procs = if v.apps.is_empty() {
                        if running.is_some() {
                            "aplicación activa".into()
                        } else if let Some(secs) = v.closing_in {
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

                    close_button(ctx, rh, &row, &v.device, running);
                } else if running.is_some() {
                    row.set_subtitle("Sin montaje en el escritorio. La aplicación sigue activa y puede conservar acceso a los datos.");
                    row.add_suffix(&status_pill("APP ACTIVA", "aegis-pill-warn"));
                    close_button(ctx, rh, &row, &v.device, running);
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

fn close_button(
    ctx: &AppCtx,
    rh: &RefreshSlot,
    row: &adw::ActionRow,
    device: &str,
    running: Option<&vault_manager::FlatpakAppVaultInfo>,
) {
    let button = gtk::Button::with_label(if running.is_some() {
        "Salir y cerrar…"
    } else {
        "Cerrar"
    });
    button.set_valign(gtk::Align::Center);
    let ctx = ctx.clone();
    let rh = rh.clone();
    let device = device.to_owned();
    let app = running.map(|a| a.app_id.clone());
    button.connect_clicked(move|button|{
        let run={
            let ctx=ctx.clone();
            let button=button.clone();
            let device=device.clone();
            let app=app.clone();
            let rh=rh.clone();
            move ||{
                button.set_sensitive(false);
                let done=ctx.clone();
                let button=button.clone();
                let device=device.clone();
                let app=app.clone();
                let rh=rh.clone();
                ctx.spawn_action(move||match app{
                    Some(id)=>vault_manager::close_after_app_exit(&device,&id),
                    None=>vault_manager::close_vault_by_device(&device),
                },move|out|{
                    button.set_sensitive(true);
                    done.toast(&out.message);
                    if let Some(f)=rh.borrow().as_ref(){f();}
                    if out.success{
                        gtk::glib::timeout_add_local_once(std::time::Duration::from_secs(5),move||{
                            if let Some(f)=rh.borrow().as_ref(){f();}
                        });
                    }
                });
            }
        };
        let Some(id)=&app else {run();return};
        let dialog=adw::AlertDialog::new(Some("¿Salir de la aplicación y cerrar la bóveda?"),Some(&format!("Guarda los cambios en {id}. AEGIS solicitará una salida normal y esperará a que termine antes de desmontar la bóveda.")));
        dialog.add_response("cancel","Cancelar");
        dialog.add_response("quit","Salir y cerrar");
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        dialog.connect_response(None,move|_,response|if response=="quit"{run()});
        dialog.present(Some(&ctx.window));
    });
    row.add_suffix(&button);
}
