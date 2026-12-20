use crate::ui_helpers::prompt_single_input;
use crate::ui_helpers::{AppCtx, RefreshSlot, clear_listbox, status_pill};
use adw::prelude::*;
use aegis_core::vault_manager::{self, FlatpakAppVaultInfo, FlatpakVaultMode, format_bytes};
use gtk4 as gtk;
use libadwaita as adw;
use std::rc::Rc;

pub(super) fn render_suggestions(
    ctx: &AppCtx,
    rh: &RefreshSlot,
    sug_group: &adw::PreferencesGroup,
    sug_list: &gtk::ListBox,
    apps: &[FlatpakAppVaultInfo],
    wallet_ready: bool,
) {
    clear_listbox(sug_list);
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

        let c2 = ctx.clone();
        let rh2 = Rc::clone(rh);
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

        row.add_suffix(&dis_btn);
        row.add_suffix(&enc_btn);
        sug_list.append(&row);
    }
}

pub(super) fn render_apps(
    ctx: &AppCtx,
    rh: &RefreshSlot,
    fp_list: &gtk::ListBox,
    apps: Vec<FlatpakAppVaultInfo>,
    wallet_ready: bool,
) {
    clear_listbox(fp_list);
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
                        ("SIN MONTAR EN ESCRITORIO", "aegis-pill-ok", true)
                    }
                }
                FlatpakVaultMode::Unprotected => ("SIN CIFRAR", "aegis-pill-muted", false),
            };
            row.set_subtitle(&format!("{} · {size_txt}", app.app_id));
            if is_enc && app.managed_by_wallet {
                row.set_subtitle(&format!("{} · {size_txt}\n{badge_txt}", app.app_id));
                let launch = gtk::Button::with_label("Abrir en privado");
                if app.mount_occupied {
                    row.set_subtitle(&format!("{}\nHay archivos fuera de la bóveda. Cierra la aplicación antes de apartarlos.", app.app_id));
                    launch.set_label("Revisar…");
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
                    row.add_suffix(&launch);
                    fp_list.append(&row);
                    continue;
                }
                launch.set_valign(gtk::Align::Center);
                let reason = vault_manager::private::incompatible_reason(&app.app_id);
                launch.set_sensitive(reason.is_none() && !app.running && !app.vault_open);
                if let Some(reason) = reason {
                    launch.set_label("Privado no disponible");
                    launch.set_tooltip_text(Some(reason));
                    row.set_subtitle(&format!(
                        "{} · {size_txt}\n{badge_txt}\nUsa el lanzador habitual de Steam.",
                        app.app_id
                    ));
                } else if app.app_id == "com.valvesoftware.Steam" {
                    launch.set_tooltip_text(Some("Experimental. Steam y sus procesos auxiliares usan un portal privado. Algunas funciones de KDE pueden no estar disponibles."));
                } else {
                    launch.set_tooltip_text(Some("Experimental. Cierra la aplicación y la bóveda del escritorio antes de iniciar un montaje privado. Los procesos iniciados por el portal pueden guardar datos fuera de la bóveda."));
                }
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
                                    done.toast("La ejecución privada falló o se canceló. No se ha intentado un montaje en el escritorio.");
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
                row.add_suffix(&launch);
            } else {
                row.add_suffix(&status_pill(badge_txt, badge_css));
            }

            let btn = if is_enc {
                gtk::Button::builder()
                    .icon_name("changes-allow-symbolic")
                    .tooltip_text("Quitar el cifrado permanentemente")
                    .build()
            } else {
                let b = gtk::Button::with_label("Cifrar");
                b.add_css_class("suggested-action");
                b
            };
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
            row.add_suffix(&btn);
            fp_list.append(&row);
        }
    }
}

fn prompt_encrypt_app(
    ctx: AppCtx,
    app_id: String,
    display_name: String,
    wallet_ready: bool,
    refresh_holder: RefreshSlot,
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
    refresh_holder: RefreshSlot,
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
