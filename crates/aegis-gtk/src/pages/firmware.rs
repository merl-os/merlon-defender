use crate::ui_helpers::{AppCtx, clear_listbox, status_pill};
use adw::prelude::*;
use aegis_core::model::{ProvisionStatus, Severity};
use gtk4 as gtk;
use libadwaita as adw;
use std::rc::Rc;
use std::sync::Arc;

pub struct FirmwarePage {
    pub widget: adw::PreferencesPage,
    refresh_fn: Rc<dyn Fn()>,
}

impl FirmwarePage {
    pub fn build(ctx: AppCtx) -> Self {
        let page = adw::PreferencesPage::new();
        page.set_title("BIOS y Firmware");
        page.set_icon_name(Some("computer-symbolic"));
        let health = crate::diagnostics::HealthBanner::attach(
            &page,
            ctx.clone(),
            "system",
            crate::audit_cache::View::System,
        );

        let dmi_group = adw::PreferencesGroup::new();
        dmi_group.set_title("Hardware, Placa Base y Secure Boot");
        let dmi_list = gtk::ListBox::new();
        dmi_list.add_css_class("boxed-list");
        dmi_list.set_selection_mode(gtk::SelectionMode::None);
        dmi_group.add(&dmi_list);
        page.add(&dmi_group);

        let hsi_group = adw::PreferencesGroup::new();
        hsi_group.set_title("Seguridad de Hardware (fwupd HSI)");
        let hsi_list = gtk::ListBox::new();
        hsi_list.add_css_class("boxed-list");
        hsi_list.set_selection_mode(gtk::SelectionMode::None);
        hsi_group.add(&hsi_list);
        page.add(&hsi_group);
        page.add(&maintenance_group(&ctx));

        let refresh_fn: Rc<dyn Fn()> = Rc::new(move || {
            health.refresh(&ctx, None);
            let eng = Arc::clone(&ctx.engine);
            let dmi_list = dmi_list.clone();
            let hsi_list = hsi_list.clone();
            ctx.spawn_bg(
                move || eng.inspect_bios(),
                move |bios| {
                    clear_listbox(&dmi_list);
                    let rows = [
                        (
                            "Placa base",
                            format!("{} {}", bios.board_vendor, bios.board_name),
                        ),
                        (
                            "Versión de BIOS",
                            format!("{} ({})", bios.bios_version, bios.bios_date),
                        ),
                        (
                            "Secure Boot",
                            if bios.secure_boot_enabled {
                                "Activado (UEFI User Mode)".to_string()
                            } else {
                                "Desactivado".to_string()
                            },
                        ),
                        (
                            "Nivel HSI (fwupd)",
                            bios.hsi_summary
                                .clone()
                                .unwrap_or_else(|| "No disponible".into()),
                        ),
                        (
                            "Firmware-attributes del kernel",
                            if bios.firmware_attributes_supported {
                                format!("Disponible ({} atributos)", bios.firmware_attributes.len())
                            } else {
                                "No expuesto por el fabricante de la placa".into()
                            },
                        ),
                    ];
                    for (k, v) in rows {
                        let r = adw::ActionRow::builder().use_markup(false).build();
                        r.set_title(k);
                        r.set_subtitle(&v);
                        if k == "Secure Boot" {
                            r.add_suffix(&status_pill(
                                if bios.secure_boot_enabled {
                                    "ACTIVO"
                                } else {
                                    "INACTIVO"
                                },
                                if bios.secure_boot_enabled {
                                    "aegis-pill-ok"
                                } else {
                                    "aegis-pill-err"
                                },
                            ));
                        }
                        dmi_list.append(&r);
                    }

                    clear_listbox(&hsi_list);
                    if bios.hsi_items.is_empty() {
                        let r = adw::ActionRow::builder().use_markup(false).build();
                        r.set_title("Sin comprobaciones HSI disponibles");
                        r.set_subtitle("Ejecuta `fwupdmgr security` para inspeccionar soporte HSI");
                        hsi_list.append(&r);
                    } else {
                        for chk in bios.hsi_items {
                            let r = adw::ActionRow::builder().use_markup(false).build();
                            r.set_title(&chk.title);
                            r.set_subtitle(&chk.detail);
                            let (lbl, css) = match chk.status {
                                Severity::Ok => ("OK", "aegis-pill-ok"),
                                Severity::Warn => ("AVISO", "aegis-pill-warn"),
                                Severity::Critical => ("CRÍTICO", "aegis-pill-err"),
                                Severity::Unknown => ("Sin datos", "aegis-pill-muted"),
                                Severity::Error => ("Error", "aegis-pill-muted"),
                                Severity::NotApplicable => ("N/A", "aegis-pill-muted"),
                            };
                            r.add_suffix(&status_pill(lbl, css));
                            hsi_list.append(&r);
                        }
                    }
                },
            );
        });

        Self {
            widget: page,
            refresh_fn,
        }
    }

    pub fn refresh(&self) {
        (self.refresh_fn)();
    }
}

fn maintenance_group(ctx: &AppCtx) -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::new();
    group.set_title("Mantenimiento");
    let action = |title: &str, subtitle: &str, icon: &str| {
        let row = adw::ActionRow::builder()
            .use_markup(false)
            .activatable(true)
            .build();
        row.set_title(title);
        row.set_subtitle(subtitle);
        row.add_suffix(&gtk::Image::from_icon_name(icon));
        group.add(&row);
        row
    };

    let updates = action(
        "Buscar actualizaciones de firmware",
        "Consulta en fwupd si la placa base o los discos tienen una versión nueva.",
        "view-refresh-symbolic",
    );
    let context = ctx.clone();
    updates.connect_activated(move |row| {
        row.set_sensitive(false);
        row.set_subtitle("Consultando fwupd…");
        let engine = Arc::clone(&context.engine);
        let row = row.clone();
        context.spawn_action(
            move || engine.execute_action("check-fwupd", true),
            move |outcome| {
                row.set_sensitive(true);
                row.set_subtitle(&outcome.message);
            },
        );
    });

    let uefi = action(
        "Reiniciar en la configuración UEFI",
        "Abre los ajustes de la placa base en el próximo arranque.",
        "system-reboot-symbolic",
    );
    let context = ctx.clone();
    uefi.connect_activated(move |_| confirm_uefi_reboot(&context));
    group
}

fn confirm_uefi_reboot(ctx: &AppCtx) {
    let dialog = adw::AlertDialog::new(
        Some("¿Reiniciar en la configuración UEFI?"),
        Some("El equipo se reiniciará ahora. Guarda tu trabajo antes de continuar."),
    );
    dialog.add_response("cancel", "Cancelar");
    dialog.add_response("reboot", "Reiniciar");
    dialog.set_response_appearance("reboot", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    let context = ctx.clone();
    dialog.connect_response(None, move |_, response| {
        if response != "reboot" {
            return;
        }
        let engine = Arc::clone(&context.engine);
        let done = context.clone();
        context.spawn_action(
            move || engine.execute_action("reboot-firmware", true),
            move |outcome| {
                if !outcome.success {
                    done.toast(&outcome.message);
                }
            },
        );
    });
    dialog.present(Some(&ctx.window));
}

pub struct PlanPage {
    pub widget: adw::PreferencesPage,
    refresh_fn: Rc<dyn Fn()>,
}

impl PlanPage {
    pub fn build(ctx: AppCtx) -> Self {
        let page = adw::PreferencesPage::new();
        page.set_title("Plan de aprovisionamiento v2");
        page.set_icon_name(Some("emblem-system-symbolic"));

        let group = adw::PreferencesGroup::new();
        group.set_title("Blueprint declarativo de endurecimiento (v2)");
        group.set_description(Some(
            "Pasos de aprovisionamiento para replicar esta línea base de seguridad en Fedora, Ubuntu, CachyOS o Bluefin",
        ));
        let list = gtk::ListBox::new();
        list.add_css_class("boxed-list");
        list.set_selection_mode(gtk::SelectionMode::None);
        group.add(&list);
        page.add(&group);

        let refresh_fn: Rc<dyn Fn()> = Rc::new(move || {
            let eng = Arc::clone(&ctx.engine);
            let list = list.clone();
            ctx.inspect(crate::audit_cache::View::Plan, move |snap| {
                let steps = eng.provision_plan(&snap);
                clear_listbox(&list);
                for st in steps {
                    let row = adw::ActionRow::builder().use_markup(false).build();
                    row.set_title(&st.title);
                    let sub = match st.lesson_note {
                        Some(note) => format!("{} — Regla clave: {note}", st.summary),
                        None => st.summary,
                    };
                    row.set_subtitle(&sub);
                    let (lbl, css) = match st.status {
                        ProvisionStatus::Applied => ("APLICADO", "aegis-pill-ok"),
                        ProvisionStatus::Pending => ("PENDIENTE", "aegis-pill-warn"),
                        ProvisionStatus::Manual => ("MANUAL", "aegis-pill-accent"),
                    };
                    row.add_suffix(&status_pill(lbl, css));
                    list.append(&row);
                }
            });
        });

        Self {
            widget: page,
            refresh_fn,
        }
    }

    pub fn refresh(&self) {
        (self.refresh_fn)();
    }
}
