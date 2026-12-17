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
