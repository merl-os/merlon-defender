use crate::diagnostics::{
    area_summary, is_settled, row_status, settled_summary, severity_icon, severity_priority,
    status_text, worst,
};
use crate::ui_helpers::{AppCtx, clear_box, clear_listbox};
use adw::prelude::*;
use aegis_core::model::{BiosReport, HsiItem, ProvisionStatus, Severity};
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
        let hsi_status = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        hsi_group.set_header_suffix(Some(&hsi_status));
        page.add(&hsi_group);
        page.add(&maintenance_group(&ctx));

        let refresh_fn: Rc<dyn Fn()> = Rc::new(move || {
            health.refresh(&ctx, None);
            let eng = Arc::clone(&ctx.engine);
            let dmi_list = dmi_list.clone();
            let hsi_list = hsi_list.clone();
            let hsi_status = hsi_status.clone();
            ctx.spawn_bg(
                move || eng.inspect_bios(),
                move |bios| {
                    clear_listbox(&dmi_list);
                    dmi_list.append(&secure_boot_row(&bios));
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
                    for (title, value) in rows {
                        dmi_list.append(&text_row(title, &value));
                    }

                    clear_listbox(&hsi_list);
                    clear_box(&hsi_status);
                    if bios.hsi_items.is_empty() {
                        hsi_list.append(&text_row(
                            "Sin comprobaciones HSI disponibles",
                            "Ejecuta `fwupdmgr security` para inspeccionar soporte HSI",
                        ));
                    } else {
                        let severities: Vec<_> =
                            bios.hsi_items.iter().map(|item| item.status).collect();
                        hsi_status
                            .append(&status_text(&area_summary(&severities), worst(&severities)));
                        show_hsi_items(&hsi_list, bios.hsi_items);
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

/// Text goes in after construction: until then the row still parses it as markup.
fn text_row(title: &str, subtitle: &str) -> adw::ActionRow {
    let row = adw::ActionRow::builder().use_markup(false).build();
    row.set_title(title);
    row.set_subtitle(subtitle);
    row
}

fn secure_boot_row(bios: &BiosReport) -> adw::ActionRow {
    let (detail, status, severity) = match (bios.secure_boot_enabled, bios.setup_mode) {
        (true, false) => (
            "El firmware comprueba qué software puede arrancar.",
            "Activo",
            Severity::Ok,
        ),
        (true, true) => (
            "UEFI permite cambiar las claves sin autenticar los cambios.",
            "Modo de configuración",
            Severity::Warn,
        ),
        (false, _) => (
            "Actívalo en la configuración UEFI.",
            "Desactivado",
            Severity::Critical,
        ),
    };
    let row = text_row("Secure Boot", detail);
    row.add_suffix(&status_text(status, severity));
    row
}

fn hsi_row(item: &HsiItem) -> adw::ActionRow {
    let row = text_row(&item.title, &item.detail);
    row.add_prefix(&severity_icon(item.status));
    row
}

/// Pending checks go first. The rest are folded so they do not hide them.
fn show_hsi_items(list: &gtk::ListBox, mut items: Vec<HsiItem>) {
    items.sort_by_key(|item| severity_priority(item.status));
    let (settled, open): (Vec<_>, Vec<_>) =
        items.into_iter().partition(|item| is_settled(item.status));
    for item in &open {
        list.append(&hsi_row(item));
    }
    if open.is_empty() || settled.is_empty() {
        for item in &settled {
            list.append(&hsi_row(item));
        }
        return;
    }
    let severities: Vec<_> = settled.iter().map(|item| item.status).collect();
    let folded = adw::ExpanderRow::builder()
        .title(settled_summary(&severities))
        .build();
    folded.add_prefix(&severity_icon(worst(&severities)));
    for item in &settled {
        folded.add_row(&hsi_row(item));
    }
    list.append(&folded);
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
        let summary = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        group.set_header_suffix(Some(&summary));
        page.add(&group);

        let refresh_fn: Rc<dyn Fn()> = Rc::new(move || {
            let eng = Arc::clone(&ctx.engine);
            let list = list.clone();
            let summary = summary.clone();
            ctx.inspect(crate::audit_cache::View::Plan, move |snap| {
                let steps = eng.provision_plan(&snap);
                clear_listbox(&list);
                clear_box(&summary);
                let pending = steps
                    .iter()
                    .filter(|step| step.status == ProvisionStatus::Pending)
                    .count();
                summary.append(&match pending {
                    0 => status_text("Sin pasos pendientes", Severity::Ok),
                    1 => status_text("1 paso pendiente", Severity::Warn),
                    n => status_text(&format!("{n} pasos pendientes"), Severity::Warn),
                });
                for st in steps {
                    let sub = match st.lesson_note {
                        Some(note) => format!("{} — Regla clave: {note}", st.summary),
                        None => st.summary,
                    };
                    let row = text_row(&st.title, &sub);
                    let (label, severity) = match st.status {
                        ProvisionStatus::Applied => ("Aplicado", Severity::Ok),
                        ProvisionStatus::Pending => ("Pendiente", Severity::Warn),
                        ProvisionStatus::Manual => ("Manual", Severity::NotApplicable),
                    };
                    let status = gtk::Box::new(gtk::Orientation::Horizontal, 0);
                    row_status(&status, label, severity);
                    row.add_suffix(&status);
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
