use crate::diagnostics::{
    area_summary, is_settled, row_status, settled_summary, severity_icon, severity_priority,
    status_text, worst,
};
use crate::ui_helpers::{AppCtx, clear_box, clear_listbox};
use adw::prelude::*;
use aegis_core::model::{BiosReport, HsiItem, ProvisionStatus, Severity};
use aegis_core::{l10n::tr, trf, trn};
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
        page.set_title(tr("BIOS and firmware"));
        page.set_icon_name(Some("computer-symbolic"));
        let health = crate::diagnostics::HealthBanner::attach(
            &page,
            ctx.clone(),
            "system",
            crate::audit_cache::View::System,
        );

        let dmi_group = adw::PreferencesGroup::new();
        dmi_group.set_title(tr("Hardware, motherboard and Secure Boot"));
        let dmi_list = gtk::ListBox::new();
        dmi_list.add_css_class("boxed-list");
        dmi_list.set_selection_mode(gtk::SelectionMode::None);
        dmi_group.add(&dmi_list);
        page.add(&dmi_group);

        let hsi_group = adw::PreferencesGroup::new();
        hsi_group.set_title(tr("Hardware security (fwupd HSI)"));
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
                            tr("Motherboard"),
                            format!("{} {}", bios.board_vendor, bios.board_name),
                        ),
                        (
                            tr("BIOS version"),
                            format!("{} ({})", bios.bios_version, bios.bios_date),
                        ),
                        (
                            tr("HSI level (fwupd)"),
                            bios.hsi_summary
                                .clone()
                                .unwrap_or_else(|| tr("Not available").into()),
                        ),
                        (
                            tr("Kernel firmware-attributes"),
                            if bios.firmware_attributes_supported {
                                trf!(
                                    "Available ({count} attributes)",
                                    count = bios.firmware_attributes.len()
                                )
                            } else {
                                tr("Not exposed by the maker of the motherboard").into()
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
                            tr("No HSI checks available"),
                            tr("Run `fwupdmgr security` to inspect the HSI support"),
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
            tr("The firmware checks which software can boot."),
            tr("Active"),
            Severity::Ok,
        ),
        (true, true) => (
            tr("UEFI allows changing the keys without authenticating the changes."),
            tr("Setup mode"),
            Severity::Warn,
        ),
        (false, _) => (
            tr("Turn it on in the UEFI settings."),
            tr("Off"),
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
    group.set_title(tr("Maintenance"));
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
        tr("Check for firmware updates"),
        tr("Asks fwupd whether the motherboard or the disks have a new version."),
        "view-refresh-symbolic",
    );
    let context = ctx.clone();
    updates.connect_activated(move |row| {
        row.set_sensitive(false);
        row.set_subtitle(tr("Asking fwupd…"));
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
        tr("Restart into the UEFI settings"),
        tr("Opens the settings of the motherboard at the next boot."),
        "system-reboot-symbolic",
    );
    let context = ctx.clone();
    uefi.connect_activated(move |_| confirm_uefi_reboot(&context));
    group
}

fn confirm_uefi_reboot(ctx: &AppCtx) {
    let dialog = adw::AlertDialog::new(
        Some(tr("Restart into the UEFI settings?")),
        Some(tr(
            "The computer will restart now. Save your work before continuing.",
        )),
    );
    dialog.add_response("cancel", tr("Cancel"));
    dialog.add_response("reboot", tr("Restart"));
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
        page.set_title(tr("Provisioning plan v2"));
        page.set_icon_name(Some("emblem-system-symbolic"));

        let group = adw::PreferencesGroup::new();
        group.set_title(tr("Declarative hardening blueprint (v2)"));
        group.set_description(Some(
            tr("Provisioning steps to replicate this security baseline on Fedora, Ubuntu, CachyOS or Bluefin"),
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
                    0 => status_text(tr("No pending steps"), Severity::Ok),
                    n => status_text(
                        &trn!(n, "1 pending step", "{n} pending steps"),
                        Severity::Warn,
                    ),
                });
                for st in steps {
                    let sub = match st.lesson_note {
                        Some(note) => trf!(
                            "{summary} — Key rule: {rule}",
                            summary = st.summary,
                            rule = note
                        ),
                        None => st.summary,
                    };
                    let row = text_row(&st.title, &sub);
                    let (label, severity) = match st.status {
                        ProvisionStatus::Applied => (tr("Applied"), Severity::Ok),
                        ProvisionStatus::Pending => (tr("Pending"), Severity::Warn),
                        ProvisionStatus::Manual => (tr("Manual"), Severity::NotApplicable),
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
