use crate::diagnostics::row_status;
use crate::ui_helpers::AppCtx;
use adw::prelude::*;
use aegis_core::edr::EdrStatus;
use aegis_core::kernel_lsm::{self, LsmBootState};
use aegis_core::model::Severity;
use aegis_core::{l10n::tr, trf};
use gtk4 as gtk;
use libadwaita as adw;
use std::rc::Rc;

#[derive(Clone)]
pub(super) struct LsmControls {
    mac_row: adw::ActionRow,
    mac_status: gtk::Box,
    yama_status: gtk::Box,
    lsm_boot_row: adw::ActionRow,
    lsm_boot_status: gtk::Box,
    btn_lsm_enable: gtk::Button,
    btn_reboot: gtk::Button,
}

/// Mandatory access control in use. Distros with AppArmor do not need SELinux.
fn mac_status(st: &EdrStatus) -> (&'static str, &'static str, Severity) {
    if st.selinux_enforcing {
        ("SELinux", tr("Active"), Severity::Ok)
    } else if st.lsm_boot.active_lsms.iter().any(|lsm| lsm == "apparmor") {
        ("AppArmor", tr("Loaded"), Severity::Ok)
    } else {
        ("SELinux", tr("Not applied"), Severity::Warn)
    }
}

fn yama_status(scope: Option<u8>) -> (String, Severity) {
    match scope {
        Some(0) => (tr("Off").into(), Severity::Warn),
        Some(level) => (trf!("Level {level}", level), Severity::Ok),
        None => (tr("Not verified").into(), Severity::Unknown),
    }
}

impl LsmControls {
    pub(super) fn new(group: &adw::ExpanderRow) -> Self {
        let control = |title: &str, subtitle: &str| {
            let row = adw::ActionRow::builder().use_markup(false).build();
            row.set_title(title);
            row.set_subtitle(subtitle);
            let status = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            row.add_suffix(&status);
            group.add_row(&row);
            (row, status)
        };
        let (mac_row, mac_status) = control(
            "SELinux",
            tr("Limits the files and services that each process can use."),
        );
        let (_, yama_status) = control(
            "Yama",
            tr("Limits which programs can read the memory of others."),
        );

        // BPF LSM + Landlock are chosen at boot via `lsm=`: show running vs next-boot state.
        let (lsm_boot_row, lsm_boot_status) = control(
            tr("BPF LSM and Landlock"),
            tr("Checking the boot configuration…"),
        );
        let btn_lsm_enable = gtk::Button::with_label(tr("Turn on"));
        btn_lsm_enable.add_css_class("suggested-action");
        btn_lsm_enable.set_valign(gtk::Align::Center);
        btn_lsm_enable.set_visible(false);
        let btn_reboot = gtk::Button::with_label(tr("Restart now"));
        btn_reboot.add_css_class("destructive-action");
        btn_reboot.set_valign(gtk::Align::Center);
        btn_reboot.set_visible(false);
        lsm_boot_row.add_suffix(&btn_lsm_enable);
        lsm_boot_row.add_suffix(&btn_reboot);

        Self {
            mac_row,
            mac_status,
            yama_status,
            lsm_boot_row,
            lsm_boot_status,
            btn_lsm_enable,
            btn_reboot,
        }
    }
    /// Shows the state of each control and returns their severities for the summary.
    pub(super) fn update(&self, st: &EdrStatus) -> [Severity; 3] {
        let Self {
            lsm_boot_row,
            btn_lsm_enable,
            btn_reboot,
            ..
        } = self;
        let (name, text, mac) = mac_status(st);
        self.mac_row.set_title(name);
        row_status(&self.mac_status, text, mac);
        let (text, yama) = yama_status(st.yama_ptrace_scope);
        row_status(&self.yama_status, &text, yama);

        let lb = &st.lsm_boot;
        let missing: Vec<&str> = [("BPF LSM", lb.bpf_active), ("Landlock", lb.landlock_active)]
            .into_iter()
            .filter(|(_, on)| !on)
            .map(|(n, _)| n)
            .collect();
        let method = lb.method.map(|m| m.label()).unwrap_or(tr("boot loader"));
        // Missing modules are an optional improvement, offered with its button.
        let (text, boot) = match lb.state {
            LsmBootState::Active => (tr("Active"), Severity::Ok),
            LsmBootState::PendingReboot => (tr("Pending"), Severity::Warn),
            LsmBootState::NotConfigured => (tr("Not on"), Severity::NotApplicable),
            LsmBootState::Unknown => (tr("Not verified"), Severity::Unknown),
        };
        row_status(&self.lsm_boot_status, text, boot);
        match lb.state {
            LsmBootState::Active => {
                lsm_boot_row.set_subtitle(tr("Both modules are loaded in the running kernel"));
                btn_lsm_enable.set_visible(false);
                btn_reboot.set_visible(false);
            }
            LsmBootState::PendingReboot => {
                lsm_boot_row.set_subtitle(&trf!(
                    "lsm={modules} set for the next boot. A restart will turn on: {missing}.",
                    modules = lb
                        .next_boot_lsm_arg
                        .as_deref()
                        .unwrap_or(tr("(kernel default)")),
                    missing = missing.join(tr(" and "))
                ));
                btn_lsm_enable.set_visible(false);
                btn_reboot.set_visible(true);
            }
            LsmBootState::NotConfigured => {
                lsm_boot_row.set_subtitle(&trf!(
                            "The kernel is missing {missing}. Security will add lsm= with {method} (keeping SELinux/AppArmor), and a restart will be needed.",
                            missing = missing.join(tr(" and "))
                        , method));
                btn_lsm_enable.set_visible(lb.method.is_some());
                btn_reboot.set_visible(false);
            }
            LsmBootState::Unknown => {
                lsm_boot_row.set_subtitle(tr(
                    "/sys/kernel/security/lsm could not be read (is securityfs mounted?)",
                ));
                btn_lsm_enable.set_visible(false);
                btn_reboot.set_visible(false);
            }
        }
        [mac, yama, boot]
    }
    pub(super) fn connect(&self, ctx: &AppCtx, refresh_fn: &Rc<dyn Fn()>) {
        let Self {
            btn_lsm_enable,
            btn_reboot,
            ..
        } = self;
        // Enable BPF LSM + Landlock (stages lsm= for the next boot)
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(refresh_fn);
            btn_lsm_enable.connect_clicked(move |btn| {
                btn.set_sensitive(false);
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                let b2 = btn.clone();
                ctx.toast(tr("Setting lsm= for the next boot through Polkit…"));
                ctx.spawn_action(
                    move || kernel_lsm::enable_bpf_landlock_lsm(true),
                    move |out| {
                        b2.set_sensitive(true);
                        c2.toast(&out.message);
                        rf2();
                    },
                );
            });
        }
        {
            let ctx = ctx.clone();
            btn_reboot.connect_clicked(move |_| {
                let dialog = adw::AlertDialog::new(
                    Some(tr("Restart now?")),
                    Some(tr("BPF LSM and Landlock will be loaded at boot. Save your work before continuing.")),
                );
                dialog.add_response("cancel", tr("Cancel"));
                dialog.add_response("reboot", tr("Restart"));
                dialog.set_response_appearance("reboot", adw::ResponseAppearance::Destructive);
                dialog.set_default_response(Some("cancel"));
                dialog.set_close_response("cancel");
                let c2 = ctx.clone();
                dialog.connect_response(None, move |_, response| {
                    if response != "reboot" {
                        return;
                    }
                    let c3 = c2.clone();
                    c2.spawn_action(kernel_lsm::request_reboot, move |out| {
                        if !out.success {
                            c3.toast(&out.message);
                        }
                    });
                });
                dialog.present(Some(&ctx.window));
            });
        }
    }
}
