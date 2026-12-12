use crate::ui_helpers::{AppCtx, status_pill};
use adw::prelude::*;
use aegis_core::edr::EdrStatus;
use aegis_core::kernel_lsm::{self, LsmBootState};
use gtk4 as gtk;
use libadwaita as adw;
use std::rc::Rc;

#[derive(Clone)]
pub(super) struct LsmControls {
    lsm_badges: gtk::Box,
    lsm_boot_row: adw::ActionRow,
    lsm_boot_badges: gtk::Box,
    btn_lsm_enable: gtk::Button,
    btn_reboot: gtk::Button,
}
impl LsmControls {
    pub(super) fn new(group: &adw::PreferencesGroup) -> Self {
        let lsm_row = adw::ActionRow::builder().use_markup(false).build();
        lsm_row.set_title("Módulos de seguridad del kernel (LSM)");
        lsm_row.set_subtitle("SELinux, Yama, BPF LSM y Landlock");
        let lsm_badges = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        lsm_badges.set_valign(gtk::Align::Center);
        lsm_row.add_suffix(&lsm_badges);

        // BPF LSM + Landlock are chosen at boot via `lsm=`: show running vs next-boot state.
        let lsm_boot_row = adw::ActionRow::builder().use_markup(false).build();
        lsm_boot_row.set_title("BPF LSM y Landlock");
        lsm_boot_row.set_subtitle("Comprobando configuración de arranque...");
        let lsm_boot_badges = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        lsm_boot_badges.set_valign(gtk::Align::Center);
        let btn_lsm_enable = gtk::Button::with_label("Activar (requiere reiniciar)");
        btn_lsm_enable.add_css_class("suggested-action");
        btn_lsm_enable.set_valign(gtk::Align::Center);
        btn_lsm_enable.set_visible(false);
        let btn_reboot = gtk::Button::with_label("Reiniciar ahora");
        btn_reboot.add_css_class("destructive-action");
        btn_reboot.set_valign(gtk::Align::Center);
        btn_reboot.set_visible(false);
        lsm_boot_row.add_suffix(&lsm_boot_badges);
        lsm_boot_row.add_suffix(&btn_lsm_enable);
        lsm_boot_row.add_suffix(&btn_reboot);

        group.add(&lsm_row);
        group.add(&lsm_boot_row);
        Self {
            lsm_badges,
            lsm_boot_row,
            lsm_boot_badges,
            btn_lsm_enable,
            btn_reboot,
        }
    }
    pub(super) fn update(&self, st: &EdrStatus) {
        let Self {
            lsm_badges,
            lsm_boot_row,
            lsm_boot_badges,
            btn_lsm_enable,
            btn_reboot,
        } = self;
        while let Some(ch) = lsm_badges.first_child() {
            lsm_badges.remove(&ch);
        }
        lsm_badges.append(&status_pill(
            if st.selinux_enforcing {
                "SELinux Enforcing"
            } else {
                "SELinux Off"
            },
            if st.selinux_enforcing {
                "aegis-pill-ok"
            } else {
                "aegis-pill-warn"
            },
        ));
        lsm_badges.append(&status_pill(
            &format!(
                "Yama={}",
                st.yama_ptrace_scope
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "?".into())
            ),
            if st.yama_ptrace_scope.unwrap_or(0) >= 1 {
                "aegis-pill-ok"
            } else {
                "aegis-pill-warn"
            },
        ));
        for (name, on, next) in [
            ("BPF LSM", st.bpf_lsm_available, st.lsm_boot.bpf_next_boot),
            (
                "Landlock",
                st.landlock_available,
                st.lsm_boot.landlock_next_boot,
            ),
        ] {
            let (text, class) = match (on, next) {
                (true, _) => (name.to_string(), "aegis-pill-accent"),
                (false, true) => (format!("{name} tras reiniciar"), "aegis-pill-warn"),
                (false, false) => (format!("{name} off"), "aegis-pill-muted"),
            };
            lsm_badges.append(&status_pill(&text, class));
        }

        let lb = &st.lsm_boot;
        while let Some(ch) = lsm_boot_badges.first_child() {
            lsm_boot_badges.remove(&ch);
        }
        let missing: Vec<&str> = [("BPF LSM", lb.bpf_active), ("Landlock", lb.landlock_active)]
            .into_iter()
            .filter(|(_, on)| !on)
            .map(|(n, _)| n)
            .collect();
        let method = lb.method.map(|m| m.label()).unwrap_or("gestor de arranque");
        match lb.state {
            LsmBootState::Active => {
                lsm_boot_badges.append(&status_pill("ACTIVOS", "aegis-pill-ok"));
                lsm_boot_row.set_subtitle("Ambos módulos están cargados en el kernel en ejecución");
                btn_lsm_enable.set_visible(false);
                btn_reboot.set_visible(false);
            }
            LsmBootState::PendingReboot => {
                lsm_boot_badges.append(&status_pill("REINICIO PENDIENTE", "aegis-pill-warn"));
                lsm_boot_row.set_subtitle(&format!(
                    "Configurado lsm={} para el próximo arranque. {} se activará(n) al reiniciar.",
                    lb.next_boot_lsm_arg
                        .as_deref()
                        .unwrap_or("(por defecto del kernel)"),
                    missing.join(" y ")
                ));
                btn_lsm_enable.set_visible(false);
                btn_reboot.set_visible(true);
            }
            LsmBootState::NotConfigured => {
                lsm_boot_badges.append(&status_pill("INACTIVO", "aegis-pill-warn"));
                lsm_boot_row.set_subtitle(&format!(
                            "Falta {} en el kernel. Aegis añadirá lsm= con {method} (conserva SELinux/AppArmor) y hará falta reiniciar.",
                            missing.join(" y ")
                        ));
                btn_lsm_enable.set_visible(lb.method.is_some());
                btn_reboot.set_visible(false);
            }
            LsmBootState::Unknown => {
                lsm_boot_badges.append(&status_pill("SIN VERIFICAR", "aegis-pill-muted"));
                lsm_boot_row.set_subtitle(
                    "No se pudo leer /sys/kernel/security/lsm (¿securityfs no montado?)",
                );
                btn_lsm_enable.set_visible(false);
                btn_reboot.set_visible(false);
            }
        }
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
                ctx.toast("Configurando lsm= para el próximo arranque vía Polkit...");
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
                    Some("¿Reiniciar ahora?"),
                    Some("BPF LSM y Landlock se cargarán al arrancar. Guarda tu trabajo antes de continuar."),
                );
                dialog.add_response("cancel", "Cancelar");
                dialog.add_response("reboot", "Reiniciar");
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
