use crate::audit_cache::View;
use crate::ui_helpers::{AppCtx, clear_listbox, status_pill};
use adw::prelude::*;
use aegis_core::model::{CheckResult, Severity, SystemSnapshot};
use gtk4 as gtk;
use libadwaita as adw;
use std::rc::Rc;
use std::sync::Arc;

pub fn severity_pill(sev: Severity) -> (&'static str, &'static str) {
    match sev {
        Severity::Ok => ("OK", "aegis-pill-ok"),
        Severity::Warn => ("AVISO", "aegis-pill-warn"),
        Severity::Critical => ("CRÍTICO", "aegis-pill-err"),
        Severity::Unknown => ("Sin datos", "aegis-pill-muted"),
        Severity::Error => ("Error", "aegis-pill-muted"),
        Severity::NotApplicable => ("N/A", "aegis-pill-muted"),
    }
}

pub fn severity_priority(status: Severity) -> u8 {
    match status {
        Severity::Critical => 0,
        Severity::Warn => 1,
        Severity::Error | Severity::Unknown => 2,
        Severity::Ok => 3,
        Severity::NotApplicable => 4,
    }
}

/// Maps any shield check ID accurately to the section that owns it.
pub fn check_target_page(shield_id: &str, check_id: &str) -> &'static str {
    match check_id {
        "blocky-status" | "dns-leaks" => "dns",
        "warp-tunnel" => "vpn",
        "chrony-nts" => "system",
        id if id.starts_with("opensnitch") || id.contains("firewall") => "opensnitch",
        id if id.starts_with("vault") || id.contains("wallet") => "vaults",
        id if id.contains("secure-boot")
            || id.starts_with("bios")
            || id.starts_with("hsi")
            || id.contains("firmware")
            || id.contains("update")
            || id.contains("selinux")
            || id.contains("apparmor") =>
        {
            "system"
        }
        _ => match shield_id {
            "network-dns" => "dns",
            "firewalls" => "opensnitch",
            "hardware-firmware" | "system-updates" => "system",
            "vaults" => "vaults",
            _ => "overview",
        },
    }
}

pub fn area_meta<'a>(id: &str, fallback: &'a str) -> (&'a str, &'static str, Option<&'static str>) {
    match id {
        "network-dns" => ("Red, DNS y VPN", "network-server-symbolic", Some("dns")),
        "firewalls" => (
            "Cortafuegos",
            "security-medium-symbolic",
            Some("opensnitch"),
        ),
        "hardware-firmware" => ("Hardware y firmware", "computer-symbolic", Some("firmware")),
        "vaults" => (
            "Bóvedas y datos",
            "changes-prevent-symbolic",
            Some("vaults"),
        ),
        "isolation" => (
            "Aislamiento de aplicaciones",
            "application-x-executable-symbolic",
            Some("plan"),
        ),
        "system-updates" => (
            "Sistema y actualizaciones",
            "software-update-available-symbolic",
            Some("system"),
        ),
        _ => (fallback, "security-high-symbolic", None),
    }
}

pub fn page_label(page: &str) -> &'static str {
    match page {
        "dns" => "DNS y filtrado",
        "vpn" => "VPN",
        "opensnitch" => "Cortafuegos",
        "vaults" => "Bóvedas",
        "edr" => "Sensores y EDR",
        "system" | "services" | "firmware" | "plan" => "Sistema",
        "activity" => "Actividad y alertas",
        _ => "Resumen",
    }
}

pub fn check_title_es<'a>(check_id: &str, fallback: &'a str) -> &'a str {
    match check_id {
        "blocky-status" => "Proxy DNS Blocky y bloqueo de anuncios",
        "dns-leaks" => "Protección contra fugas de DNS",
        "warp-tunnel" => "Túnel VPN (Cloudflare WARP)",
        "chrony-nts" => "Sincronización horaria autenticada (Chrony NTS)",
        "opensnitch-daemon" => "Cortafuegos saliente OpenSnitch",
        "inbound-firewall" => "Cortafuegos entrante del sistema",
        "secure-boot" => "Arranque seguro (Secure Boot)",
        "fwupd-hsi" => "Seguridad de hardware (fwupd HSI)",
        _ => fallback,
    }
}

pub fn check_detail_es(check: &CheckResult) -> String {
    let d = check.detail.as_str();
    match check.id.as_str() {
        "blocky-status" if d.contains("PAUSED") => {
            "El servicio Blocky está activo, pero el bloqueo de dominios está en pausa.".into()
        }
        "blocky-status" if d.contains("not active") => {
            "blocky.service no está activo; el filtrado DNS local no está funcionando.".into()
        }
        "blocky-status" if d.contains("unreachable") => {
            format!("Blocky está activo, pero su API local no responde ({d}).")
        }
        "blocky-status" if d.contains("blocking enabled") => {
            "Activo y bloqueando anuncios y rastreadores correctamente.".into()
        }
        "dns-leaks" if d.contains("Per-link DNS") => {
            format!(
                "Se detectaron servidores DNS por interfaz fuera de Blocky: {}",
                d.trim_start_matches("Per-link DNS detected:").trim()
            )
        }
        "dns-leaks" if d.contains("not pointing solely") => {
            "El DNS global de systemd-resolved no apunta exclusivamente a Blocky.".into()
        }
        "dns-leaks" if d.contains("Global DNS exclusively") => {
            "DNS global dirigido exclusivamente a Blocky, sin fugas hacia el proveedor.".into()
        }
        "warp-tunnel" if d.contains("inactive") => {
            "El túnel WireGuard de WARP está inactivo (tu IP real queda expuesta).".into()
        }
        "warp-tunnel" if d.contains("is UP") => "Túnel WireGuard activo y protegido.".into(),
        "chrony-nts" if d.contains("not yet locked") => {
            "Chrony NTS está configurado pero todavía no ha fijado una fuente horaria principal."
                .into()
        }
        "chrony-nts" if d.contains("not using NTS") => {
            "Chrony no está usando servidores autenticados mediante NTS.".into()
        }
        "chrony-nts" if d.contains("synchronized") => {
            "Reloj sincronizado con servidores autenticados por TLS (NTS).".into()
        }
        _ => check.detail.clone(),
    }
}

/// Optional quick action matching a specific failing check.
pub fn quick_action_for_check(check_id: &str) -> Option<(&'static str, &'static str)> {
    match check_id {
        "blocky-status" => Some(("Reanudar Blocky", "blocky-resume")),
        "warp-tunnel" => Some(("Activar WARP", "warp-toggle")),
        _ => None,
    }
}

/// Computes per-page warning/critical counts from a `SystemSnapshot` for sidebar badges.
pub fn count_by_page(
    snap: &SystemSnapshot,
) -> std::collections::HashMap<&'static str, (usize, Severity)> {
    let mut map: std::collections::HashMap<&'static str, (usize, Severity)> = Default::default();
    for shield in &snap.shields {
        if !shield.applicable {
            continue;
        }
        for check in &shield.checks {
            if matches!(check.status, Severity::Warn | Severity::Critical) {
                let page = check_target_page(&shield.id, &check.id);
                let entry = map.entry(page).or_insert((0, Severity::Ok));
                entry.0 += 1;
                if severity_priority(check.status) < severity_priority(entry.1) {
                    entry.1 = check.status;
                }
            }
        }
    }
    map
}

/// Reusable contextual diagnostics banner shown at the top of a section whenever that area
/// has active warnings or critical findings. Hidden when everything in the area is OK.
#[derive(Clone)]
pub struct HealthBanner {
    group: adw::PreferencesGroup,
    list: gtk::ListBox,
    area_id: &'static str,
    view: View,
}

impl HealthBanner {
    pub fn attach(
        page: &adw::PreferencesPage,
        ctx: AppCtx,
        area_id: &'static str,
        view: View,
    ) -> Self {
        let group = adw::PreferencesGroup::new();
        group.set_title("Avisos activos en esta sección");
        group.set_visible(false);

        let open_activity = gtk::Button::with_label("Ver en Actividad");
        open_activity.add_css_class("flat");
        open_activity.set_valign(gtk::Align::Center);
        let c = ctx.clone();
        open_activity.connect_clicked(move |_| c.navigate_to("activity"));
        group.set_header_suffix(Some(&open_activity));

        let list = gtk::ListBox::new();
        list.add_css_class("boxed-list");
        list.add_css_class("aegis-banner-list");
        list.set_selection_mode(gtk::SelectionMode::None);
        group.add(&list);
        page.add(&group);

        Self {
            group,
            list,
            area_id,
            view,
        }
    }

    pub fn refresh(&self, ctx: &AppCtx, on_action_done: Option<Rc<dyn Fn()>>) {
        let group = self.group.clone();
        let list = self.list.clone();
        let area_id = self.area_id;
        let c = ctx.clone();
        ctx.inspect(self.view, move |snap| {
            let mut findings: Vec<CheckResult> = snap
                .shields
                .iter()
                .filter(|s| s.applicable)
                .flat_map(|s| {
                    s.checks.iter().filter(move |chk| {
                        matches!(chk.status, Severity::Warn | Severity::Critical)
                            && check_target_page(&s.id, &chk.id) == area_id
                    })
                })
                .cloned()
                .collect();
            findings.sort_by_key(|chk| severity_priority(chk.status));

            clear_listbox(&list);
            if findings.is_empty() {
                group.set_visible(false);
                return;
            }
            group.set_visible(true);
            for chk in findings {
                let row = adw::ActionRow::builder().use_markup(false).build();
                row.set_title(check_title_es(&chk.id, &chk.title));
                let detail = check_detail_es(&chk);
                let subtitle = match chk.remediation {
                    Some(ref rem) if !rem.is_empty() => format!("{detail}\nSugerencia: {rem}"),
                    _ => detail,
                };
                row.set_subtitle(&subtitle);
                let icon_name = if chk.status == Severity::Critical {
                    "dialog-error-symbolic"
                } else {
                    "dialog-warning-symbolic"
                };
                let icon = gtk::Image::from_icon_name(icon_name);
                icon.add_css_class(if chk.status == Severity::Critical {
                    "error"
                } else {
                    "warning"
                });
                row.add_prefix(&icon);

                if let Some((btn_label, action_id)) = quick_action_for_check(&chk.id) {
                    let btn = gtk::Button::with_label(btn_label);
                    btn.set_valign(gtk::Align::Center);
                    btn.add_css_class("suggested-action");
                    let c2 = c.clone();
                    let cb = on_action_done.clone();
                    btn.connect_clicked(move |b| {
                        b.set_sensitive(false);
                        let eng = Arc::clone(&c2.engine);
                        let c3 = c2.clone();
                        let b2 = b.clone();
                        let cb2 = cb.clone();
                        c2.spawn_action(
                            move || eng.execute_action(action_id, true),
                            move |out| {
                                b2.set_sensitive(true);
                                c3.toast(&out.message);
                                c3.refresh_badges();
                                if let Some(ref f) = cb2 {
                                    f();
                                }
                            },
                        );
                    });
                    row.add_suffix(&btn);
                }

                let (lbl, css) = severity_pill(chk.status);
                row.add_suffix(&status_pill(lbl, css));
                list.append(&row);
            }
        });
    }
}
