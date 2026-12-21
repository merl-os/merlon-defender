use crate::audit_cache::View;
use crate::ui_helpers::{AppCtx, clear_listbox, status_pill};
use adw::prelude::*;
use aegis_core::model::{CheckResult, Severity, SystemSnapshot};
pub use aegis_core::presentation::{
    check_detail_es, check_remediation_es, check_target_page, check_title_es,
};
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
        "edr" => "Protección en tiempo real",
        "system" | "services" | "firmware" | "plan" => "Sistema",
        "activity" => "Actividad y alertas",
        _ => "Resumen",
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
                let subtitle = match check_remediation_es(&chk) {
                    Some(rem) => format!("{detail}\nSugerencia: {rem}"),
                    None => detail,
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
