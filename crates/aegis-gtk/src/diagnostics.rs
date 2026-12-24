use crate::audit_cache::View;
use crate::ui_helpers::{AppCtx, clear_box, clear_listbox};
use adw::prelude::*;
use aegis_core::model::{CheckResult, Severity, SystemSnapshot};
pub use aegis_core::presentation::{
    check_detail_es, check_remediation_es, check_target_page, check_title_es,
};
use gtk4 as gtk;
use libadwaita as adw;
use std::rc::Rc;
use std::sync::Arc;

/// Color class for text and icons. Only findings that need review get one.
pub fn severity_color(sev: Severity) -> Option<&'static str> {
    match sev {
        Severity::Critical => Some("error"),
        Severity::Warn => Some("warning"),
        _ => None,
    }
}

/// Like [`severity_color`], with green for a whole area or computer that is correct.
pub fn summary_color(sev: Severity) -> Option<&'static str> {
    match sev {
        Severity::Ok => Some("success"),
        _ => severity_color(sev),
    }
}

/// Status icon for a row. The tooltip gives the same status in words.
pub fn severity_icon(sev: Severity) -> gtk::Image {
    let (icon_name, tooltip) = match sev {
        Severity::Critical => ("dialog-error-symbolic", "Crítico"),
        Severity::Warn => ("dialog-warning-symbolic", "Por revisar"),
        Severity::Error => ("dialog-question-symbolic", "Error al comprobar"),
        Severity::Unknown => ("dialog-question-symbolic", "Sin verificar"),
        Severity::Ok => ("object-select-symbolic", "Correcto"),
        Severity::NotApplicable => ("list-remove-symbolic", "No aplica"),
    };
    let icon = gtk::Image::from_icon_name(icon_name);
    icon.add_css_class(severity_color(sev).unwrap_or("dim-label"));
    icon.set_tooltip_text(Some(tooltip));
    icon
}

/// Summary status as plain text at the end of a row. Only problems color the text too.
pub fn status_text(text: &str, sev: Severity) -> gtk::Box {
    let status = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    status.set_valign(gtk::Align::Center);
    let label = gtk::Label::new(Some(text));
    if let Some(color) = summary_color(sev) {
        let icon = severity_icon(sev);
        icon.set_css_classes(&[color]);
        status.append(&icon);
    }
    label.add_css_class(severity_color(sev).unwrap_or("dim-label"));
    status.append(&label);
    status
}

/// Status of one check at the end of its row. Only a problem gets an icon and a color.
pub fn row_status(slot: &gtk::Box, text: &str, sev: Severity) {
    clear_box(slot);
    if needs_review(sev) {
        slot.append(&status_text(text, sev));
    } else {
        slot.append(&value_text(text));
    }
}

/// Shows why a status set with [`row_status`] needs review when hovering over any part of it.
pub fn explain_status(slot: &gtk::Box, reason: &str) {
    slot.set_tooltip_text(Some(reason));
    // The icon's own tooltip only names the severity and would hide the reason.
    if let Some(icon) = slot.first_child().and_then(|status| status.first_child()) {
        icon.set_tooltip_text(None);
    }
}

/// Plain value at the end of a row: a count, a mode or a status with nothing to do.
pub fn value_text(text: &str) -> gtk::Label {
    let label = gtk::Label::new(Some(text));
    label.add_css_class("dim-label");
    label.set_valign(gtk::Align::Center);
    label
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

pub fn needs_review(severity: Severity) -> bool {
    matches!(severity, Severity::Critical | Severity::Warn)
}

pub fn is_settled(severity: Severity) -> bool {
    matches!(severity, Severity::Ok | Severity::NotApplicable)
}

pub fn worst(severities: &[Severity]) -> Severity {
    severities
        .iter()
        .copied()
        .min_by_key(|severity| severity_priority(*severity))
        .unwrap_or(Severity::NotApplicable)
}

/// The single status shown next to the name of an area or a group of checks.
pub fn area_summary(severities: &[Severity]) -> String {
    let pending = severities.iter().filter(|s| needs_review(**s)).count();
    let settled = severities.iter().filter(|s| is_settled(**s)).count();
    let unverified = severities.len() - pending - settled;
    match (pending, unverified) {
        (0, 0) if worst(severities) == Severity::NotApplicable => "No aplica".into(),
        (0, 0) => "Todo correcto".into(),
        (0, n) => format!("{n} sin verificar"),
        (n, 0) => format!("{n} por revisar"),
        (n, m) => format!("{n} por revisar · {m} sin verificar"),
    }
}

/// Title of the line that folds the checks with nothing to do.
pub fn settled_summary(severities: &[Severity]) -> String {
    let correct = severities.iter().filter(|s| **s == Severity::Ok).count();
    let skipped = severities.len() - correct;
    let correct_text = match correct {
        1 => "1 comprobación correcta".to_owned(),
        n => format!("{n} comprobaciones correctas"),
    };
    match (correct, skipped) {
        (_, 0) => correct_text,
        (0, 1) => "1 comprobación no aplica".into(),
        (0, n) => format!("{n} comprobaciones no aplican"),
        (_, 1) => format!("{correct_text} · 1 no aplica"),
        (_, n) => format!("{correct_text} · {n} no aplican"),
    }
}

/// Name, icon and pages where the area is managed.
pub fn area_meta<'a>(
    id: &str,
    fallback: &'a str,
) -> (&'a str, &'static str, &'static [&'static str]) {
    match id {
        "network-dns" => ("Red, DNS y VPN", "network-server-symbolic", &["dns", "vpn"]),
        "firewalls" => ("Cortafuegos", "security-medium-symbolic", &["opensnitch"]),
        "hardware-firmware" => ("Hardware y firmware", "computer-symbolic", &["firmware"]),
        "vaults" => ("Bóvedas y datos", "changes-prevent-symbolic", &["vaults"]),
        "isolation" => (
            "Aislamiento de aplicaciones",
            "application-x-executable-symbolic",
            &["plan"],
        ),
        "system-updates" => (
            "Sistema y actualizaciones",
            "software-update-available-symbolic",
            &["services", "firmware"],
        ),
        _ => (fallback, "security-high-symbolic", &[]),
    }
}

pub fn page_label(page: &str) -> &'static str {
    match page {
        "connections" => "Conexiones",
        "dns" => "DNS y filtrado",
        "vpn" => "VPN",
        "opensnitch" => "Cortafuegos",
        "vaults" => "Bóvedas",
        "edr" => "Protección en tiempo real",
        "system" => "Sistema",
        "services" => "Servicios",
        "firmware" => "Firmware y BIOS",
        "plan" => "Plan de endurecimiento",
        "activity" => "Actividad y alertas",
        _ => "Resumen",
    }
}

/// Optional quick action matching a specific failing check.
pub fn quick_action_for_check(chk: &CheckResult) -> Option<(&'static str, &'static str)> {
    match chk.id.as_str() {
        "blocky-status" if chk.detail.contains("PAUSED") => {
            Some(("Reanudar Blocky", "blocky-resume"))
        }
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
                row.add_prefix(&severity_icon(chk.status));

                if let Some((btn_label, action_id)) = quick_action_for_check(&chk) {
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

                list.append(&row);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Severity::{Critical, Error, NotApplicable, Ok, Unknown, Warn};

    #[test]
    fn area_summary_reports_one_status() {
        assert_eq!(area_summary(&[Ok, Ok, NotApplicable]), "Todo correcto");
        assert_eq!(area_summary(&[Ok, Warn, Critical]), "2 por revisar");
        assert_eq!(area_summary(&[Ok, Unknown, Error]), "2 sin verificar");
        assert_eq!(
            area_summary(&[Warn, Unknown]),
            "1 por revisar · 1 sin verificar"
        );
        assert_eq!(area_summary(&[NotApplicable]), "No aplica");
        assert_eq!(area_summary(&[]), "No aplica");
    }

    #[test]
    fn folded_line_never_counts_skipped_checks_as_correct() {
        assert_eq!(settled_summary(&[Ok]), "1 comprobación correcta");
        assert_eq!(
            settled_summary(&[Ok, Ok, NotApplicable]),
            "2 comprobaciones correctas · 1 no aplica"
        );
        assert_eq!(
            settled_summary(&[NotApplicable]),
            "1 comprobación no aplica"
        );
    }
}
