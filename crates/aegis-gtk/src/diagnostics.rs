use crate::audit_cache::View;
use crate::ui_helpers::{AppCtx, clear_box, clear_listbox};
use adw::prelude::*;
use aegis_core::model::{CheckResult, Severity, SystemSnapshot};
pub use aegis_core::presentation::{
    check_detail, check_remediation, check_target_page, check_title,
};
use aegis_core::{l10n::tr, trf, trn};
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
        Severity::Critical => ("dialog-error-symbolic", tr("Critical")),
        Severity::Warn => ("dialog-warning-symbolic", tr("To review")),
        Severity::Error => ("dialog-question-symbolic", tr("Could not check")),
        Severity::Unknown => ("dialog-question-symbolic", tr("Not verified")),
        Severity::Ok => ("object-select-symbolic", tr("Correct")),
        Severity::NotApplicable => ("list-remove-symbolic", tr("Not applicable")),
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
        (0, 0) if worst(severities) == Severity::NotApplicable => tr("Not applicable").into(),
        (0, 0) => tr("All correct").into(),
        (0, n) => trf!("{n} not verified", n),
        (n, 0) => trf!("{n} to review", n),
        (n, m) => trf!("{n} to review · {m} not verified", n, m),
    }
}

/// Title of the line that folds the checks with nothing to do.
pub fn settled_summary(severities: &[Severity]) -> String {
    let correct = severities.iter().filter(|s| **s == Severity::Ok).count();
    let skipped = severities.len() - correct;
    let correct_text = || trn!(correct, "1 correct check", "{n} correct checks");
    match (correct, skipped) {
        (_, 0) => correct_text(),
        (0, n) => trn!(n, "1 check not applicable", "{n} checks not applicable"),
        (_, n) => format!(
            "{} · {}",
            correct_text(),
            trn!(n, "1 not applicable", "{n} not applicable")
        ),
    }
}

/// Name, icon and pages where the area is managed.
pub fn area_meta<'a>(
    id: &str,
    fallback: &'a str,
) -> (&'a str, &'static str, &'static [&'static str]) {
    match id {
        "network-dns" => (
            tr("Network, DNS and VPN"),
            "network-server-symbolic",
            &["dns", "vpn"],
        ),
        "firewalls" => (tr("Firewall"), "security-medium-symbolic", &["opensnitch"]),
        "hardware-firmware" => (
            tr("Hardware and firmware"),
            "computer-symbolic",
            &["firmware"],
        ),
        "vaults" => (
            tr("Vaults and data"),
            "changes-prevent-symbolic",
            &["vaults"],
        ),
        "isolation" => (
            tr("Application isolation"),
            "application-x-executable-symbolic",
            &["plan"],
        ),
        "system-updates" => (
            tr("System and updates"),
            "software-update-available-symbolic",
            &["services", "firmware"],
        ),
        _ => (fallback, "security-high-symbolic", &[]),
    }
}

pub fn page_label(page: &str) -> &'static str {
    match page {
        "connections" => tr("Connections"),
        "dns" => tr("DNS and filtering"),
        "vpn" => "VPN",
        "opensnitch" => tr("Firewall"),
        "vaults" => tr("Vaults"),
        "edr" => tr("Real-time protection"),
        "system" => tr("System"),
        "services" => tr("Services"),
        "firmware" => tr("Firmware and BIOS"),
        "plan" => tr("Hardening plan"),
        "activity" => tr("Activity and alerts"),
        _ => tr("Overview"),
    }
}

/// Optional quick action matching a specific failing check.
pub fn quick_action_for_check(chk: &CheckResult) -> Option<(&'static str, &'static str)> {
    match chk.id.as_str() {
        "blocky-status" if chk.detail.contains("PAUSED") => {
            Some((tr("Resume Blocky"), "blocky-resume"))
        }
        "warp-tunnel" => Some((tr("Turn on WARP"), "warp-toggle")),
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
        group.set_title(tr("Active warnings in this section"));
        group.set_visible(false);

        let open_activity = gtk::Button::with_label(tr("See in Activity"));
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
                row.set_title(check_title(&chk.id, &chk.title));
                let detail = check_detail(&chk);
                let subtitle = match check_remediation(&chk) {
                    Some(rem) => trf!(
                        "{detail}\nSuggestion: {suggestion}",
                        detail,
                        suggestion = rem
                    ),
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
        assert_eq!(area_summary(&[Ok, Ok, NotApplicable]), "All correct");
        assert_eq!(area_summary(&[Ok, Warn, Critical]), "2 to review");
        assert_eq!(area_summary(&[Ok, Unknown, Error]), "2 not verified");
        assert_eq!(
            area_summary(&[Warn, Unknown]),
            "1 to review · 1 not verified"
        );
        assert_eq!(area_summary(&[NotApplicable]), "Not applicable");
        assert_eq!(area_summary(&[]), "Not applicable");
    }

    #[test]
    fn folded_line_never_counts_skipped_checks_as_correct() {
        assert_eq!(settled_summary(&[Ok]), "1 correct check");
        assert_eq!(
            settled_summary(&[Ok, Ok, NotApplicable]),
            "2 correct checks · 1 not applicable"
        );
        assert_eq!(settled_summary(&[NotApplicable]), "1 check not applicable");
    }
}
