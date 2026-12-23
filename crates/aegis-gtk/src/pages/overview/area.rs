//! Rows of "Protección por área".
//!
//! Each area has one status: green when correct, or the color of its worst problem. Its correct
//! checks stay gray, and are folded into a single line when something is pending, so the problem
//! is the first thing shown. Anything else is done in the page of the area, not here.
use crate::diagnostics::{
    area_meta, check_detail_es, check_remediation_es, check_title_es, page_label,
    quick_action_for_check, severity_icon, severity_priority, status_text,
};
use crate::posture::{SensorAction, SensorIssue};
use crate::ui_helpers::{AppCtx, RefreshSlot};
use adw::prelude::*;
use aegis_core::edr::EdrStatus;
use aegis_core::model::{Severity, ShieldReport};
use gtk4 as gtk;
use libadwaita as adw;
use std::rc::Rc;
use std::sync::Arc;

const FLATSEAL_ACTION: &str = "open-flatseal";

struct AreaCheck {
    title: String,
    detail: String,
    severity: Severity,
    /// Button label and action ID that fix this finding.
    fix: Option<(&'static str, &'static str)>,
}

fn needs_review(severity: Severity) -> bool {
    matches!(severity, Severity::Critical | Severity::Warn)
}

fn is_settled(severity: Severity) -> bool {
    matches!(severity, Severity::Ok | Severity::NotApplicable)
}

fn worst(severities: &[Severity]) -> Severity {
    severities
        .iter()
        .copied()
        .min_by_key(|severity| severity_priority(*severity))
        .unwrap_or(Severity::NotApplicable)
}

/// The single status shown next to the area name.
fn area_summary(severities: &[Severity]) -> String {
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
fn settled_summary(severities: &[Severity]) -> String {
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

fn action_button(ctx: &AppCtx, refresh: &RefreshSlot, label: &str, action_id: &str) -> gtk::Button {
    let button = gtk::Button::with_label(label);
    button.set_valign(gtk::Align::Center);
    let ctx = ctx.clone();
    let refresh = Rc::clone(refresh);
    let id = action_id.to_owned();
    button.connect_clicked(move |button| {
        button.set_sensitive(false);
        ctx.toast(&format!("Ejecutando {id}…"));
        let engine = Arc::clone(&ctx.engine);
        let id = id.clone();
        let button = button.clone();
        let done = ctx.clone();
        let refresh = Rc::clone(&refresh);
        ctx.spawn_action(
            move || engine.execute_action(&id, true),
            move |outcome| {
                button.set_sensitive(true);
                done.toast(&outcome.message);
                done.refresh_badges();
                if let Some(ref refresh) = *refresh.borrow() {
                    refresh();
                }
            },
        );
    });
    button
}

/// Text goes in after construction: until then the row still parses it as markup.
fn plain_row(title: &str) -> adw::ActionRow {
    let row = adw::ActionRow::builder().use_markup(false).build();
    row.set_title(title);
    row
}

fn check_row(ctx: &AppCtx, refresh: &RefreshSlot, check: &AreaCheck) -> adw::ActionRow {
    let row = plain_row(&check.title);
    row.set_subtitle(&check.detail);
    row.add_prefix(&severity_icon(check.severity));
    if let Some((label, action_id)) = check.fix {
        let button = action_button(ctx, refresh, label, action_id);
        button.add_css_class("suggested-action");
        row.add_suffix(&button);
    }
    row
}

fn area_row(title: &str, icon: &str) -> adw::ExpanderRow {
    let row = adw::ExpanderRow::builder().use_markup(false).build();
    row.set_title(title);
    row.add_prefix(&gtk::Image::from_icon_name(icon));
    row
}

/// Adds the area status and its checks: first what needs review, then what could not be verified.
fn add_checks(
    ctx: &AppCtx,
    refresh: &RefreshSlot,
    area: &adw::ExpanderRow,
    mut checks: Vec<AreaCheck>,
) {
    checks.sort_by_key(|check| severity_priority(check.severity));
    let severities: Vec<_> = checks.iter().map(|check| check.severity).collect();
    area.add_suffix(&status_text(&area_summary(&severities), worst(&severities)));

    let (settled, open): (Vec<_>, Vec<_>) = checks
        .into_iter()
        .partition(|check| is_settled(check.severity));
    for check in &open {
        area.add_row(&check_row(ctx, refresh, check));
    }
    if open.is_empty() || settled.is_empty() {
        for check in &settled {
            area.add_row(&check_row(ctx, refresh, check));
        }
        return;
    }
    let severities: Vec<_> = settled.iter().map(|check| check.severity).collect();
    let folded = adw::ExpanderRow::builder()
        .title(settled_summary(&severities))
        .build();
    folded.add_prefix(&severity_icon(worst(&severities)));
    for check in &settled {
        folded.add_row(&check_row(ctx, refresh, check));
    }
    area.add_row(&folded);
}

fn link_row(title: &str, icon: &str) -> adw::ActionRow {
    let link = adw::ActionRow::builder()
        .title(title)
        .activatable(true)
        .build();
    link.add_suffix(&gtk::Image::from_icon_name(icon));
    link
}

fn add_page_link(ctx: &AppCtx, area: &adw::ExpanderRow, page: &'static str) {
    let link = link_row(&format!("Abrir {}", page_label(page)), "go-next-symbolic");
    let ctx = ctx.clone();
    link.connect_activated(move |_| ctx.navigate_to(page));
    area.add_row(&link);
}

/// Flatseal is where Flatpak permissions are managed, so it is offered like one more page.
fn add_flatseal_link(ctx: &AppCtx, area: &adw::ExpanderRow) {
    let link = link_row("Abrir Flatseal", "adw-external-link-symbolic");
    let ctx = ctx.clone();
    link.connect_activated(move |_| {
        let engine = Arc::clone(&ctx.engine);
        let done = ctx.clone();
        ctx.spawn_action(
            move || engine.execute_action(FLATSEAL_ACTION, true),
            move |outcome| {
                if !outcome.success {
                    done.toast(&outcome.message);
                }
            },
        );
    });
    area.add_row(&link);
}

pub fn build_shield_area_row(
    ctx: &AppCtx,
    refresh: &RefreshSlot,
    shield: &ShieldReport,
) -> (Severity, adw::ExpanderRow) {
    let (name, icon, pages) = area_meta(&shield.id, &shield.name);
    let area = area_row(name, icon);
    let checks: Vec<_> = shield
        .checks
        .iter()
        .map(|check| {
            let detail = check_detail_es(check);
            AreaCheck {
                title: check_title_es(&check.id, &check.title).to_owned(),
                detail: match check_remediation_es(check) {
                    Some(remediation) => format!("{detail}\nSugerencia: {remediation}"),
                    None => detail,
                },
                severity: check.status,
                fix: quick_action_for_check(check).filter(|_| needs_review(check.status)),
            }
        })
        .collect();
    add_checks(ctx, refresh, &area, checks);
    for page in pages {
        add_page_link(ctx, &area, page);
    }
    if shield.actions.iter().any(|a| a.id == FLATSEAL_ACTION) {
        add_flatseal_link(ctx, &area);
    }
    (shield.status, area)
}

/// Sensors without a pending issue. The rest are already explained by their [`SensorIssue`].
fn settled_sensors(edr: &EdrStatus, issues: &[SensorIssue]) -> Vec<AreaCheck> {
    let sensors = [
        (
            SensorAction::StartMonitor,
            "Monitor en segundo plano (aegis-watchd)",
            "Vigila escudos, bóvedas y heurísticas en tiempo real".to_owned(),
            Severity::Ok,
        ),
        (
            SensorAction::Processes,
            "Sensor Tetragon (eBPF)",
            if !edr.tetragon_active {
                "No instalado (opcional)".into()
            } else if edr.tetragon_enforce_sigkill {
                "Política en modo bloqueo (SIGKILL) · registro legible".into()
            } else {
                "Política en modo detección · registro legible".into()
            },
            if edr.tetragon_active {
                Severity::Ok
            } else {
                Severity::NotApplicable
            },
        ),
        (
            SensorAction::Audit,
            "Auditoría del kernel (auditd)",
            if !edr.auditd_active {
                "No activo (opcional)".into()
            } else if edr.auditd_rules_installed {
                "Con las reglas de auditoría de Aegis".into()
            } else {
                "Verificar las reglas requiere permisos de administrador".into()
            },
            if edr.auditd_active {
                Severity::Ok
            } else {
                Severity::NotApplicable
            },
        ),
        (
            SensorAction::Restart,
            "Seguridad del kernel (SELinux · Yama · BPF LSM · Landlock)",
            format!(
                "SELinux {} · Yama {} · BPF LSM {} · Landlock {}",
                if edr.selinux_enforcing {
                    "Enforcing"
                } else {
                    "Permissive/Off"
                },
                edr.yama_ptrace_scope
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "?".into()),
                if edr.bpf_lsm_available { "sí" } else { "no" },
                if edr.landlock_available { "sí" } else { "no" },
            ),
            Severity::Ok,
        ),
    ];
    sensors
        .into_iter()
        .filter(|(action, ..)| issues.iter().all(|issue| issue.action != *action))
        .map(|(_, title, detail, severity)| AreaCheck {
            title: title.into(),
            detail,
            severity,
            fix: None,
        })
        .collect()
}

/// Builds the "Protección en tiempo real" row, so Overview covers every protection area.
pub fn build_sensors_area_row(
    ctx: &AppCtx,
    refresh: &RefreshSlot,
    edr: &EdrStatus,
    issues: &[SensorIssue],
) -> (Severity, adw::ExpanderRow) {
    let area = area_row("Protección en tiempo real", "security-high-symbolic");
    let mut checks: Vec<_> = issues
        .iter()
        .map(|issue| AreaCheck {
            title: issue.title.clone(),
            detail: issue.detail.clone(),
            severity: issue.severity,
            fix: None,
        })
        .collect();
    checks.extend(settled_sensors(edr, issues));
    let severities: Vec<_> = checks.iter().map(|check| check.severity).collect();
    add_checks(ctx, refresh, &area, checks);
    add_page_link(ctx, &area, "edr");
    (worst(&severities), area)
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
