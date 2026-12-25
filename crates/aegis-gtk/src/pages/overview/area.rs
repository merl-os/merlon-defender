//! Rows of "Protection by area".
//!
//! Each area has one status: green when correct, or the color of its worst problem. Its correct
//! checks stay gray, and are folded into a single line when something is pending, so the problem
//! is the first thing shown. Anything else is done in the page of the area, not here.
use crate::diagnostics::{
    area_meta, area_summary, check_detail, check_remediation, check_title, is_settled,
    needs_review, page_label, quick_action_for_check, settled_summary, severity_icon,
    severity_priority, status_text, worst,
};
use crate::posture::{SensorAction, SensorIssue};
use crate::ui_helpers::{AppCtx, RefreshSlot};
use adw::prelude::*;
use aegis_core::edr::EdrStatus;
use aegis_core::model::{Severity, ShieldReport};
use aegis_core::{l10n::tr, trf};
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

fn action_button(ctx: &AppCtx, refresh: &RefreshSlot, label: &str, action_id: &str) -> gtk::Button {
    let button = gtk::Button::with_label(label);
    button.set_valign(gtk::Align::Center);
    let ctx = ctx.clone();
    let refresh = Rc::clone(refresh);
    let id = action_id.to_owned();
    button.connect_clicked(move |button| {
        button.set_sensitive(false);
        ctx.toast(&trf!("Running {id}…", id));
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
    let link = link_row(
        &trf!("Open {page}", page = page_label(page)),
        "go-next-symbolic",
    );
    let ctx = ctx.clone();
    link.connect_activated(move |_| ctx.navigate_to(page));
    area.add_row(&link);
}

/// Flatseal is where Flatpak permissions are managed, so it is offered like one more page.
fn add_flatseal_link(ctx: &AppCtx, area: &adw::ExpanderRow) {
    let link = link_row(tr("Open Flatseal"), "adw-external-link-symbolic");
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
            let detail = check_detail(check);
            AreaCheck {
                title: check_title(&check.id, &check.title).to_owned(),
                detail: match check_remediation(check) {
                    Some(remediation) => trf!(
                        "{detail}\nSuggestion: {suggestion}",
                        detail,
                        suggestion = remediation
                    ),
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
            tr("Background monitor (aegis-watchd)"),
            tr("Watches shields, vaults and heuristics in real time").to_owned(),
            Severity::Ok,
        ),
        (
            SensorAction::Processes,
            tr("Tetragon sensor (eBPF)"),
            if !edr.tetragon_active {
                tr("Not installed (optional)").into()
            } else if edr.tetragon_enforce_sigkill {
                tr("Policy in blocking mode (SIGKILL) · readable log").into()
            } else {
                tr("Policy in detection mode · readable log").into()
            },
            if edr.tetragon_active {
                Severity::Ok
            } else {
                Severity::NotApplicable
            },
        ),
        (
            SensorAction::Audit,
            tr("Kernel audit (auditd)"),
            if !edr.auditd_active {
                tr("Not active (optional)").into()
            } else if edr.auditd_rules_installed {
                tr("With the Security audit rules").into()
            } else {
                tr("Verifying the rules requires administrator permissions").into()
            },
            if edr.auditd_active {
                Severity::Ok
            } else {
                Severity::NotApplicable
            },
        ),
        (
            SensorAction::Restart,
            tr("Kernel security (SELinux · Yama · BPF LSM · Landlock)"),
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
                if edr.bpf_lsm_available {
                    tr("yes")
                } else {
                    "no"
                },
                if edr.landlock_available {
                    tr("yes")
                } else {
                    "no"
                },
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

/// Builds the "Real-time protection" row, so Overview covers every protection area.
pub fn build_sensors_area_row(
    ctx: &AppCtx,
    refresh: &RefreshSlot,
    edr: &EdrStatus,
    issues: &[SensorIssue],
) -> (Severity, adw::ExpanderRow) {
    let area = area_row(tr("Real-time protection"), "security-high-symbolic");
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
