use crate::notifications::{notify_check, record_silent, resolve_check};
use crate::state::WatchState;
use aegis_core::AegisEngine;
use aegis_core::icons;
use aegis_core::model::{ReviewCounts, Severity};
use aegis_core::presentation::{
    area_label, check_detail, check_remediation, check_target_page, check_title,
};
use aegis_core::trf;
use aegis_core::watch_guard;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Watch Aegis security checks for live degradations or recoveries with:
/// - Boot warm-up suppression (while systemd is `starting`/`initializing` or uptime < 90s)
/// - Suspend/resume & maintenance-window suppression (while network/services stabilize or Aegis applies changes)
/// - Declarative per-check debouncing via `watch_guard::check_debounce_secs`
/// - Accurate per-check routing (DNS vs VPN vs System vs Firewall vs Vaults)
pub(super) fn check_shield_transitions(
    engine: &AegisEngine,
    state: &mut WatchState,
    pending_degradations: &mut BTreeMap<String, (Severity, Instant)>,
    suppress_alerts: bool,
    interactive: bool,
) -> (ReviewCounts, Severity, bool) {
    let snap = engine.inspect();
    let mut next_shields = BTreeMap::new();
    let mut next_checks = BTreeMap::new();
    let mut has_pending = false;
    let first_check_baseline = !state.initialized || state.last_check_statuses.is_empty();

    if suppress_alerts {
        pending_degradations.clear();
        for shield in &snap.shields {
            if shield.applicable {
                next_shields.insert(shield.id.clone(), shield.status);
                for check in &shield.checks {
                    next_checks.insert(check.id.clone(), check.status);
                }
            }
        }
        state.last_shield_statuses = next_shields;
        state.last_check_statuses = next_checks;
        return (
            ReviewCounts::from_reports(&snap.shields),
            snap.overall_status,
            false,
        );
    }

    let now = Instant::now();

    for shield in &snap.shields {
        if !shield.applicable {
            continue;
        }
        next_shields.insert(shield.id.clone(), shield.status);

        for check in &shield.checks {
            if matches!(check.status, Severity::NotApplicable) {
                let before = state.last_check_statuses.get(&check.id);
                if matches!(before, Some(Severity::Critical | Severity::Warn)) {
                    resolve_check(&check.id, check_target_page(&shield.id, &check.id));
                }
                continue;
            }
            if first_check_baseline {
                next_checks.insert(check.id.clone(), check.status);
                continue;
            }

            let prev = state
                .last_check_statuses
                .get(&check.id)
                .copied()
                .unwrap_or(Severity::Ok);

            if check.status == prev {
                pending_degradations.remove(&check.id);
                next_checks.insert(check.id.clone(), check.status);
                continue;
            }

            let is_degradation = matches!(
                (prev, check.status),
                (
                    Severity::Ok | Severity::Error | Severity::Unknown | Severity::NotApplicable,
                    Severity::Warn | Severity::Critical
                ) | (Severity::Warn, Severity::Critical)
            );

            let target_page = check_target_page(&shield.id, &check.id);
            let area = area_label(target_page);
            let label = check_title(&check.id, &check.title);

            if is_degradation {
                let debounce = Duration::from_secs(watch_guard::check_debounce_secs(check));
                let confirmed = match pending_degradations.get(&check.id) {
                    Some(&(pending_sev, since))
                        if pending_sev == check.status && now.duration_since(since) >= debounce =>
                    {
                        true
                    }
                    _ => {
                        pending_degradations.insert(check.id.clone(), (check.status, now));
                        false
                    }
                };

                if !confirmed {
                    next_checks.insert(check.id.clone(), prev);
                    has_pending = true;
                    continue;
                }

                pending_degradations.remove(&check.id);
                next_checks.insert(check.id.clone(), check.status);

                let summary = check_detail(check);
                let mut full_body = trf!(
                    "{summary}\n\nCheck: {label} ({id})",
                    id = check.id,
                    summary,
                    label
                );
                if check.detail != summary {
                    full_body
                        .push_str(&trf!("\nTechnical detail: {detail}", detail = check.detail));
                }
                if let Some(rem) = check_remediation(check) {
                    full_body.push_str(&trf!("\nSuggestion: {suggestion}", suggestion = rem));
                }

                match check.status {
                    Severity::Critical => {
                        notify_check(
                            "critical",
                            icons::ALERT,
                            &trf!("Critical risk in {area} · {label}", area, label),
                            &full_body,
                            target_page,
                            interactive,
                            &check.id,
                        );
                    }
                    Severity::Warn => {
                        notify_check(
                            "normal",
                            icons::WARNING,
                            &trf!("Warning in {area} · {label}", area, label),
                            &full_body,
                            target_page,
                            interactive,
                            &check.id,
                        );
                    }
                    _ => {}
                }
            } else {
                pending_degradations.remove(&check.id);
                next_checks.insert(check.id.clone(), check.status);
                if check.status == Severity::Ok
                    && matches!(prev, Severity::Critical | Severity::Warn)
                {
                    resolve_check(&check.id, target_page);
                    record_silent(
                        &trf!("Recovered · {area} · {label}", area, label),
                        &trf!(
                            "The check “{label}” is OK again.\n\nCheck: {label} ({id})\nCurrent status: {detail}",
                            id = check.id,
                            detail = check.detail,
                            label
                        ),
                        target_page,
                        Some(&check.id),
                    );
                }
            }
        }
    }

    state.last_shield_statuses = next_shields;
    state.last_check_statuses = next_checks;
    (
        ReviewCounts::from_reports(&snap.shields),
        snap.overall_status,
        has_pending,
    )
}
