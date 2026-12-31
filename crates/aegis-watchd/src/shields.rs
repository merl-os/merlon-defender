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

/// Whether what was told about a check is over: it is fine again, or it does not apply any more, for
/// example because the person has chosen not to use it.
fn is_over(before: Option<Severity>, now: Severity) -> bool {
    matches!(before, Some(Severity::Warn | Severity::Critical))
        && matches!(now, Severity::Ok | Severity::NotApplicable)
}

/// What is remembered of a check while nothing is told. What gets worse is not learned: if it is still
/// so when the time to settle is over, it is told then.
fn while_quiet(before: Option<Severity>, now: Severity) -> Option<Severity> {
    use Severity::*;
    match (before, now) {
        (_, Critical) => before,
        (Some(Ok | Unknown | Error | NotApplicable) | None, Warn) => before,
        // It may only be that it cannot be looked at yet.
        (Some(Warn | Critical), Unknown | Error) => before,
        _ => Some(now),
    }
}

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

    // Also while a change is being applied, which is when most of them end.
    for shield in &snap.shields {
        for check in &shield.checks {
            let before = state.last_check_statuses.get(&check.id).copied();
            if is_over(before, check.status) {
                resolve_check(&check.id, check_target_page(&shield.id, &check.id));
            }
        }
    }

    if suppress_alerts {
        pending_degradations.clear();
        for shield in &snap.shields {
            if shield.applicable {
                next_shields.insert(shield.id.clone(), shield.status);
                for check in &shield.checks {
                    let before = state.last_check_statuses.get(&check.id).copied();
                    let status = if first_check_baseline {
                        Some(check.status)
                    } else {
                        while_quiet(before, check.status)
                    };
                    if let Some(status) = status {
                        next_checks.insert(check.id.clone(), status);
                    }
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
                pending_degradations.remove(&check.id);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_told_ends_when_it_is_fixed_or_not_wanted_any_more() {
        use Severity::*;
        let all = [Ok, Warn, Critical, NotApplicable, Unknown, Error];
        for before in all {
            for now in all {
                let told = matches!(before, Warn | Critical);
                let settled = matches!(now, Ok | NotApplicable);
                assert_eq!(
                    is_over(Some(before), now),
                    told && settled,
                    "{before:?} {now:?}"
                );
            }
            assert!(!is_over(None, before));
        }
    }

    /// The rule of `check_shield_transitions` for what gets worse, once it can be told.
    fn is_told(before: Option<Severity>, now: Severity) -> bool {
        use Severity::*;
        matches!(
            (before.unwrap_or(Ok), now),
            (Ok | Error | Unknown | NotApplicable, Warn | Critical) | (Warn, Critical)
        )
    }

    #[test]
    fn what_fails_while_nothing_is_told_is_told_later() {
        use Severity::*;
        let all = [Ok, Warn, Critical, NotApplicable, Unknown, Error];
        let befores = all.map(Some).into_iter().chain([None]);
        for before in befores {
            for now in all {
                // However many times it is looked at meanwhile.
                let once = while_quiet(before, now);
                let twice = while_quiet(once, now);
                assert_eq!(
                    is_told(before, now),
                    is_told(twice, now),
                    "{before:?} {now:?}"
                );
                // What was told, and could not be looked at for a moment, is not news again.
                let unseen = while_quiet(before, Unknown);
                if matches!(before, Some(Warn | Critical)) {
                    assert!(!is_told(unseen, before.unwrap()), "{before:?}");
                }
            }
        }
        // It was fixed and has failed again.
        assert!(is_told(
            while_quiet(while_quiet(Some(Warn), Ok), Warn),
            Warn
        ));
    }
}
