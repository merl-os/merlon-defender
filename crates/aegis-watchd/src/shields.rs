use crate::notifications::{notify_check, record_silent, resolve_check};
use crate::state::WatchState;
use aegis_core::AegisEngine;
use aegis_core::model::{ReviewCounts, Severity};
use aegis_core::presentation::{
    area_label_es, check_detail_es, check_remediation_es, check_target_page, check_title_es,
};
use aegis_core::watch_guard;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Watch Aegis security checks for live degradations or recoveries with:
/// - Boot warm-up suppression (while systemd is `starting`/`initializing` or uptime < 90s)
/// - Suspend/resume & maintenance-window suppression (while network/services stabilize or Aegis applies changes)
/// - Declarative per-check debouncing via `watch_guard::check_debounce_secs`
/// - Accurate per-check routing (DNS vs VPN vs Sistema vs Cortafuegos vs Bóvedas)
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
            let area = area_label_es(target_page);
            let label = check_title_es(&check.id, &check.title);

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

                let summary = check_detail_es(check);
                let mut full_body = format!("{summary}\n\nComprobación: {label} ({})", check.id);
                if check.detail != summary {
                    full_body.push_str(&format!("\nDetalle técnico: {}", check.detail));
                }
                if let Some(rem) = check_remediation_es(check) {
                    full_body.push_str(&format!("\nSugerencia: {rem}"));
                }

                match check.status {
                    Severity::Critical => {
                        notify_check(
                            "critical",
                            "security-low",
                            &format!("Riesgo crítico en {area} · {label}"),
                            &full_body,
                            target_page,
                            interactive,
                            &check.id,
                        );
                    }
                    Severity::Warn => {
                        notify_check(
                            "normal",
                            "security-medium",
                            &format!("Aviso en {area} · {label}"),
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
                        &format!("Recuperado · {area} · {label}"),
                        &format!(
                            "La comprobación «{label}» volvió a OK.\n\nComprobación: {label} ({})\nEstado actual: {}",
                            check.id, check.detail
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
