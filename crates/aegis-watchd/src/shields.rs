use crate::notifications::notify_page;
use crate::notifications::shield_to_page;
use crate::state::WatchState;
use aegis_core::AegisEngine;
use aegis_core::model::Severity;
use std::collections::BTreeMap;
use std::time::Duration;
use std::time::Instant;

/// 5. Watch Aegis security shields for live degradations or recoveries with:
/// - Boot warm-up suppression (while systemd is `starting`/`initializing` or uptime < 90s)
/// - Maintenance-window suppression (while Aegis GUI/CLI is applying DNS/VPN/OpenSnitch/service changes)
/// - 2-cycle debouncing (degradations must persist >= 12s before firing a notification)
pub(super) fn check_shield_transitions(
    engine: &AegisEngine,
    state: &mut WatchState,
    pending_degradations: &mut BTreeMap<String, (Severity, Instant)>,
    suppress_alerts: bool,
    interactive: bool,
) -> (Option<u8>, Severity, bool) {
    let snap = engine.inspect();
    let mut next_map = BTreeMap::new();
    let mut has_pending = false;

    if suppress_alerts {
        pending_degradations.clear();
        for shield in &snap.shields {
            if shield.applicable {
                next_map.insert(shield.id.clone(), shield.status);
            }
        }
        state.last_shield_statuses = next_map;
        return (snap.overall_score, snap.overall_status, false);
    }

    let now = Instant::now();
    let debounce_secs = Duration::from_secs(12);

    for shield in &snap.shields {
        if !shield.applicable {
            continue;
        }

        if !state.initialized {
            next_map.insert(shield.id.clone(), shield.status);
            continue;
        }

        let prev = state
            .last_shield_statuses
            .get(&shield.id)
            .copied()
            .unwrap_or(Severity::Ok);

        if shield.status == prev {
            pending_degradations.remove(&shield.id);
            next_map.insert(shield.id.clone(), shield.status);
            continue;
        }

        let is_degradation = matches!(
            (prev, shield.status),
            (
                Severity::Ok | Severity::Error | Severity::Unknown | Severity::NotApplicable,
                Severity::Warn | Severity::Critical
            ) | (Severity::Warn, Severity::Critical)
        );

        if is_degradation {
            let confirmed = match pending_degradations.get(&shield.id) {
                Some(&(pending_sev, since))
                    if pending_sev == shield.status
                        && now.duration_since(since) >= debounce_secs =>
                {
                    true
                }
                _ => {
                    pending_degradations.insert(shield.id.clone(), (shield.status, now));
                    false
                }
            };

            if !confirmed {
                // Keep previous baseline until confirmed on the next rapid re-check (15s)
                next_map.insert(shield.id.clone(), prev);
                has_pending = true;
                continue;
            }

            pending_degradations.remove(&shield.id);
            next_map.insert(shield.id.clone(), shield.status);

            let target_page = shield_to_page(&shield.id);
            match shield.status {
                Severity::Critical => {
                    let failing: Vec<String> = shield
                        .checks
                        .iter()
                        .filter(|c| c.status == Severity::Critical)
                        .map(|c| format!("• {}: {}", c.title, c.detail))
                        .collect();
                    notify_page(
                        "critical",
                        "security-low",
                        &format!("Aegis CRÍTICO: {}", shield.name),
                        &failing.join("\n"),
                        target_page,
                        "Revisar en Aegis",
                        interactive,
                    );
                }
                Severity::Warn => {
                    let warns: Vec<String> = shield
                        .checks
                        .iter()
                        .filter(|c| c.status == Severity::Warn)
                        .map(|c| format!("• {}: {}", c.title, c.detail))
                        .collect();
                    notify_page(
                        "normal",
                        "security-medium",
                        &format!("Aegis Aviso: {}", shield.name),
                        &warns.join("\n"),
                        target_page,
                        "Ver detalles",
                        interactive,
                    );
                }
                _ => {}
            }
        } else {
            // Recovery (only notifies if prev was already a confirmed Warn/Critical state)
            pending_degradations.remove(&shield.id);
            next_map.insert(shield.id.clone(), shield.status);
            if shield.status == Severity::Ok && matches!(prev, Severity::Critical | Severity::Warn)
            {
                let target_page = shield_to_page(&shield.id);
                notify_page(
                    "low",
                    "security-high",
                    &format!("Aegis Recuperado: {}", shield.name),
                    &format!(
                        "{} volvió a estado saludable ({}).",
                        shield.name,
                        aegis_core::model::score_label(shield.score)
                    ),
                    target_page,
                    "Abrir Aegis",
                    interactive,
                );
            }
        }
    }

    state.last_shield_statuses = next_map;
    (snap.overall_score, snap.overall_status, has_pending)
}
