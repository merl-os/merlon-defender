use crate::notifications::{check_to_page, notify_check, record_silent, resolve_check};
use crate::state::WatchState;
use aegis_core::AegisEngine;
use aegis_core::model::{CheckResult, ReviewCounts, Severity};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

fn area_label(page: &str) -> &'static str {
    match page {
        "dns" => "DNS",
        "vpn" => "VPN",
        "opensnitch" => "Cortafuegos",
        "vaults" => "Bóvedas",
        "edr" => "EDR",
        "system" => "Sistema",
        _ => "Seguridad",
    }
}

fn check_title_es<'a>(check: &'a CheckResult) -> &'a str {
    match check.id.as_str() {
        "blocky-status" => "Proxy DNS Blocky",
        "dns-leaks" => "Fugas de DNS",
        "warp-tunnel" => "Túnel VPN (WARP)",
        "chrony-nts" => "Reloj autenticado (Chrony NTS)",
        "opensnitch-daemon" => "Demonio OpenSnitch",
        "inbound-firewall" => "Cortafuegos entrante",
        _ => check.title.as_str(),
    }
}

fn check_summary_es(check: &CheckResult) -> String {
    let d = check.detail.as_str();
    match check.id.as_str() {
        "blocky-status" if d.contains("PAUSED") => {
            "El proxy Blocky está activo, pero el bloqueo de anuncios y rastreadores está en pausa."
                .into()
        }
        "blocky-status" if d.contains("not active") => {
            "El servicio blocky.service está detenido; el filtrado DNS no está activo.".into()
        }
        "blocky-status" if d.contains("unreachable") => {
            format!("Blocky está activo pero su API local no responde ({d}).")
        }
        "dns-leaks" if d.contains("Per-link DNS") => {
            format!(
                "Se detectaron servidores DNS por interfaz fuera de Blocky ({}).",
                d.trim_start_matches("Per-link DNS detected:").trim()
            )
        }
        "dns-leaks" if d.contains("not pointing solely") => {
            "El DNS global del sistema no apunta exclusivamente al proxy local Blocky.".into()
        }
        "warp-tunnel" if d.contains("inactive") => {
            "El túnel WireGuard de Cloudflare WARP está inactivo (tu IP real queda visible).".into()
        }
        "chrony-nts" if d.contains("not yet locked") => {
            "Chrony NTS está configurado pero todavía no ha fijado un servidor horario principal."
                .into()
        }
        "chrony-nts" if d.contains("not using NTS") => {
            "Chrony no está usando servidores horarios autenticados con NTS.".into()
        }
        _ => check.detail.clone(),
    }
}

/// Watch Aegis security checks for live degradations or recoveries with:
/// - Boot warm-up suppression (while systemd is `starting`/`initializing` or uptime < 90s)
/// - Maintenance-window suppression (while Aegis GUI/CLI is applying DNS/VPN/OpenSnitch/service changes)
/// - 2-cycle debouncing (degradations must persist >= 12s before firing a notification)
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
    let debounce_secs = Duration::from_secs(12);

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

            let target_page = check_to_page(&shield.id, &check.id);
            let area = area_label(target_page);
            let label = check_title_es(check);

            if is_degradation {
                let confirmed = match pending_degradations.get(&check.id) {
                    Some(&(pending_sev, since))
                        if pending_sev == check.status
                            && now.duration_since(since) >= debounce_secs =>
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

                let summary = check_summary_es(check);
                let mut full_body = format!("{summary}\n\nComprobación: {label} ({})", check.id);
                if check.detail != summary {
                    full_body.push_str(&format!("\nDetalle técnico: {}", check.detail));
                }
                if let Some(ref rem) = check.remediation
                    && !rem.is_empty()
                {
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
