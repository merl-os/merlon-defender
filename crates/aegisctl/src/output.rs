use aegis_core::model::{Severity, SystemSnapshot};
use std::process::ExitCode;

pub(crate) fn color_for(sev: Severity) -> &'static str {
    match sev {
        Severity::Ok => "\x1b[32m",
        Severity::Warn => "\x1b[33m",
        Severity::Critical => "\x1b[31m",
        Severity::Unknown | Severity::Error | Severity::NotApplicable => "\x1b[90m",
    }
}

pub(crate) const RESET: &str = "\x1b[0m";
pub(crate) const BOLD: &str = "\x1b[1m";
pub(crate) const DIM: &str = "\x1b[2m";

/// Prints a line with the name of a setting and its value, aligned with the others.
pub(crate) fn field(label: &str, value: impl std::fmt::Display) {
    println!("  {DIM}{:<17}{RESET} {value}", format!("{label}:"));
}

pub(crate) fn exit_code_for(sev: Severity) -> ExitCode {
    match sev {
        Severity::Critical => ExitCode::from(2),
        Severity::Warn => ExitCode::from(1),
        Severity::Ok => ExitCode::SUCCESS,
        Severity::Unknown | Severity::Error | Severity::NotApplicable => ExitCode::from(3),
    }
}

pub(crate) fn print_status(snap: &SystemSnapshot) {
    let col = color_for(snap.overall_status);
    println!(
        "{BOLD}{}{RESET}  {DIM}({} · {} · {} · fw:{} · mac:{} · kernel {}){RESET}",
        snap.distro_name,
        snap.platform.hostname,
        snap.platform.distro_kind.label(),
        snap.platform.os_pretty,
        snap.platform.inbound_firewall.label(),
        snap.platform.mac_system.label(),
        snap.platform.kernel
    );
    println!(
        "Overall Health: {col}{BOLD}{} [{}]{RESET}\n",
        aegis_core::model::score_label(snap.overall_score),
        snap.overall_status.label()
    );

    let c = &snap.coverage;
    println!(
        "Coverage: {}/{} checks ({} unknown, {} errors, {} N/A)",
        c.evaluated,
        c.applicable(),
        c.unknown,
        c.errors,
        c.not_applicable
    );
    for s in &snap.shields {
        let sc = color_for(s.status);
        let ok_cnt = s.checks.iter().filter(|c| c.status == Severity::Ok).count();
        let warn_cnt = s
            .checks
            .iter()
            .filter(|c| c.status == Severity::Warn)
            .count();
        let crit_cnt = s
            .checks
            .iter()
            .filter(|c| c.status == Severity::Critical)
            .count();
        println!(
            "  {sc}[{:^8}]{RESET} {BOLD}{:<20}{RESET} {:>7}  {DIM}({} ok, {} warn, {} crit){RESET}",
            s.status.label(),
            s.name,
            aegis_core::model::score_label(s.score),
            ok_cnt,
            warn_cnt,
            crit_cnt
        );
    }
}

pub(crate) fn print_audit(snap: &SystemSnapshot) {
    print_status(snap);
    println!();
    for s in &snap.shields {
        let sc = color_for(s.status);
        println!(
            "{BOLD}=== {} ({}) — {sc}{} [{}]{RESET}{BOLD} ==={RESET}",
            s.name,
            s.id,
            aegis_core::model::score_label(s.score),
            s.status.label()
        );
        for c in &s.checks {
            let cc = color_for(c.status);
            println!(
                "  {cc}[{:^8}]{RESET} {BOLD}{}{RESET}: {}",
                c.status.label(),
                c.title,
                c.detail
            );
            if let Some(ref rem) = c.remediation {
                println!("             {DIM}-> Fix: {rem}{RESET}");
            }
        }
        println!();
    }
}
