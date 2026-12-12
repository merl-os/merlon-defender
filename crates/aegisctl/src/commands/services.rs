use crate::output::{BOLD, DIM, RESET};
use aegis_core::AegisEngine;
use std::process::ExitCode;

pub(super) fn services(
    engine: &AegisEngine,
    scope: String,
    only: String,
    search: Option<String>,
    json: bool,
) -> ExitCode {
    use aegis_core::services::ServiceScope;
    let report = engine.list_services();
    let q = search.as_deref().map(|s| s.to_lowercase());
    let filtered: Vec<_> = report
        .services
        .into_iter()
        .filter(|s| match scope.to_lowercase().as_str() {
            "system" => s.scope == ServiceScope::System,
            "user" => s.scope == ServiceScope::User,
            _ => true,
        })
        .filter(|s| match only.to_lowercase().as_str() {
            "active" | "running" => s.active_state == "active",
            "boot" | "enabled" => s.starts_on_boot,
            "failed" => s.active_state == "failed",
            "disabled" | "masked" => {
                s.unit_file_state == "disabled" || s.unit_file_state == "masked"
            }
            "security" => s.is_security_service,
            _ => true,
        })
        .filter(|s| {
            if let Some(ref needle) = q {
                s.unit.to_lowercase().contains(needle)
                    || s.description.to_lowercase().contains(needle)
            } else {
                true
            }
        })
        .collect();

    if json {
        println!("{}", serde_json::to_string_pretty(&filtered).unwrap());
        return ExitCode::SUCCESS;
    }

    println!(
        "{BOLD}System & User Services:{RESET} {} shown ({} active · {} boot-enabled · {} failed · {} system / {} user)\n",
        filtered.len(),
        report.summary.active_count,
        report.summary.boot_enabled_count,
        report.summary.failed_count,
        report.summary.system_count,
        report.summary.user_count
    );
    for s in filtered {
        let st_col = if s.active_state == "failed" {
            "\x1b[31m"
        } else if s.active_state == "active" {
            "\x1b[32m"
        } else {
            "\x1b[90m"
        };
        let boot_col = if s.starts_on_boot {
            "\x1b[36m"
        } else if s.unit_file_state == "masked" {
            "\x1b[31m"
        } else {
            "\x1b[90m"
        };
        let state_txt = format!("{}/{}", s.active_state, s.sub_state);
        let boot_txt = if s.starts_on_boot {
            format!("boot:{}", s.unit_file_state)
        } else {
            s.unit_file_state.clone()
        };
        println!(
            "  {st_col}[{:<15}]{RESET} {boot_col}[{:<15}]{RESET} {DIM}{:<6}{RESET} {BOLD}{:<38}{RESET} {DIM}{}{RESET}",
            state_txt,
            boot_txt,
            s.scope.label(),
            s.unit,
            s.description
        );
    }
    ExitCode::SUCCESS
}

pub(super) fn service(action: String, unit: String, user: bool) -> ExitCode {
    use aegis_core::services::{ServiceAction, ServiceScope, control_service};
    let act = match action.to_lowercase().as_str() {
        "start" => ServiceAction::Start,
        "stop" => ServiceAction::Stop,
        "restart" => ServiceAction::Restart,
        "enable" => ServiceAction::Enable,
        "disable" => ServiceAction::Disable,
        "enable-now" => ServiceAction::EnableNow,
        "disable-now" => ServiceAction::DisableNow,
        other => {
            eprintln!(
                "\x1b[31m[ERR]\x1b[0m Unknown action '{other}' (valid: start, stop, restart, enable, disable, enable-now, disable-now)."
            );
            return ExitCode::from(1);
        }
    };
    let scope = if user {
        ServiceScope::User
    } else {
        ServiceScope::System
    };
    let res = control_service(&unit, scope, act, false);
    aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &res);
    if res.success {
        println!("\x1b[32m[OK]\x1b[0m {}", res.message);
        ExitCode::SUCCESS
    } else {
        eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
        ExitCode::from(1)
    }
}
