use crate::output::{BOLD, DIM, RESET};
use aegis_core::AegisEngine;
use std::process::ExitCode;

pub(super) fn actions(engine: &AegisEngine) -> ExitCode {
    println!("{BOLD}Available Quick Actions:{RESET}\n");
    for a in engine.list_actions() {
        let priv_tag = if a.requires_root { " [root]" } else { "" };
        println!(
            "  {BOLD}{:<24}{RESET} {DIM}({}){RESET}{} — {}",
            a.id, a.shield_id, priv_tag, a.description
        );
    }
    ExitCode::SUCCESS
}

pub(super) fn action(engine: &AegisEngine, id: String, pkexec: bool) -> ExitCode {
    let outcome = engine.execute_action(&id, pkexec);
    aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &outcome);
    if outcome.success {
        println!("\x1b[32m[OK]\x1b[0m {}", outcome.message);
        ExitCode::SUCCESS
    } else {
        eprintln!("\x1b[31m[ERR]\x1b[0m {}", outcome.message);
        ExitCode::from(1)
    }
}
