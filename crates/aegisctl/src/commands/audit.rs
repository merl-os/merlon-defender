use crate::output::{BOLD, DIM, RESET, color_for, exit_code_for, print_audit, print_status};
use aegis_core::AegisEngine;
use aegis_core::config::AegisConfig;
use aegis_core::env::ChrootFsEnv;
use aegis_core::report;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

pub(super) fn status(
    engine: &AegisEngine,
    json: bool,
    root: Option<PathBuf>,
    container_mode: bool,
) -> ExitCode {
    let snap = if root.is_some() || container_mode {
        let root_dir = root.unwrap_or_else(|| PathBuf::from("/"));
        let env = ChrootFsEnv::new(root_dir, container_mode, None);
        let cfg = AegisConfig::load_with_env(&env);
        AegisEngine::new(cfg).inspect_with_env(&env)
    } else {
        engine.inspect()
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&snap).unwrap());
    } else {
        print_status(&snap);
    }
    exit_code_for(snap.overall_status)
}

pub(super) fn audit(
    engine: &AegisEngine,
    shield: Option<String>,
    json: bool,
    markdown: bool,
    output: Option<String>,
) -> ExitCode {
    let mut snap = engine.inspect();
    if let Some(ref filter) = shield {
        snap.shields.retain(|s| s.id == *filter);
    }

    let rendered = if json {
        Some(serde_json::to_string_pretty(&snap).unwrap())
    } else if markdown {
        let bios = engine.inspect_bios();
        Some(report::to_markdown(&snap, Some(&bios)))
    } else {
        None
    };

    if let Some(path) = output {
        let text = rendered.unwrap_or_else(|| {
            let bios = engine.inspect_bios();
            report::to_markdown(&snap, Some(&bios))
        });
        if let Err(e) = std::fs::write(&path, text) {
            eprintln!("Failed to write report to {path}: {e}");
            return ExitCode::from(1);
        }
        println!("Report saved to {path}");
    } else if let Some(text) = rendered {
        println!("{text}");
    } else {
        print_audit(&snap, shield.as_deref());
    }

    exit_code_for(snap.overall_status)
}

pub(super) fn bios(engine: &AegisEngine, json: bool) -> ExitCode {
    let report = engine.inspect_bios();
    if json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        return ExitCode::SUCCESS;
    }
    println!("{BOLD}Hardware & UEFI / BIOS Security{RESET}");
    println!("  Board:       {} {}", report.board_vendor, report.board_name);
    println!("  BIOS:        {} {} ({})", report.bios_vendor, report.bios_version, report.bios_date);
    println!(
        "  Secure Boot: {} (Setup Mode: {})",
        if report.secure_boot_enabled { "\x1b[32mENABLED\x1b[0m" } else { "\x1b[31mDISABLED\x1b[0m" },
        report.setup_mode
    );
    println!(
        "  OS-to-BIOS:  {}",
        if report.firmware_attributes_supported {
            format!("\x1b[32mSupported\x1b[0m ({} attributes)", report.firmware_attributes.len())
        } else {
            "\x1b[90mNot exposed by this motherboard (read-only HSI mode)\x1b[0m".into()
        }
    );
    if let Some(ref s) = report.hsi_summary {
        println!("  fwupd HSI:   {s}");
    }
    if !report.hsi_items.is_empty() {
        println!("\n{BOLD}fwupd Host Security Attributes:{RESET}");
        for item in &report.hsi_items {
            let c = color_for(item.status);
            println!("  {c}[{:^8}]{RESET} {:<40} {DIM}{}{RESET}", item.status.label(), item.title, item.detail);
        }
    }
    if !report.firmware_attributes.is_empty() {
        println!("\n{BOLD}Firmware Attributes (/sys/class/firmware-attributes):{RESET}");
        for a in &report.firmware_attributes {
            println!("  {}/{}: {} {DIM}({}){RESET}", a.driver, a.name, a.current_value, a.possible_values.as_deref().unwrap_or("-"));
        }
    }
    ExitCode::SUCCESS
}

pub(super) fn activity(engine: &AegisEngine, limit: usize, json: bool) -> ExitCode {
    let events = engine.collect_activity(limit);
    if json {
        println!("{}", serde_json::to_string_pretty(&events).unwrap());
        return ExitCode::SUCCESS;
    }
    println!("{BOLD}Live Security Activity ({} events):{RESET}\n", events.len());
    for ev in events {
        let c = color_for(ev.severity);
        println!(
            "  {DIM}{:<8}{RESET} {c}[{:^10}]{RESET} {} {DIM}— {}{RESET}",
            ev.timestamp,
            ev.source.label(),
            ev.summary,
            ev.detail
        );
    }
    ExitCode::SUCCESS
}

pub(super) fn watch(engine: &AegisEngine, interval: u64) -> ExitCode {
    loop {
        print!("\x1b[2J\x1b[H");
        let snap = engine.inspect();
        print_status(&snap);
        println!("\n{DIM}Refreshing every {interval}s (Ctrl+C to exit)...{RESET}");
        thread::sleep(Duration::from_secs(interval.max(1)));
    }
}
