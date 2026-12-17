use crate::output::{BOLD, DIM, RESET, color_for, exit_code_for, print_audit, print_status};
use aegis_core::AegisEngine;
use aegis_core::config::AegisConfig;
use aegis_core::env::ChrootFsEnv;
use aegis_core::report;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

pub(super) fn status(json: bool, root: Option<PathBuf>, container_mode: bool) -> ExitCode {
    let snap = if root.is_some() || container_mode {
        let root_dir = root.unwrap_or_else(|| PathBuf::from("/"));
        let env = ChrootFsEnv::new(root_dir, container_mode, None);
        let cfg = AegisConfig::load_with_env(&env);
        AegisEngine::new(cfg).inspect_with_env(&env)
    } else {
        AegisEngine::default().inspect()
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
    let snap = match shield.as_deref() {
        None => engine.inspect(),
        Some(id) => match engine.inspect_shield(id) {
            Some(snapshot) => snapshot,
            None => {
                eprintln!("Unknown shield: {id}. See aegisctl audit --help.");
                return ExitCode::from(64);
            }
        },
    };

    let text = if json {
        serde_json::to_string_pretty(&snap).unwrap()
    } else if markdown || output.is_some() {
        let bios = matches!(shield.as_deref(), None | Some("hardware-firmware"))
            .then(|| engine.inspect_bios());
        report::to_markdown(&snap, bios.as_ref())
    } else {
        print_audit(&snap);
        return exit_code_for(snap.overall_status);
    };

    if let Some(path) = output {
        if let Err(e) = std::fs::write(&path, text) {
            eprintln!("Failed to write report to {path}: {e}");
            return ExitCode::from(1);
        }
        println!("Report saved to {path}");
    } else {
        println!("{text}");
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
    println!(
        "  Board:       {} {}",
        report.board_vendor, report.board_name
    );
    println!(
        "  BIOS:        {} {} ({})",
        report.bios_vendor, report.bios_version, report.bios_date
    );
    println!(
        "  Secure Boot: {} (Setup Mode: {})",
        if report.secure_boot_enabled {
            "\x1b[32mENABLED\x1b[0m"
        } else {
            "\x1b[31mDISABLED\x1b[0m"
        },
        report.setup_mode
    );
    println!(
        "  OS-to-BIOS:  {}",
        if report.firmware_attributes_supported {
            format!(
                "\x1b[32mSupported\x1b[0m ({} attributes)",
                report.firmware_attributes.len()
            )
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
            println!(
                "  {c}[{:^8}]{RESET} {:<40} {DIM}{}{RESET}",
                item.status.label(),
                item.title,
                item.detail
            );
        }
    }
    if !report.firmware_attributes.is_empty() {
        println!("\n{BOLD}Firmware Attributes (/sys/class/firmware-attributes):{RESET}");
        for a in &report.firmware_attributes {
            println!(
                "  {}/{}: {} {DIM}({}){RESET}",
                a.driver,
                a.name,
                a.current_value,
                a.possible_values.as_deref().unwrap_or("-")
            );
        }
    }
    ExitCode::SUCCESS
}

struct UnifiedActivityItem {
    timestamp: String,
    source: String,
    severity: aegis_core::model::Severity,
    summary: String,
    detail: String,
    raw: Option<String>,
    technical: bool,
    sort_key: i64,
}

fn notice_source_label(page: &str) -> &'static str {
    match page {
        "edr" => "EDR",
        "dns" => "DNS",
        "vpn" => "VPN",
        "opensnitch" => "Firewall",
        "vaults" => "Vault",
        _ => "System",
    }
}

pub(super) fn activity(engine: &AegisEngine, limit: usize, json: bool) -> ExitCode {
    let mut items: Vec<UnifiedActivityItem> = Vec::new();

    for n in aegis_core::notices::recent(limit) {
        let severity = if n.critical {
            aegis_core::model::Severity::Critical
        } else if n.review {
            aegis_core::model::Severity::Warn
        } else {
            aegis_core::model::Severity::Ok
        };
        items.push(UnifiedActivityItem {
            timestamp: aegis_core::notices::format_short_local(n.time),
            source: notice_source_label(&n.page).into(),
            severity,
            summary: n.title,
            detail: n.body,
            raw: (!n.details.is_empty()).then_some(n.details),
            technical: false,
            sort_key: n.time / 1_000_000,
        });
    }

    for ev in engine.collect_activity(limit) {
        items.push(UnifiedActivityItem {
            timestamp: ev.timestamp,
            source: ev.source.label().into(),
            severity: ev.severity,
            summary: ev.summary,
            detail: ev.detail,
            raw: ev.raw,
            technical: ev.technical,
            sort_key: ev.sort_key,
        });
    }

    items.sort_by(|a, b| b.sort_key.cmp(&a.sort_key));
    if limit > 0 {
        items.truncate(limit);
    }

    if json {
        let json_items: Vec<serde_json::Value> = items
            .into_iter()
            .map(|ev| {
                serde_json::json!({
                    "timestamp": ev.timestamp,
                    "source": ev.source,
                    "severity": ev.severity,
                    "summary": ev.summary,
                    "detail": ev.detail,
                    "raw": ev.raw,
                    "technical": ev.technical,
                    "sort_key": ev.sort_key,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&json_items).unwrap());
        return ExitCode::SUCCESS;
    }
    println!(
        "{BOLD}Unified Security Activity ({} events):{RESET}\n",
        items.len()
    );
    for ev in items {
        let c = color_for(ev.severity);
        println!(
            "  {DIM}{:<11}{RESET} {c}[{:^10}]{RESET} {} {DIM}— {}{RESET}",
            ev.timestamp, ev.source, ev.summary, ev.detail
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_shield_leaves_output_untouched() {
        let engine = AegisEngine::new(AegisConfig::default());
        let path = std::env::temp_dir().join(format!("aegis-audit-{}.md", std::process::id()));
        let mut file = std::fs::File::create_new(&path).unwrap();
        std::io::Write::write_all(&mut file, b"previous").unwrap();
        let code = audit(
            &engine,
            Some("missing".into()),
            false,
            true,
            Some(path.to_string_lossy().into_owned()),
        );
        assert_eq!(code, ExitCode::from(64));
        assert_eq!(std::fs::read(&path).unwrap(), b"previous");
        std::fs::remove_file(path).unwrap();
    }
}
