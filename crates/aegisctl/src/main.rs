use aegis_core::AegisEngine;
use aegis_core::config::AegisConfig;
use aegis_core::env::{ChrootFsEnv, RealEnv};
use aegis_core::model::{ProvisionStatus, Severity, SystemSnapshot};
use aegis_core::provisioner::{AegisProvisioner, ProvisionOptions};
use aegis_core::report;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "aegisctl",
    version,
    about = "Aegis Security Center CLI — modular Linux security monitoring, audit & control"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Compact security status overview and overall 0-100 score
    Status {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
        /// Optional sysroot path for container/offline inspection
        #[arg(long)]
        root: Option<PathBuf>,
        /// Enable container-mode fallbacks (e.g. sysctl conf fallback)
        #[arg(long)]
        container_mode: bool,
    },
    /// Full security audit across all shields (or a single shield)
    Audit {
        /// Filter by shield ID (e.g. network-dns, firewalls, hardware-firmware, vaults, isolation, system-updates)
        #[arg(long)]
        shield: Option<String>,
        /// Output JSON report
        #[arg(long)]
        json: bool,
        /// Output Markdown report
        #[arg(long)]
        markdown: bool,
        /// Save report to a file path
        #[arg(long, short)]
        output: Option<String>,
    },
    /// List available quick actions across all shields
    Actions,
    /// Execute a quick action by ID (e.g. blocky-pause-5m, warp-toggle, vault-close-all)
    Action {
        /// Action ID from `aegisctl actions`
        id: String,
        /// Use pkexec instead of sudo for privileged actions
        #[arg(long)]
        pkexec: bool,
    },
    /// Inspect BIOS/UEFI info, /sys/class/firmware-attributes, and fwupd HSI checks
    Bios {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Show recent live security activity (Blocky blocks, OpenSnitch rules, Vault access)
    Activity {
        /// Maximum number of events
        #[arg(long, default_value_t = 30)]
        limit: usize,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Preview the v2 declarative provisioning blueprint against this machine
    Plan {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Provision and harden a Linux distribution from scratch (Fedora Kinoite, Fedora, Ubuntu, CachyOS, Bluefin)
    Bootstrap {
        /// Show planned changes without modifying the system
        #[arg(long)]
        dry_run: bool,
        /// Write configs on filesystem without running systemd/kernel runtime commands (for container integration tests)
        #[arg(long)]
        container_mode: bool,
        /// Skip OS package installation step
        #[arg(long)]
        skip_packages: bool,
        /// Target filesystem root (defaults to `/`)
        #[arg(long)]
        root: Option<PathBuf>,
        /// Target non-root user for user units/helpers
        #[arg(long)]
        user: Option<String>,
        /// Roll back Aegis-managed configuration files
        #[arg(long)]
        rollback: bool,
        /// Output raw JSON report
        #[arg(long)]
        json: bool,
    },
    /// Continuously refresh security status in the terminal
    Watch {
        /// Refresh interval in seconds
        #[arg(long, default_value_t = 5)]
        interval: u64,
    },
    /// Create, list, open, close, and bind encrypted Plasma Vaults (Telegram, WhatsApp, Steam, custom)
    Vault {
        #[command(subcommand)]
        action: VaultCommands,
    },
}

#[derive(Subcommand)]
enum VaultCommands {
    /// List configured vaults and app vault presets (Telegram, WhatsApp, Steam)
    List,
    /// Create a new gocryptfs Plasma Vault (prompts via kdialog)
    Create {
        /// Vault name (e.g. Telegram, WhatsApp, Steam)
        name: String,
    },
    /// Create (if needed) and bind an app preset to its vault (telegram | whatsapp | steam)
    Bind {
        /// Preset ID: telegram, whatsapp, or steam
        preset: String,
    },
    /// Open a vault via KDE Plasma Vault D-Bus
    Open {
        /// Vault name (e.g. Privado, Telegram)
        name: String,
    },
    /// Close a vault via KDE Plasma Vault D-Bus
    Close {
        /// Vault name (e.g. Privado, Telegram)
        name: String,
    },
}

fn color_for(sev: Severity) -> &'static str {
    match sev {
        Severity::Ok => "\x1b[32m",
        Severity::Warn => "\x1b[33m",
        Severity::Critical => "\x1b[31m",
        Severity::NotApplicable => "\x1b[90m",
    }
}

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";

fn exit_code_for(sev: Severity) -> ExitCode {
    match sev {
        Severity::Critical => ExitCode::from(2),
        Severity::Warn => ExitCode::from(1),
        Severity::Ok | Severity::NotApplicable => ExitCode::SUCCESS,
    }
}

fn print_status(snap: &SystemSnapshot) {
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
        "Overall Health: {col}{BOLD}{}/100 [{}]{RESET}\n",
        snap.overall_score,
        snap.overall_status.label()
    );

    for s in &snap.shields {
        let sc = color_for(s.status);
        let ok_cnt = s.checks.iter().filter(|c| c.status == Severity::Ok).count();
        let warn_cnt = s.checks.iter().filter(|c| c.status == Severity::Warn).count();
        let crit_cnt = s.checks.iter().filter(|c| c.status == Severity::Critical).count();
        println!(
            "  {sc}[{:^8}]{RESET} {BOLD}{:<20}{RESET} {:>3}/100  {DIM}({} ok, {} warn, {} crit){RESET}",
            s.status.label(),
            s.name,
            s.score,
            ok_cnt,
            warn_cnt,
            crit_cnt
        );
    }
}

fn print_audit(snap: &SystemSnapshot, filter: Option<&str>) {
    print_status(snap);
    println!();
    for s in &snap.shields {
        if let Some(f) = filter {
            if s.id != f {
                continue;
            }
        }
        let sc = color_for(s.status);
        println!(
            "{BOLD}=== {} ({}) — {sc}{}/100 [{}]{RESET}{BOLD} ==={RESET}",
            s.name,
            s.id,
            s.score,
            s.status.label()
        );
        for c in &s.checks {
            let cc = color_for(c.status);
            println!("  {cc}[{:^8}]{RESET} {BOLD}{}{RESET}: {}", c.status.label(), c.title, c.detail);
            if let Some(ref rem) = c.remediation {
                println!("             {DIM}-> Fix: {rem}{RESET}");
            }
        }
        println!();
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let engine = AegisEngine::default();

    match cli.command.unwrap_or(Commands::Status {
        json: false,
        root: None,
        container_mode: false,
    }) {
        Commands::Status {
            json,
            root,
            container_mode,
        } => {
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
        Commands::Audit {
            shield,
            json,
            markdown,
            output,
        } => {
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
        Commands::Actions => {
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
        Commands::Action { id, pkexec } => {
            let outcome = engine.execute_action(&id, pkexec);
            if outcome.success {
                println!("\x1b[32m[OK]\x1b[0m {}", outcome.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", outcome.message);
                ExitCode::from(1)
            }
        }
        Commands::Bios { json } => {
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
        Commands::Activity { limit, json } => {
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
        Commands::Plan { json } => {
            let snap = engine.inspect();
            let steps = engine.provision_plan(&snap);
            if json {
                println!("{}", serde_json::to_string_pretty(&steps).unwrap());
                return ExitCode::SUCCESS;
            }
            println!("{BOLD}Aegis v2 Declarative Provisioning Plan (dry-run):{RESET}\n");
            for st in steps {
                let col = match st.status {
                    ProvisionStatus::Applied => "\x1b[32m",
                    ProvisionStatus::Pending => "\x1b[33m",
                    ProvisionStatus::Manual => "\x1b[36m",
                };
                println!("  {col}[{:^7}]{RESET} {BOLD}{}{RESET} {DIM}({}){RESET}", st.status.label(), st.title, st.module);
                println!("            {}", st.summary);
                if let Some(ref note) = st.lesson_note {
                    println!("            {DIM}Note: {note}{RESET}");
                }
            }
            ExitCode::SUCCESS
        }
        Commands::Bootstrap {
            dry_run,
            container_mode,
            skip_packages,
            root,
            user,
            rollback,
            json,
        } => {
            let default_opts = ProvisionOptions::default();
            let target_user = user.unwrap_or(default_opts.target_user);
            let opts = ProvisionOptions {
                dry_run,
                container_mode,
                skip_packages,
                target_user: target_user.clone(),
            };

            let res = if let Some(root_dir) = root {
                let env = ChrootFsEnv::new(root_dir, container_mode, Some(&target_user));
                let cfg = AegisConfig::load_with_env(&env);
                if rollback {
                    AegisProvisioner::rollback(&cfg, &env, &opts)
                } else {
                    AegisProvisioner::bootstrap(&cfg, &env, &opts)
                }
            } else if container_mode {
                let env = ChrootFsEnv::new(PathBuf::from("/"), true, Some(&target_user));
                let cfg = AegisConfig::load_with_env(&env);
                if rollback {
                    AegisProvisioner::rollback(&cfg, &env, &opts)
                } else {
                    AegisProvisioner::bootstrap(&cfg, &env, &opts)
                }
            } else {
                let env = RealEnv;
                if rollback {
                    AegisProvisioner::rollback(&engine.config, &env, &opts)
                } else {
                    AegisProvisioner::bootstrap(&engine.config, &env, &opts)
                }
            };

            match res {
                Ok(rep) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                    } else {
                        println!(
                            "{BOLD}Aegis Bootstrap ({}) {}{RESET}\n",
                            rep.distro.label(),
                            if rep.dry_run { "[DRY-RUN]" } else { "" }
                        );
                        for st in &rep.steps_executed {
                            let tag = if st.skipped {
                                "\x1b[90m[ SKIP ]\x1b[0m"
                            } else if st.changed {
                                "\x1b[32m[ DONE ]\x1b[0m"
                            } else {
                                "\x1b[36m[  OK  ]\x1b[0m"
                            };
                            println!("  {tag} {BOLD}{:<18}{RESET} {}", st.id, st.description);
                            if let Some(ref note) = st.note {
                                println!("                      {DIM}{note}{RESET}");
                            }
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("\x1b[31m[ERR]\x1b[0m Bootstrap failed: {e:#}");
                    ExitCode::from(1)
                }
            }
        }
        Commands::Watch { interval } => {
            loop {
                print!("\x1b[2J\x1b[H");
                let snap = engine.inspect();
                print_status(&snap);
                println!("\n{DIM}Refreshing every {interval}s (Ctrl+C to exit)...{RESET}");
                thread::sleep(Duration::from_secs(interval.max(1)));
            }
        }
        Commands::Vault { action } => match action {
            VaultCommands::List => {
                println!("{BOLD}App Vault Presets:{RESET}\n");
                for p in engine.vault_presets() {
                    let v_state = if p.vault_open {
                        "\x1b[32mOPEN\x1b[0m"
                    } else if p.vault_exists {
                        "\x1b[33mLOCKED\x1b[0m"
                    } else {
                        "\x1b[90mNOT CREATED\x1b[0m"
                    };
                    let b_state = if p.profile_bound { "BOUND" } else { "unbound" };
                    println!(
                        "  {BOLD}{:<10}{RESET} Vault: {:<10} [{}] · App: {} ({b_state})",
                        p.preset.id, p.preset.vault_name, v_state, p.preset.app_name
                    );
                    println!("             {DIM}{}{RESET}", p.preset.description);
                }
                ExitCode::SUCCESS
            }
            VaultCommands::Create { name } => {
                let res = aegis_core::vault_manager::create_vault(&name, None);
                if res.success {
                    println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                    ExitCode::SUCCESS
                } else {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                    ExitCode::from(1)
                }
            }
            VaultCommands::Bind { preset } => {
                let res = aegis_core::vault_manager::bind_preset(&preset);
                if res.success {
                    println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                    ExitCode::SUCCESS
                } else {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                    ExitCode::from(1)
                }
            }
            VaultCommands::Open { name } => {
                let home = std::env::var("HOME").unwrap_or_default();
                let dev = format!("{home}/.local/share/plasma-vault/{name}.enc");
                let res = aegis_core::vault_manager::open_vault_by_device(&dev);
                if res.success {
                    println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                    ExitCode::SUCCESS
                } else {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                    ExitCode::from(1)
                }
            }
            VaultCommands::Close { name } => {
                let home = std::env::var("HOME").unwrap_or_default();
                let dev = format!("{home}/.local/share/plasma-vault/{name}.enc");
                let res = aegis_core::vault_manager::close_vault_by_device(&dev);
                if res.success {
                    println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                    ExitCode::SUCCESS
                } else {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                    ExitCode::from(1)
                }
            }
        },
    }
}
