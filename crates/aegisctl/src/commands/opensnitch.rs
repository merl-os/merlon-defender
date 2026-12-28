use crate::output::{BOLD, DIM, RESET};
use aegis_core::AegisEngine;
use aegis_core::opensnitch_config::Asker;
use clap::Subcommand;
use std::process::ExitCode;

#[derive(Subcommand)]
pub(crate) enum OpenSnitchCommands {
    /// Inspect OpenSnitch daemon, who asks, general settings, WARP safety check, and rule counts
    Status {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Start OpenSnitch daemon immediately
    On,
    /// Stop OpenSnitch daemon immediately
    Off,
    /// Restart OpenSnitch daemon
    Restart,
    /// Enable OpenSnitch at boot (and start immediately)
    BootOn,
    /// Disable OpenSnitch at boot (keeps current running state unless `--stop` is passed)
    BootOff {
        /// Also stop the daemon immediately
        #[arg(long)]
        stop: bool,
    },
    /// Configure OpenSnitch general settings in /etc/opensnitchd/default-config.json
    Set {
        /// Default action: deny | allow | reject
        #[arg(long)]
        default_action: Option<String>,
        /// Default duration: once | until-restart | always
        #[arg(long)]
        duration: Option<String>,
        /// Process monitor method: ebpf | proc | audit
        #[arg(long)]
        monitor: Option<String>,
        /// Firewall backend: nftables | iptables
        #[arg(long)]
        backend: Option<String>,
        /// Intercept connections with unknown PID (true | false)
        #[arg(long)]
        intercept_unknown: Option<bool>,
        /// Allow packets on NFQUEUE overflow so internet never stalls (true | false)
        #[arg(long)]
        queue_bypass: Option<bool>,
        /// Verify binary SHA256 checksums for saved rules (true | false)
        #[arg(long)]
        checksums: Option<bool>,
        /// Flush existing connections on daemon startup (true | false)
        #[arg(long)]
        flush_on_start: Option<bool>,
        /// Log verbosity: debug | info | important | warning | error
        #[arg(long)]
        log_level: Option<String>,
        /// Preview merged /etc/opensnitchd/default-config.json without applying
        #[arg(long)]
        dry_run: bool,
    },
    /// List saved OpenSnitch rules in /etc/opensnitchd/rules/
    Rules {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Delete a saved OpenSnitch rule file by filename (e.g. allow-always-simple-...)
    DeleteRule {
        /// Rule filename ending in .json
        filename: String,
    },
}

pub(super) fn opensnitch(engine: &AegisEngine, action: OpenSnitchCommands) -> ExitCode {
    use aegis_core::opensnitch_config::{
        self, OPENSNITCH_CONFIG_PATH, OpenSnitchAction, OpenSnitchDuration,
        OpenSnitchFirewallBackend, OpenSnitchLogLevel, ProcMonitorMethod, RuleKind,
        apply_opensnitch_settings, control_opensnitch_service, delete_opensnitch_rule,
        merge_opensnitch_config,
    };
    match action {
        OpenSnitchCommands::Status { json } => {
            let st = engine.opensnitch_state();
            if json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap());
                return ExitCode::SUCCESS;
            }
            let daemon_badge = if st.daemon_active {
                "\x1b[32m[ACTIVE]\x1b[0m"
            } else {
                "\x1b[31m[STOPPED]\x1b[0m"
            };
            let asked_by = match st.asked_by {
                Some(Asker::Security) => "\x1b[32mSecurity\x1b[0m",
                Some(Asker::OpenSnitch) => "\x1b[32mthe window of OpenSnitch\x1b[0m",
                None => "\x1b[33mnobody asks\x1b[0m",
            };
            let boot_badge = if st.enabled_at_boot {
                "\x1b[32menabled\x1b[0m"
            } else {
                "\x1b[90mdisabled\x1b[0m"
            };
            let warp_badge = if st.warp_exclusion_ok {
                "\x1b[32mOK (no VPN, or excluded)\x1b[0m"
            } else {
                "\x1b[33mmissing exclusion\x1b[0m"
            };
            println!("{BOLD}Aegis OpenSnitch Outbound App Firewall:{RESET}");
            println!("  Daemon:            {daemon_badge} ({})", st.service_unit);
            println!("  Auto-start:        {boot_badge}");
            println!("  Asked by:          {asked_by}");
            println!(
                "  Default action:    {BOLD}{}{RESET}",
                st.settings.default_action.label()
            );
            println!(
                "  Default duration:  {}",
                st.settings.default_duration.label()
            );
            println!(
                "  Monitor / Backend: {} · {}",
                st.settings.proc_monitor_method.label(),
                st.settings.firewall_backend.label()
            );
            println!(
                "  Flags:             intercept_unknown={} · queue_bypass={} · checksums={} · flush_on_start={}",
                st.settings.intercept_unknown,
                st.settings.queue_bypass,
                st.settings.enable_checksums,
                st.settings.flush_conns_on_start
            );
            println!("  Log level:         {}", st.settings.log_level.label());
            println!("  VPN safety rule:   {warp_badge}");
            println!(
                "  Saved rules:       {} total ({} allow/system · {} deny)",
                st.rules.len(),
                st.allow_rule_count(),
                st.deny_rule_count()
            );
            ExitCode::SUCCESS
        }
        OpenSnitchCommands::On => {
            let out = control_opensnitch_service("start", false);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        OpenSnitchCommands::Off => {
            let out = control_opensnitch_service("stop", false);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        OpenSnitchCommands::Restart => {
            let out = control_opensnitch_service("restart", false);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        OpenSnitchCommands::BootOn => {
            let out = control_opensnitch_service("enable", false);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        OpenSnitchCommands::BootOff { stop } => {
            let verb = if stop { "disable-now" } else { "disable" };
            let out = control_opensnitch_service(verb, false);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        OpenSnitchCommands::Set {
            default_action,
            duration,
            monitor,
            backend,
            intercept_unknown,
            queue_bypass,
            checksums,
            flush_on_start,
            log_level,
            dry_run,
        } => {
            let mut settings = engine.opensnitch_state().settings;
            if let Some(ref a) = default_action {
                match OpenSnitchAction::parse(a) {
                    Some(v) => settings.default_action = v,
                    None => {
                        eprintln!(
                            "\x1b[31m[ERR]\x1b[0m Unknown --default-action '{a}' (valid: deny, allow, reject)."
                        );
                        return ExitCode::from(1);
                    }
                }
            }
            if let Some(ref d) = duration {
                match OpenSnitchDuration::parse(d) {
                    Some(v) => settings.default_duration = v,
                    None => {
                        eprintln!(
                            "\x1b[31m[ERR]\x1b[0m Unknown --duration '{d}' (valid: once, until-restart, always)."
                        );
                        return ExitCode::from(1);
                    }
                }
            }
            if let Some(ref m) = monitor {
                match ProcMonitorMethod::parse(m) {
                    Some(v) => settings.proc_monitor_method = v,
                    None => {
                        eprintln!(
                            "\x1b[31m[ERR]\x1b[0m Unknown --monitor '{m}' (valid: ebpf, proc, audit)."
                        );
                        return ExitCode::from(1);
                    }
                }
            }
            if let Some(ref b) = backend {
                match OpenSnitchFirewallBackend::parse(b) {
                    Some(v) => settings.firewall_backend = v,
                    None => {
                        eprintln!(
                            "\x1b[31m[ERR]\x1b[0m Unknown --backend '{b}' (valid: nftables, iptables)."
                        );
                        return ExitCode::from(1);
                    }
                }
            }
            if let Some(v) = intercept_unknown {
                settings.intercept_unknown = v;
            }
            if let Some(v) = queue_bypass {
                settings.queue_bypass = v;
            }
            if let Some(v) = checksums {
                settings.enable_checksums = v;
            }
            if let Some(v) = flush_on_start {
                settings.flush_conns_on_start = v;
            }
            if let Some(ref l) = log_level {
                match OpenSnitchLogLevel::parse(l) {
                    Some(v) => settings.log_level = v,
                    None => {
                        eprintln!(
                            "\x1b[31m[ERR]\x1b[0m Unknown --log-level '{l}' (valid: debug, info, important, warning, error)."
                        );
                        return ExitCode::from(1);
                    }
                }
            }

            if dry_run {
                let existing = std::fs::read_to_string(OPENSNITCH_CONFIG_PATH).ok();
                match merge_opensnitch_config(existing.as_deref(), &settings) {
                    Ok(preview) => {
                        println!("{BOLD}--- Preview {OPENSNITCH_CONFIG_PATH} ---{RESET}");
                        print!("{preview}");
                        return ExitCode::SUCCESS;
                    }
                    Err(msg) => {
                        eprintln!("\x1b[31m[ERR]\x1b[0m {msg}");
                        return ExitCode::from(1);
                    }
                }
            }

            let out = apply_opensnitch_settings(&settings, false);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        OpenSnitchCommands::Rules { json } => {
            let st = opensnitch_config::inspect_opensnitch_state(&engine.config);
            if json {
                println!("{}", serde_json::to_string_pretty(&st.rules).unwrap());
                return ExitCode::SUCCESS;
            }
            println!(
                "{BOLD}OpenSnitch Saved Rules ({} total):{RESET}\n",
                st.rules.len()
            );
            for r in &st.rules {
                let badge = match r.kind {
                    RuleKind::System => "\x1b[36m[SYSTEM]\x1b[0m",
                    RuleKind::Allow => "\x1b[32m[ALLOW] \x1b[0m",
                    RuleKind::Deny => "\x1b[31m[DENY]  \x1b[0m",
                };
                println!(
                    "  {badge} {BOLD}{:<42}{RESET} {DIM}{}{RESET}",
                    r.display_name, r.filename
                );
            }
            ExitCode::SUCCESS
        }
        OpenSnitchCommands::DeleteRule { filename } => {
            let out = delete_opensnitch_rule(&filename, false);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
    }
}
