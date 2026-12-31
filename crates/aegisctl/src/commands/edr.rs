use crate::output::{BOLD, DIM, RESET};
use aegis_core::AegisEngine;
use aegis_core::{l10n::tr, trf};
use clap::Subcommand;
use std::process::ExitCode;

#[derive(Subcommand)]
pub(crate) enum EdrCommands {
    /// Show configuration or preview an independent browser policy. Only --apply changes it.
    BrowserShield {
        #[arg(long, value_parser=["monitor","protect","strict"])]
        mode: Option<String>,
        /// Repeat for each allowed executable, e.g. firefox=/app/lib/firefox/firefox-bin
        #[arg(long, requires = "mode")]
        allow: Vec<String>,
        #[arg(long, requires = "mode")]
        apply: bool,
    },
    /// Inspect live boot trust, save a new private baseline or compare against one
    Boot {
        #[arg(long, conflicts_with = "compare")]
        save: Option<std::path::PathBuf>,
        #[arg(long)]
        compare: Option<std::path::PathBuf>,
    },
    /// Show layered EDR posture (live heuristics, auditd, Tetragon eBPF, SELinux, Yama, BPF LSM)
    Status {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Scan and print active suspicious-activity alerts (cross-vault, wallet, fileless, Tetragon)
    Alerts {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Print recommended /etc/audit/rules.d/99-aegis-edr.rules without modifying the system
    RenderAuditd,
    /// Print Cilium Tetragon TracingPolicy YAML (Detect-only by default, or --enforce for kernel SIGKILL)
    RenderTetragon {
        /// Enable kernel-level SIGKILL blocking in the generated TracingPolicy
        #[arg(long)]
        enforce: bool,
        /// SIGKILL only this executable on monitored browser file opens
        #[arg(long)]
        block_browser_reader: Option<String>,
    },
    /// Print Podman Quadlet unit for running Cilium Tetragon on Fedora Kinoite / Atomic
    RenderQuadlet,
    /// Install and load /etc/audit/rules.d/99-aegis-edr.rules via sudo/Polkit
    InstallAuditd,
    /// Remove /etc/audit/rules.d/99-aegis-edr.rules and reload augenrules
    UninstallAuditd,
    /// Stage Cilium Tetragon TracingPolicy & Podman Quadlet (`--enforce` enables kernel SIGKILL)
    StageTetragon {
        #[arg(long)]
        enforce: bool,
        /// SIGKILL only this executable on monitored browser file opens
        #[arg(long)]
        block_browser_reader: Option<String>,
    },
    /// Stage `lsm=` with BPF LSM + Landlock for the next boot (takes effect after a reboot)
    EnableLsm,
    /// Allowlist a process name in ~/.config/aegis/edr.toml to suppress false positives
    Ignore {
        process: String,
        #[arg(long)]
        remove: bool,
    },
    /// Give no alert when a program built in this folder is installed in ~/.local/bin
    Project {
        folder: std::path::PathBuf,
        #[arg(long)]
        remove: bool,
    },
    /// Run the live 7-test Purple-Team EDR self-test suite
    SelfTest,
    /// Serve the authenticated root read-only Unix socket bridge for Tetragon events (systemd socket-activated)
    #[command(hide = true)]
    ServeBridge,
}

pub(super) fn edr(engine: &AegisEngine, action: EdrCommands) -> ExitCode {
    use aegis_core::edr::{
        add_ignored_process, add_project_folder, browser_policy, collect_edr_alerts,
        install_auditd_rules, remove_ignored_process, remove_project_folder, render_auditd_rules,
        render_tetragon_quadlet, self_test, stage_with_browser_block, uninstall_auditd_rules,
    };
    use aegis_core::env::{RealEnv, SystemEnv};
    match action {
        EdrCommands::BrowserShield { mode, allow, apply } => {
            use aegis_core::edr::browser::{Mode, Shield};
            let Some(mode) = mode else {
                return match Shield::installed() {
                    Ok(cfg) => {
                        println!("{}", serde_json::to_string_pretty(&cfg).unwrap());
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        ExitCode::FAILURE
                    }
                };
            };
            let mut cfg = Shield {
                mode: match mode.as_str() {
                    "protect" => Mode::Protect,
                    "strict" => Mode::Strict,
                    _ => Mode::Monitor,
                },
                ..Default::default()
            };
            for value in allow {
                let Some((id, path)) = value.split_once('=') else {
                    eprintln!("{}", tr("Use browser=/absolute/path"));
                    return ExitCode::FAILURE;
                };
                cfg.readers.entry(id.into()).or_default().push(path.into());
            }
            if apply {
                let out = cfg.apply(true);
                aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
                println!("{}", out.message);
                return if out.success {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                };
            }
            match cfg.render(&RealEnv.home_dir()) {
                Ok(policy) => {
                    if policy.is_empty() {
                        println!(
                            "{}",
                            tr("The additional browser blocking policy will be removed.")
                        );
                    } else {
                        print!("{policy}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::FAILURE
                }
            }
        }
        EdrCommands::Boot { save, compare } => {
            use aegis_core::boot_trust::Inventory;
            let current = Inventory::collect();
            if let Some(path) = compare {
                match Inventory::load(&path) {
                    Ok(old) => {
                        let changes = current.changes(&old);
                        println!("{}", serde_json::to_string_pretty(&changes).unwrap());
                        if !changes.is_empty() {
                            return ExitCode::from(2);
                        }
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else if let Some(path) = save {
                if let Err(e) = current.save(&path) {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
                println!(
                    "{}",
                    trf!("Inventory saved in {path}", path = path.display())
                );
            } else {
                println!("{}", serde_json::to_string_pretty(&current).unwrap());
            }
            ExitCode::SUCCESS
        }
        EdrCommands::Status { json } => {
            let st = engine.edr_status();
            if json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap());
                return ExitCode::SUCCESS;
            }
            println!("{BOLD}Aegis Layered EDR Posture:{RESET}");
            println!(
                "  Layer 0 (Live heuristics): \x1b[32m[ACTIVE]\x1b[0m (cross-vault FD, oo7 wallet, fileless/memfd)"
            );
            println!(
                "  Layer 1 (Linux auditd):    {} (rules file: {})",
                if st.auditd_active {
                    "\x1b[32m[ACTIVE]\x1b[0m"
                } else {
                    "\x1b[33m[INACTIVE]\x1b[0m"
                },
                match (st.auditd_rules_verifiable, st.auditd_rules_installed) {
                    (false, _) => "unverified",
                    (true, true) => "present",
                    (true, false) => "absent",
                }
            );
            println!(
                "  Layer 2 (Tetragon eBPF):   {} (policy: {}, sigkill: {}, event log: {:?})",
                if st.tetragon_active {
                    "\x1b[32m[ACTIVE]\x1b[0m"
                } else if st.tetragon_policy_installed {
                    "\x1b[33m[STOPPED]\x1b[0m"
                } else {
                    "\x1b[90m[NOT DEPLOYED]\x1b[0m"
                },
                st.tetragon_policy_installed,
                st.tetragon_enforce_sigkill,
                st.tetragon_log
            );
            println!(
                "  Kernel LSMs:               SELinux={} · yama/ptrace_scope={} · bpf_lsm={} · landlock={}",
                if st.selinux_enforcing {
                    "Enforcing"
                } else {
                    "Permissive/Off"
                },
                st.yama_ptrace_scope
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "?".into()),
                st.bpf_lsm_available,
                st.landlock_available
            );
            println!(
                "  Browser shield (configured): {}",
                st.browser_shield
                    .as_ref()
                    .map(|c| c.mode.label())
                    .unwrap_or("unknown")
            );
            let lb = &st.lsm_boot;
            println!(
                "  BPF LSM + Landlock boot:   {}{}",
                match lb.state {
                    aegis_core::kernel_lsm::LsmBootState::Active => "\x1b[32m[ACTIVE]\x1b[0m",
                    aegis_core::kernel_lsm::LsmBootState::PendingReboot =>
                        "\x1b[33m[PENDING REBOOT]\x1b[0m",
                    aegis_core::kernel_lsm::LsmBootState::NotConfigured =>
                        "\x1b[33m[NOT CONFIGURED]\x1b[0m (run `aegisctl edr enable-lsm`)",
                    aegis_core::kernel_lsm::LsmBootState::Unknown => "\x1b[90m[UNKNOWN]\x1b[0m",
                },
                lb.next_boot_lsm_arg
                    .as_deref()
                    .map(|v| format!(" next boot lsm={v}"))
                    .unwrap_or_default()
            );
            println!("  Active alerts right now:   {}", st.recent_alerts.len());
            for a in &st.recent_alerts {
                println!(
                    "    \x1b[31m[{}]\x1b[0m {} ({})",
                    a.rule_id,
                    a.message().body,
                    a.detail
                );
            }
            ExitCode::SUCCESS
        }
        EdrCommands::Alerts { json } => {
            let alerts = collect_edr_alerts(30);
            if json {
                println!("{}", serde_json::to_string_pretty(&alerts).unwrap());
                return ExitCode::SUCCESS;
            }
            if alerts.is_empty() {
                println!("\x1b[32m[OK]\x1b[0m No suspicious EDR activity detected right now.");
                return ExitCode::SUCCESS;
            }
            println!("{BOLD}Aegis EDR Alerts ({}):{RESET}", alerts.len());
            for a in &alerts {
                // The words of the application. Below, what was found, for whoever investigates it.
                let message = a.message();
                println!(
                    "  \x1b[31m[{}]\x1b[0m {} — {}",
                    a.rule_id, message.title, message.body
                );
                println!("    {DIM}{} · {}{RESET}", a.summary, a.recommended_action);
                println!("    {DIM}{}{RESET}", a.detail);
            }
            ExitCode::from(2)
        }
        EdrCommands::RenderAuditd => {
            print!(
                "{}",
                render_auditd_rules(&RealEnv.real_home(), RealEnv.uid())
            );
            ExitCode::SUCCESS
        }
        EdrCommands::RenderTetragon {
            enforce,
            block_browser_reader,
        } => {
            match browser_policy(
                &RealEnv,
                &RealEnv.real_home(),
                enforce,
                block_browser_reader.as_deref(),
            ) {
                Ok(policy) => print!("{policy}"),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            }
            ExitCode::SUCCESS
        }
        EdrCommands::RenderQuadlet => {
            print!("{}", render_tetragon_quadlet());
            ExitCode::SUCCESS
        }
        EdrCommands::InstallAuditd => {
            let out = install_auditd_rules(false);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        EdrCommands::UninstallAuditd => {
            let out = uninstall_auditd_rules(false);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        EdrCommands::StageTetragon {
            enforce,
            block_browser_reader,
        } => {
            let out =
                stage_with_browser_block(enforce, false, &RealEnv, block_browser_reader.as_deref());
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        EdrCommands::EnableLsm => {
            let out = aegis_core::kernel_lsm::enable_bpf_landlock_lsm(false);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        EdrCommands::Ignore { process, remove } => {
            let out = if remove {
                remove_ignored_process(&process)
            } else {
                add_ignored_process(&process)
            };
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        EdrCommands::Project { folder, remove } => {
            let folder = std::path::absolute(&folder).unwrap_or(folder);
            let folder = folder.to_string_lossy();
            let out = if remove {
                remove_project_folder(&folder)
            } else {
                add_project_folder(&folder)
            };
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        EdrCommands::SelfTest => {
            let out = self_test::run(|i, status| {
                use self_test::Progress;
                let (tag, reason) = match status {
                    Progress::Running => {
                        println!(
                            "[Test {}/{}] {}",
                            i + 1,
                            self_test::CHECKS.len(),
                            tr(self_test::CHECKS[i].title)
                        );
                        return;
                    }
                    Progress::Passed(reason) => ("PASS", reason),
                    Progress::Skipped(reason) => ("SKIP", reason),
                    Progress::Failed(reason) => ("FAIL", reason),
                };
                println!("  [{tag}] {reason}");
            });
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        EdrCommands::ServeBridge => {
            use aegis_core::edr::{BRIDGE_CONFIG_PATH, BRIDGE_SOCKET_PATH, serve_bridge};
            match serve_bridge(
                std::path::Path::new(BRIDGE_CONFIG_PATH),
                std::path::Path::new(BRIDGE_SOCKET_PATH),
            ) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("aegis-edr-bridge error: {err}");
                    ExitCode::from(1)
                }
            }
        }
    }
}
