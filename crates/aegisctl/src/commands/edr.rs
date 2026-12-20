use crate::output::{BOLD, DIM, RESET};
use aegis_core::AegisEngine;
use clap::Subcommand;
use std::process::ExitCode;

#[derive(Subcommand)]
pub(crate) enum EdrCommands {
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
    },
    /// Stage `lsm=` with BPF LSM + Landlock for the next boot (takes effect after a reboot)
    EnableLsm,
    /// Allowlist a process name in ~/.config/aegis/edr.toml to suppress false positives
    Ignore {
        process: String,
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
        add_ignored_process, collect_edr_alerts, install_auditd_rules, remove_ignored_process,
        render_auditd_rules, render_tetragon_policy, render_tetragon_quadlet,
        run_edr_purple_self_test, stage_tetragon_policy, uninstall_auditd_rules,
    };
    use aegis_core::env::{RealEnv, SystemEnv};
    match action {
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
                    a.rule_id, a.summary, a.detail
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
                println!(
                    "  \x1b[31m[{}]\x1b[0m {} — {}",
                    a.rule_id, a.summary, a.recommended_action
                );
                println!("    {DIM}{}{RESET}", a.detail);
            }
            ExitCode::from(2)
        }
        EdrCommands::RenderAuditd => {
            print!(
                "{}",
                render_auditd_rules(&RealEnv.home_dir(), RealEnv.uid())
            );
            ExitCode::SUCCESS
        }
        EdrCommands::RenderTetragon { enforce } => {
            print!("{}", render_tetragon_policy(&RealEnv.home_dir(), enforce));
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
        EdrCommands::StageTetragon { enforce } => {
            let out = stage_tetragon_policy(enforce, false);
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
        EdrCommands::SelfTest => {
            let out = run_edr_purple_self_test();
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
