use crate::output::{BOLD, DIM, RESET};
use aegis_core::{l10n::tr, trf};
use clap::Subcommand;
use std::process::ExitCode;

#[derive(Subcommand)]
pub(crate) enum HardenCommands {
    /// Inspect managed kernel sysctl profile, IPv6 VPN leak state, and MAC randomization
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Print the generated /etc/sysctl.d/99-aegis-hardening.conf without modifying the system
    RenderSysctl,
    /// Install and apply /etc/sysctl.d/99-aegis-hardening.conf via sudo or Polkit
    Apply {
        #[arg(long)]
        pkexec: bool,
    },
    /// Check for IPv6 routes leaking outside the active VPN tunnel
    Ipv6Check {
        #[arg(long)]
        json: bool,
    },
    /// Enable or disable NetworkManager Wi-Fi MAC randomization (preserves Ethernet LAN MAC)
    MacRandomization {
        /// Target state: on or off
        state: String,
        #[arg(long)]
        pkexec: bool,
    },
    /// List on/off status of all reversible system security toggles
    Toggles {
        #[arg(long)]
        json: bool,
    },
    /// Turn a system security feature on or off (inbound-firewall, sysctl-hardening, coredumps-disabled, kernel-kargs, mac-randomization, chrony-nts, webrtc-guards, auto-updates)
    Toggle {
        /// Feature ID (e.g. inbound-firewall, chrony-nts, webrtc-guards)
        feature: String,
        /// Target state: on or off
        state: String,
        #[arg(long)]
        pkexec: bool,
    },
}

pub(super) fn harden(action: HardenCommands) -> ExitCode {
    use aegis_core::hardening;
    match action {
        HardenCommands::Status { json } => {
            let st = hardening::inspect_hardening();
            if json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap());
                return ExitCode::SUCCESS;
            }
            println!(
                "{BOLD}{}{RESET}",
                trf!(
                    "Kernel hardening ({compliant}/{total} sysctls as recommended)",
                    compliant = st.sysctl_compliant_count,
                    total = st.sysctl_total_count
                )
            );
            println!(
                "  {}",
                trf!(
                    "Managed file: {path} ({state})",
                    path = st.sysctl_config_path,
                    state = if st.sysctl_config_present {
                        tr("present")
                    } else {
                        tr("not installed")
                    }
                )
            );
            for item in &st.sysctls {
                let tag = if item.compliant {
                    "\x1b[32m[OK]\x1b[0m"
                } else {
                    "\x1b[33m[WARN]\x1b[0m"
                };
                println!(
                    "  {tag} {:<36} {}={:<6} {}={}  {DIM}{}{RESET}",
                    item.key,
                    tr("current"),
                    item.current.as_deref().unwrap_or("n/a"),
                    tr("target"),
                    item.recommended,
                    item.description
                );
            }
            println!();
            let v6_tag = if st.ipv6.leaking {
                "\x1b[31m[LEAK]\x1b[0m"
            } else {
                "\x1b[32m[OK]\x1b[0m"
            };
            println!(
                "{BOLD}{}:{RESET} {v6_tag} {}",
                tr("IPv6 leak check"),
                st.ipv6.summary
            );
            let mac_tag = if st.mac_randomization.enabled {
                format!("\x1b[32m{}\x1b[0m", tr("[ON]"))
            } else {
                format!("\x1b[33m{}\x1b[0m", tr("[OFF]"))
            };
            println!(
                "{BOLD}{}:{RESET} {mac_tag} {}",
                tr("MAC randomization (NetworkManager)"),
                st.mac_randomization.config_path
            );
            if st.ipv6.leaking {
                ExitCode::from(2)
            } else if st.sysctl_compliant_count < st.sysctl_total_count {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        HardenCommands::RenderSysctl => {
            print!(
                "{}",
                hardening::render_hardening_sysctl_conf(&aegis_core::env::RealEnv)
            );
            ExitCode::SUCCESS
        }
        HardenCommands::Apply { pkexec } => match hardening::apply_sysctl_hardening(pkexec) {
            Ok(out) if out.success => {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            }
            Ok(out) => {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
            Err(e) => {
                eprintln!("\x1b[31m[ERR]\x1b[0m {e}");
                ExitCode::from(1)
            }
        },
        HardenCommands::Ipv6Check { json } => {
            let v6 = hardening::inspect_ipv6_leak();
            if json {
                println!("{}", serde_json::to_string_pretty(&v6).unwrap());
            } else {
                let tag = if v6.leaking {
                    "\x1b[31m[LEAK]\x1b[0m"
                } else {
                    "\x1b[32m[OK]\x1b[0m"
                };
                println!("{tag} {}", v6.summary);
                for r in &v6.non_vpn_v6_routes {
                    println!("  \x1b[33m-> {}\x1b[0m", r);
                }
            }
            if v6.leaking {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            }
        }
        HardenCommands::MacRandomization { state, pkexec } => {
            let enabled = match state.to_lowercase().as_str() {
                "on" | "enable" | "true" | "1" => true,
                "off" | "disable" | "false" | "0" => false,
                _ => {
                    eprintln!(
                        "{}",
                        trf!("Invalid state `{state}` (use `on` or `off`).", state)
                    );
                    return ExitCode::from(1);
                }
            };
            match hardening::set_mac_randomization(enabled, pkexec) {
                Ok(out) if out.success => {
                    println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                    ExitCode::SUCCESS
                }
                Ok(out) => {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                    ExitCode::from(1)
                }
                Err(e) => {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {e}");
                    ExitCode::from(1)
                }
            }
        }
        HardenCommands::Toggles { json } => {
            let cfg = aegis_core::config::AegisConfig::load();
            let all = aegis_core::toggles::inspect_all(&cfg, &aegis_core::env::RealEnv);
            if json {
                println!("{}", serde_json::to_string_pretty(&all).unwrap());
                return ExitCode::SUCCESS;
            }
            for (id, st) in &all {
                let tag = if !st.available {
                    format!("{DIM}[N/A]{RESET}")
                } else if st.enabled {
                    format!("\x1b[32m{}\x1b[0m", tr("[ON]"))
                } else {
                    format!("\x1b[33m{}\x1b[0m", tr("[OFF]"))
                };
                let extra = if st.staged {
                    format!(" {DIM}({}){RESET}", tr("at restart"))
                } else {
                    String::new()
                };
                println!("  {tag} {id}{extra}");
            }
            ExitCode::SUCCESS
        }
        HardenCommands::Toggle {
            feature,
            state,
            pkexec,
        } => {
            let Some(kind) = aegis_core::toggles::Feature::parse(&feature) else {
                eprintln!("\x1b[31m[ERR]\x1b[0m Unknown feature `{feature}`.");
                return ExitCode::from(2);
            };
            let enabled = match state.to_lowercase().as_str() {
                "on" | "enable" | "true" | "1" => true,
                "off" | "disable" | "false" | "0" => false,
                _ => {
                    eprintln!(
                        "{}",
                        trf!("Invalid state `{state}` (use `on` or `off`).", state)
                    );
                    return ExitCode::from(2);
                }
            };
            let cfg = aegis_core::config::AegisConfig::load();
            let out =
                aegis_core::toggles::set(kind, enabled, &cfg, pkexec, &aegis_core::env::RealEnv);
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
