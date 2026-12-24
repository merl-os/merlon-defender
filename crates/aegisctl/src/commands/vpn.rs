use crate::output::{BOLD, DIM, RESET};
use aegis_core::AegisEngine;
use clap::Subcommand;
use std::process::ExitCode;

#[derive(Subcommand)]
pub(crate) enum VpnCommands {
    /// Inspect live global VPN status, boot policy, and active split-tunnel exceptions
    Status {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Connect the global VPN immediately
    On,
    /// Disconnect the global VPN immediately
    Off,
    /// Set global VPN policy: global (always on at boot) | on-demand (manual) | disabled
    Mode {
        /// Policy: global | on-demand | disabled
        policy: String,
    },
    /// List Flatpak app exceptions, native .desktop exceptions, IP/CIDR bypasses, and live bypassed processes
    Exceptions {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Add or remove a Flatpak app from VPN bypass (vpnbypass.slice — no root needed)
    BypassApp {
        /// Flatpak application ID (e.g. org.qbittorrent.qBittorrent, com.valvesoftware.Steam)
        app_id: String,
        /// Remove exception so the app routes through the global VPN again
        #[arg(long)]
        remove: bool,
    },
    /// Add or remove a native .desktop launcher from VPN bypass via sin-warp (no root needed)
    BypassDesktop {
        /// Desktop launcher filename (e.g. rquickshare.desktop)
        desktop_file: String,
        /// Remove exception so the launcher uses the global VPN again
        #[arg(long)]
        remove: bool,
    },
    /// Add or remove a destination IPv4 / CIDR subnet from VPN bypass (nftables fwmark 0xca6c)
    BypassIp {
        /// IPv4 address or CIDR subnet (e.g. 1.2.3.4 or 198.51.100.0/24)
        cidr: String,
        /// Optional comment label describing this exception
        #[arg(long, default_value = "")]
        label: String,
        /// Remove exception so traffic to this destination routes through the global VPN again
        #[arg(long)]
        remove: bool,
    },
}

pub(super) fn vpn(engine: &AegisEngine, action: VpnCommands) -> ExitCode {
    use aegis_core::vpn_config::{
        self, VpnMode, add_cidr_vpn_bypass, apply_vpn_mode, remove_cidr_vpn_bypass,
        set_desktop_vpn_bypass, set_flatpak_vpn_bypass, set_vpn_active,
    };
    match action {
        VpnCommands::Status { json } => {
            let st = engine.vpn_state();
            if json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap());
                return ExitCode::SUCCESS;
            }
            let conn_badge = if st.active && st.interface_up {
                "\x1b[32m[CONNECTED]\x1b[0m"
            } else if st.active {
                "\x1b[33m[STARTING]\x1b[0m"
            } else {
                "\x1b[33m[DISCONNECTED]\x1b[0m"
            };
            let boot_str = if st.enabled_at_boot {
                "\x1b[32menabled (Global at boot)\x1b[0m"
            } else {
                "\x1b[90mdisabled (Manual)\x1b[0m"
            };
            println!("{BOLD}Aegis Global VPN & Split-Tunnel Status:{RESET}");
            println!(
                "  Tunnel:        {conn_badge} ({} · iface `{}`)",
                st.service_unit, st.interface
            );
            println!("  Policy:        {BOLD}{}{RESET}", st.mode.label());
            println!("  Auto-start:    {boot_str}");
            println!(
                "  Bypass slice:  {} ({}) · {} running unit(s)",
                st.bypass_slice,
                if st.bypass_slice_active {
                    "active"
                } else {
                    "inactive"
                },
                st.running_bypass_units.len()
            );
            println!(
                "  Exceptions:    {} Flatpak app(s) · {} native launcher(s) · {} IP/CIDR rule(s)",
                st.bypassed_flatpak_count(),
                st.bypassed_desktop_count(),
                st.cidr_exceptions.len()
            );
            ExitCode::SUCCESS
        }
        VpnCommands::On => {
            let out = set_vpn_active(true, &engine.config, false);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        VpnCommands::Off => {
            let out = set_vpn_active(false, &engine.config, false);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        VpnCommands::Mode { policy } => {
            let Some(mode) = VpnMode::parse(&policy) else {
                eprintln!(
                    "\x1b[31m[ERR]\x1b[0m Unknown VPN mode '{policy}' (valid: global, on-demand, disabled)."
                );
                return ExitCode::from(1);
            };
            let out = apply_vpn_mode(mode, &engine.config, false);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        VpnCommands::Exceptions { json } => {
            let st = vpn_config::inspect_vpn_state(&engine.config);
            if json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap());
                return ExitCode::SUCCESS;
            }
            println!("{BOLD}VPN Split-Tunnel Exceptions:{RESET}\n");
            println!(
                "{BOLD}  Flatpak Apps ({} bypassed / {} installed):{RESET}",
                st.bypassed_flatpak_count(),
                st.flatpak_apps.len()
            );
            for app in &st.flatpak_apps {
                let badge = if app.bypassed {
                    if app.running_in_bypass {
                        "\x1b[33m[BYPASS · LIVE]\x1b[0m"
                    } else {
                        "\x1b[33m[BYPASS]       \x1b[0m"
                    }
                } else {
                    "\x1b[32m[VIA VPN]      \x1b[0m"
                };
                println!(
                    "    {badge} {BOLD}{:<24}{RESET} {DIM}{}{RESET}",
                    app.name, app.app_id
                );
            }
            println!(
                "\n{BOLD}  Native Desktop Launchers ({} bypassed / {} found):{RESET}",
                st.bypassed_desktop_count(),
                st.desktop_apps.len()
            );
            if st.desktop_apps.is_empty() {
                println!("    {DIM}(none in ~/.local/share/applications){RESET}");
            } else {
                for d in &st.desktop_apps {
                    let badge = if d.bypassed {
                        "\x1b[33m[BYPASS]\x1b[0m"
                    } else {
                        "\x1b[32m[VIA VPN]\x1b[0m"
                    };
                    println!(
                        "    {badge} {BOLD}{:<24}{RESET} {DIM}{}{RESET}",
                        d.name, d.desktop_file
                    );
                }
            }
            println!(
                "\n{BOLD}  Destination IPv4 / CIDR Rules ({}):{RESET}",
                st.cidr_exceptions.len()
            );
            if st.cidr_exceptions.is_empty() {
                println!(
                    "    {DIM}(none — add with `aegisctl vpn bypass-ip <ip-or-cidr> --label <name>`){RESET}"
                );
            } else {
                for c in &st.cidr_exceptions {
                    println!(
                        "    \x1b[33m[DIRECT]\x1b[0m {BOLD}{:<20}{RESET} {DIM}{}{RESET}",
                        c.cidr, c.label
                    );
                }
            }
            if !st.running_bypass_units.is_empty() {
                println!("\n{BOLD}  Currently Active in {}:{RESET}", st.bypass_slice);
                for u in &st.running_bypass_units {
                    println!("    • {u}");
                }
            }
            ExitCode::SUCCESS
        }
        VpnCommands::BypassApp { app_id, remove } => {
            let out = set_flatpak_vpn_bypass(&app_id, !remove, &engine.config);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        VpnCommands::BypassDesktop {
            desktop_file,
            remove,
        } => {
            let out = set_desktop_vpn_bypass(&desktop_file, !remove, &engine.config);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        VpnCommands::BypassIp {
            cidr,
            label,
            remove,
        } => {
            let out = if remove {
                remove_cidr_vpn_bypass(&cidr, &engine.config, false)
            } else {
                add_cidr_vpn_bypass(&cidr, &label, &engine.config, false)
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
    }
}
