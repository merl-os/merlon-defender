use crate::output::{BOLD, DIM, RESET};
use aegis_core::AegisEngine;
use aegis_core::dns_config::BlockyStatus;
use clap::Subcommand;
use std::process::ExitCode;

#[derive(Subcommand)]
pub(crate) enum DnsCommands {
    /// Inspect live Blocky / systemd-resolved DNS mode, protocol, provider, and filter level
    Status {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Enable, disable (safely switching to Direct DoT), pause, or resume Blocky DNS
    Blocky {
        /// Action: on | off | pause | resume
        action: String,
    },
    /// Configure DNS mode, protocol (DoH/DoT), provider, and HaGeZi filtering level
    Set {
        /// Mode: blocky | direct-dot | dhcp
        #[arg(long)]
        mode: Option<String>,
        /// Upstream protocol (Blocky): doh-dot | doh | dot
        #[arg(long)]
        protocol: Option<String>,
        /// Provider: quad9-dns4eu | quad9 | dns4eu | cloudflare-security | cloudflare | digitale-gesellschaft | adguard
        #[arg(long)]
        provider: Option<String>,
        /// Blocky HaGeZi filter level: off | security | light | normal | pro | pro-plus | ultimate
        #[arg(long)]
        filter: Option<String>,
        /// Hide queried domain names in Blocky logs (true | false)
        #[arg(long)]
        privacy_logs: Option<bool>,
        /// Preview generated Blocky & systemd-resolved configs without applying
        #[arg(long)]
        dry_run: bool,
    },
}

pub(super) fn dns(engine: &AegisEngine, action: DnsCommands) -> ExitCode {
    match action {
        DnsCommands::Status { json } => {
            let st = engine.dns_state();
            if json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap());
                return ExitCode::SUCCESS;
            }
            let blk_badge = match st.blocky_status() {
                BlockyStatus::Filtering => "\x1b[32mACTIVE · FILTERING\x1b[0m",
                BlockyStatus::Paused => "\x1b[33mACTIVE · PAUSED\x1b[0m",
                BlockyStatus::ActiveUnknown => "\x1b[32mACTIVE\x1b[0m",
                BlockyStatus::Stopped => "\x1b[90mSTOPPED\x1b[0m",
            };
            println!("{BOLD}Aegis DNS & Blocky Configuration:{RESET}");
            println!("  {DIM}Mode:{RESET}         {}", st.settings.mode.label());
            println!("  {DIM}Blocky:{RESET}       [{blk_badge}]");
            println!(
                "  {DIM}Protocol:{RESET}     {}",
                st.settings.protocol.label()
            );
            println!(
                "  {DIM}Provider:{RESET}     {}",
                st.settings.provider.label()
            );
            println!(
                "  {DIM}Filtering:{RESET}    {}",
                st.settings.filter_level.label()
            );
            println!(
                "  {DIM}Log privacy:{RESET}  {}",
                if st.settings.log_privacy {
                    "hidden (privacy: true)"
                } else {
                    "visible (privacy: false)"
                }
            );
            println!("  {DIM}Resolved DNS:{RESET} {}", st.active_resolved_dns);
            ExitCode::SUCCESS
        }
        DnsCommands::Blocky { action } => match action.to_lowercase().as_str() {
            "pause" => {
                let res = engine.execute_action("blocky-pause-5m", false);
                aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &res);
                if res.success {
                    println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                    ExitCode::SUCCESS
                } else {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                    ExitCode::from(1)
                }
            }
            "resume" => {
                let res = engine.execute_action("blocky-resume", false);
                aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &res);
                if res.success {
                    println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                    ExitCode::SUCCESS
                } else {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                    ExitCode::from(1)
                }
            }
            "on" | "enable" => {
                let mut settings = engine.dns_state().settings;
                settings.mode = aegis_core::dns_config::DnsMode::Blocky;
                let res =
                    aegis_core::dns_config::apply_dns_settings(&settings, &engine.config, false);
                aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &res);
                if res.success {
                    println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                    ExitCode::SUCCESS
                } else {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                    ExitCode::from(1)
                }
            }
            "off" | "disable" => {
                let mut settings = engine.dns_state().settings;
                settings.mode = aegis_core::dns_config::DnsMode::DirectDot;
                let res =
                    aegis_core::dns_config::apply_dns_settings(&settings, &engine.config, false);
                aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &res);
                if res.success {
                    println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                    ExitCode::SUCCESS
                } else {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                    ExitCode::from(1)
                }
            }
            other => {
                eprintln!(
                    "\x1b[31m[ERR]\x1b[0m Unknown blocky action '{other}' (valid: on, off, pause, resume)."
                );
                ExitCode::from(1)
            }
        },
        DnsCommands::Set {
            mode,
            protocol,
            provider,
            filter,
            privacy_logs,
            dry_run,
        } => {
            use aegis_core::dns_config::{
                DnsMode, DnsProtocol, DnsProvider, FilterLevel, apply_dns_settings,
                render_blocky_config, render_resolved_dropin,
            };
            let mut settings = engine.dns_state().settings;
            if let Some(m) = mode {
                let Some(parsed) = DnsMode::parse(&m) else {
                    eprintln!(
                        "\x1b[31m[ERR]\x1b[0m Invalid --mode '{m}' (valid: blocky, direct-dot, dhcp)."
                    );
                    return ExitCode::from(1);
                };
                settings.mode = parsed;
            }
            if let Some(p) = protocol {
                let Some(parsed) = DnsProtocol::parse(&p) else {
                    eprintln!(
                        "\x1b[31m[ERR]\x1b[0m Invalid --protocol '{p}' (valid: doh-dot, doh, dot)."
                    );
                    return ExitCode::from(1);
                };
                settings.protocol = parsed;
            }
            if let Some(pr) = provider {
                let Some(parsed) = DnsProvider::parse(&pr) else {
                    eprintln!(
                        "\x1b[31m[ERR]\x1b[0m Invalid --provider '{pr}' (valid: quad9-dns4eu, quad9, dns4eu, cloudflare-security, cloudflare, digitale-gesellschaft, adguard)."
                    );
                    return ExitCode::from(1);
                };
                settings.provider = parsed;
            }
            if let Some(f) = filter {
                let Some(parsed) = FilterLevel::parse(&f) else {
                    eprintln!(
                        "\x1b[31m[ERR]\x1b[0m Invalid --filter '{f}' (valid: off, security, light, normal, pro, pro-plus, ultimate)."
                    );
                    return ExitCode::from(1);
                };
                settings.filter_level = parsed;
            }
            if let Some(priv_logs) = privacy_logs {
                settings.log_privacy = priv_logs;
            }

            if dry_run {
                println!("{BOLD}--- Preview /etc/blocky/config.yml ---{RESET}");
                println!("{}", render_blocky_config(&settings, &engine.config));
                println!(
                    "{BOLD}--- Preview /etc/systemd/resolved.conf.d/10-blocky.conf ---{RESET}"
                );
                match render_resolved_dropin(&settings, &engine.config) {
                    Some(txt) => println!("{txt}"),
                    None => println!("{DIM}(removed — system DHCP DNS restored){RESET}"),
                }
                return ExitCode::SUCCESS;
            }

            let res = apply_dns_settings(&settings, &engine.config, false);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &res);
            if res.success {
                println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                ExitCode::from(1)
            }
        }
    }
}
