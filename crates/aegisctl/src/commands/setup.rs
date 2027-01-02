//! The choices of the first use, from the terminal.
use aegis_core::AegisEngine;
use aegis_core::choices;
use aegis_core::env::RealEnv;
use aegis_core::history::{Origin, record_outcome};
use aegis_core::l10n::tr;
use aegis_core::setup::{self, Choices, Part};
use aegis_core::vpn_config::{VpnSource, WireGuardProfile, require_warp_terms};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Clone, Copy, clap::ValueEnum)]
enum DnsChoice {
    /// Encrypted, and blocks ads, trackers and malware in this computer
    Filtered,
    /// Encrypted and against malware, without filtering in this computer
    Encrypted,
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum FirewallChoice {
    /// Asks about each program that connects, and blocks what nobody answers
    On,
    /// Does not start with the computer either
    Off,
}

#[derive(clap::Args)]
pub(crate) struct SetupArgs {
    /// DNS to use. Without it, the DNS stays as it is
    #[arg(long, value_enum)]
    dns: Option<DnsChoice>,
    /// Register this computer in Cloudflare WARP and connect to it
    #[arg(long, conflicts_with = "vpn_file")]
    warp: bool,
    /// Accept the terms of Cloudflare: https://www.cloudflare.com/application/terms/
    #[arg(long, requires = "warp")]
    accept_warp_terms: bool,
    /// Connect to the VPN of a WireGuard file (.conf)
    #[arg(long)]
    vpn_file: Option<PathBuf>,
    /// Turn the firewall of the programs (OpenSnitch) on or off. Without it, it stays as it is
    #[arg(long, value_enum)]
    firewall: Option<FirewallChoice>,
    /// Install the rules of auditd
    #[arg(long)]
    audit: bool,
    /// Turn on Tetragon, which only detects
    #[arg(long)]
    tetragon: bool,
    /// These are all the choices of the first use: what is not here is not recommended again, and
    /// the assistant does not open by itself. If something fails, it does open, to finish it
    #[arg(long)]
    finish: bool,
    /// Use pkexec instead of sudo
    #[arg(long)]
    pkexec: bool,
    /// Output raw JSON
    #[arg(long)]
    json: bool,
    /// Emit one JSON line per protection as soon as it finishes
    #[arg(long)]
    stream: bool,
}

fn chosen(args: &SetupArgs) -> Result<Choices, String> {
    if args.warp {
        require_warp_terms(args.accept_warp_terms)?;
    }
    let vpn = if let Some(path) = &args.vpn_file {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        let read = WireGuardProfile::parse(&text)?;
        if read.had_commands() {
            eprintln!(
                "{}",
                tr(
                    "The file has commands, such as those of a kill switch. They are not used, because they would run as administrator."
                )
            );
        }
        Some((VpnSource::File, read.profile))
    } else {
        None
    };
    Ok(Choices {
        dns: args.dns.map(|choice| match choice {
            DnsChoice::Filtered => setup::filtered_dns(),
            DnsChoice::Encrypted => setup::encrypted_dns(),
        }),
        vpn,
        warp_terms_accepted: args.warp && args.accept_warp_terms,
        firewall: args.firewall.map(|choice| choice == FirewallChoice::On),
        audit: args.audit,
        sensor: args.tetragon,
    })
}

fn name(part: Part) -> &'static str {
    match part {
        Part::Dns => "DNS",
        Part::Vpn => "VPN",
        Part::Audit => "auditd",
        Part::Sensor => "Tetragon",
        Part::Firewall => "OpenSnitch",
    }
}

pub(super) fn setup(engine: &AegisEngine, args: &SetupArgs) -> ExitCode {
    let vpn = args.warp || args.vpn_file.is_some();
    let sensors = args.audit || args.tetragon;
    if args.dns.is_none() && !vpn && args.firewall.is_none() && !sensors && !args.finish {
        eprintln!("{}", tr("Choose at least one protection: see --help"));
        return ExitCode::from(2);
    }
    let results = chosen(args).and_then(|choices| {
        let left_out = choices.left_out();
        let retry = setup::Retry::from_choices(&choices);
        // The first boot helper can time out while waiting for the network.
        if args.finish
            && let Some(pending) = &retry
            && pending != &setup::Retry::default()
        {
            pending.save(&RealEnv).map_err(|error| error.to_string())?;
        }
        use std::io::Write;
        let stream = args.stream;
        setup::apply_with_progress(choices, &engine.config, args.pkexec, &mut |result| {
            if stream && let Ok(line) = serde_json::to_string(result) {
                println!("{line}");
                let _ = std::io::stdout().flush();
            }
        })
        .map(|results| (results, left_out, retry))
    });
    let (results, left_out, retry) = match results {
        Ok(done) => done,
        Err(error) => {
            eprintln!("\x1b[31m[ERR]\x1b[0m {error}");
            return ExitCode::from(1);
        }
    };
    for result in &results {
        record_outcome(Origin::Cli, &result.outcome());
    }
    let mut failed = results.iter().any(|result| result.error.is_some());
    if args.finish {
        choices::leave_out(&left_out, &engine.config, &RealEnv);
        let saved = if !failed {
            setup::mark_seen(&RealEnv)
        } else if let Some(pending) = retry {
            pending.remaining(&results).save(&RealEnv)
        } else {
            Ok(())
        };
        if let Err(error) = saved {
            eprintln!("\x1b[31m[ERR]\x1b[0m {error}");
            failed = true;
        }
    }
    if args.stream {
        // Each result was already emitted as a JSON line when it finished.
    } else if args.json {
        println!("{}", serde_json::to_string_pretty(&results).unwrap());
    } else {
        for result in &results {
            match &result.error {
                None => println!("\x1b[32m[OK]\x1b[0m {}", name(result.part)),
                Some(error) => eprintln!("\x1b[31m[ERR]\x1b[0m {}: {error}", name(result.part)),
            }
        }
    }
    ExitCode::from(u8::from(failed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::vpn_config::WARP_TERMS_URL;
    use clap::Parser;

    #[derive(clap::Parser)]
    struct Line {
        #[command(flatten)]
        args: SetupArgs,
    }

    #[test]
    fn the_help_shows_the_terms_that_are_accepted() {
        use clap::CommandFactory;
        let help = Line::command().render_long_help().to_string();
        assert!(help.contains(WARP_TERMS_URL));
    }

    #[test]
    fn only_one_vpn_can_be_chosen() {
        assert!(Line::try_parse_from(["x", "--warp", "--vpn-file", "a.conf"]).is_err());
        assert!(Line::try_parse_from(["x", "--accept-warp-terms"]).is_err());
        let line = Line::try_parse_from(["x", "--dns", "filtered", "--audit"]).unwrap();
        assert!(line.args.audit && !line.args.tetragon);
    }

    #[test]
    fn warp_requires_consent_and_is_not_registered_while_reading_choices() {
        let line = Line::try_parse_from(["x", "--finish", "--warp"]).unwrap();
        assert!(chosen(&line.args).unwrap_err().contains(WARP_TERMS_URL));
        let line =
            Line::try_parse_from(["x", "--finish", "--warp", "--accept-warp-terms"]).unwrap();
        let choices = chosen(&line.args).unwrap();
        assert!(choices.warp_terms_accepted && choices.vpn.is_none());
    }

    #[test]
    fn what_is_not_said_is_what_is_left_out() {
        use aegis_core::choices::Protection::{Audit, Dns, Firewall, Vpn};
        let left_out = |words: &[&str]| {
            let line = Line::try_parse_from([&["x", "--finish"], words].concat()).unwrap();
            let choices = chosen(&line.args).unwrap();
            choices.left_out()
        };
        assert_eq!(left_out(&[]), [Dns, Vpn, Firewall, Audit]);
        assert_eq!(
            left_out(&["--firewall", "off"]),
            [Dns, Vpn, Firewall, Audit]
        );
        let all = ["--dns", "filtered", "--firewall", "on", "--audit"];
        assert_eq!(left_out(&all), [Vpn]);
    }
}
