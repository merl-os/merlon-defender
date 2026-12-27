use aegis_core::config::AegisConfig;
use aegis_core::env::RealEnv;
use aegis_core::{l10n::tr, trf};
use clap::Subcommand;
use std::process::ExitCode;

#[derive(Subcommand)]
pub(crate) enum ConfigCommands {
    /// Validate the system and user TOML files without printing their values
    Check {
        /// Output paths and diagnostics as JSON
        #[arg(long)]
        json: bool,
    },
}

pub(super) fn run(action: ConfigCommands) -> ExitCode {
    let ConfigCommands::Check { json } = action;
    let report = AegisConfig::load_report(&RealEnv);
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(text) => println!("{text}"),
            Err(err) => {
                eprintln!(
                    "{}",
                    trf!("The report could not be generated: {error}", error = err)
                );
                return ExitCode::FAILURE;
            }
        }
    } else {
        if report.applied.is_empty() {
            println!("{}", tr("The default values are used."));
        }
        for path in &report.applied {
            println!("{}", trf!("Applied: {path}", path = path.display()));
        }
        for issue in &report.diagnostics {
            eprintln!("{issue}");
        }
        if report.diagnostics.is_empty() {
            println!("{}", tr("Valid configuration."));
        }
    }
    if report.diagnostics.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
