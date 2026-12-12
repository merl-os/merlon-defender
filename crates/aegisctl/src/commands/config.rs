use aegis_core::config::AegisConfig;
use aegis_core::env::RealEnv;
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
                eprintln!("No se pudo generar el informe: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        if report.applied.is_empty() {
            println!("Se usan los valores predeterminados.");
        }
        for path in &report.applied {
            println!("Aplicado: {}", path.display());
        }
        for issue in &report.diagnostics {
            eprintln!("{issue}");
        }
        if report.diagnostics.is_empty() {
            println!("Configuración válida.");
        }
    }
    if report.diagnostics.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
