use aegis_core::{l10n::tr, trf};
use std::process::ExitCode;

pub(super) fn show(limit: usize, json: bool) -> ExitCode {
    let entries = match aegis_core::history::recent(limit) {
        Ok(entries) => entries,
        Err(err) => {
            eprintln!(
                "{}",
                trf!("The history could not be read: {error}", error = err)
            );
            return ExitCode::FAILURE;
        }
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&entries).unwrap());
    } else if entries.is_empty() {
        println!("{}", tr("No recent operations."));
    } else {
        for entry in entries {
            let status = if entry.success { "OK" } else { "ERROR" };
            println!(
                "{}  {:?}  {status}  {}",
                entry.timestamp.to_rfc3339(),
                entry.origin,
                entry.operation.label()
            );
        }
    }
    ExitCode::SUCCESS
}
