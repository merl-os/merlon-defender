use std::process::ExitCode;

pub(super) fn show(limit: usize, json: bool) -> ExitCode {
    let entries = match aegis_core::history::recent(limit) {
        Ok(entries) => entries,
        Err(err) => {
            eprintln!("No se pudo leer el historial: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&entries).unwrap());
    } else if entries.is_empty() {
        println!("Sin operaciones recientes.");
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
