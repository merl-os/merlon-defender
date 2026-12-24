use aegis_core::config::AegisConfig;
use aegis_core::env::RealEnv;
use aegis_core::startup::{Monitor, Record, record};

/// Measures what the login applications use while they start. It sleeps the rest of the time.
pub(super) fn watch(cfg: AegisConfig) {
    let Some(path) = Record::path() else {
        return;
    };
    let mut monitor = Monitor::new(&cfg, &RealEnv);
    loop {
        monitor.wait();
        if let Err(e) = record(&path, monitor.measure()) {
            eprintln!("aegis-watchd: {}: {e}", path.display());
        }
    }
}
