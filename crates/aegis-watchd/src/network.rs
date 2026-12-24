use aegis_core::app_network::{Observed, Sampler};
use aegis_core::config::AegisConfig;
use aegis_core::env::RealEnv;
use std::{thread, time::Duration};

/// Short enough to catch most connections. Each sample takes about 60 ms of CPU.
const SAMPLE: Duration = Duration::from_secs(5);
const SAMPLES_PER_SAVE: usize = 3;

/// Records which application opens each connection, for the page that shows them.
pub(super) fn watch(cfg: AegisConfig) {
    let Some(path) = Observed::path() else {
        return;
    };
    let mut observed = Observed::load(&path).unwrap_or_default();
    let mut sampler = Sampler::new(&cfg);
    let mut turn = 0usize;
    loop {
        let now = chrono::Utc::now().timestamp();
        if let Some(sample) = sampler.sample(&RealEnv, now) {
            observed.merge(sample, now);
            if turn.is_multiple_of(SAMPLES_PER_SAVE)
                && let Err(e) = observed.save(&path)
            {
                eprintln!("aegis-watchd: {}: {e}", path.display());
            }
        }
        turn = turn.wrapping_add(1);
        thread::sleep(SAMPLE);
    }
}
