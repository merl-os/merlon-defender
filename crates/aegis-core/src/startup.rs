//! What each application that opens by itself at login uses while it starts.
//!
//! Plasma starts every login entry as `app-<id>@autostart.service`, so its control group tells what
//! it uses, also through the processes that it launches. A Flatpak moves itself to a group of its
//! own, which is joined here to the entry that started it. systemd completes the ones that end too
//! soon to be seen. Other programs, such as the Task Manager, read the record.
mod curve;
mod monitor;
mod units;

pub use monitor::Monitor;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

/// Each application is followed for this long, in ms.
pub const WINDOW_MS: u64 = 60_000;

/// The last start of one application.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cost {
    /// Unix time.
    pub measured: i64,
    /// Processor time in its first minute.
    pub cpu_ms: u64,
    /// Read and written in its first minute. `None` if the system does not count it.
    pub disk_bytes: Option<u64>,
    /// Until it finished loading. `WINDOW_MS` if it was still busy at the end.
    pub ready_ms: u64,
}

/// By the name of the login entry, without `.desktop`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub version: u32,
    pub apps: BTreeMap<String, Cost>,
}

impl Default for Record {
    fn default() -> Self {
        Self {
            version: 1,
            apps: BTreeMap::new(),
        }
    }
}

impl Record {
    pub fn path() -> Option<PathBuf> {
        Some(crate::notices::state_directory()?.join("startup.json"))
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        Ok(serde_json::from_slice(&std::fs::read(path)?)?)
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        crate::local_file::replace(path, &serde_json::to_vec_pretty(self)?)
    }
}

/// Replaces what was known of the applications that have just started and keeps the rest.
pub fn record(path: &Path, measured: BTreeMap<String, Cost>) -> io::Result<()> {
    if measured.is_empty() {
        return Ok(());
    }
    let mut record = Record::load(path).unwrap_or_default();
    record.apps.extend(measured);
    record.save(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cost(cpu_ms: u64) -> Cost {
        Cost {
            measured: 1,
            cpu_ms,
            disk_bytes: None,
            ready_ms: 10,
        }
    }

    #[test]
    fn a_new_start_replaces_only_its_own_applications() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("aegis/startup.json");
        record(&path, BTreeMap::new()).unwrap();
        assert!(!path.exists());

        record(&path, [("a".into(), cost(1)), ("b".into(), cost(2))].into()).unwrap();
        record(&path, [("b".into(), cost(3))].into()).unwrap();
        let saved = Record::load(&path).unwrap();
        assert_eq!(saved.version, 1);
        assert_eq!((saved.apps["a"].cpu_ms, saved.apps["b"].cpu_ms), (1, 3));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);

        // A damaged file does not stop the next record.
        std::fs::write(&path, "{").unwrap();
        record(&path, [("c".into(), cost(4))].into()).unwrap();
        assert_eq!(Record::load(&path).unwrap().apps.len(), 1);
    }
}
