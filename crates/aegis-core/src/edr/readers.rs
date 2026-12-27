//! Browser processes that the sensor has identified.
//!
//! Tetragon keeps the last processes in a cache of a limited size. A burst of new ones, such as a
//! compilation, pushes out those that have run for long, and from then on their events only have the
//! number of the process and when it started its program. What an earlier event said about that same
//! process is remembered here, so that a browser that reads its own profile is not a stranger.
use crate::env::SystemEnv;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;

/// The sensor works out the time of the start again for each event that has lost its process.
const SAME_START_MS: i64 = 1000;
/// Only a few processes of a browser open these files.
const MAX_KNOWN: usize = 64;

/// A process between its start of a program and the next: running another one changes the time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Run {
    pid: u32,
    start_ms: i64,
}

impl Run {
    /// Of the `process` of an event.
    pub fn of(process: &Value) -> Option<Self> {
        let start = process.get("start_time")?.as_str()?;
        Some(Self {
            pid: process.get("pid")?.as_u64()?.try_into().ok()?,
            start_ms: chrono::DateTime::parse_from_rfc3339(start)
                .ok()?
                .timestamp_millis(),
        })
    }

    pub fn is(&self, other: &Self) -> bool {
        self.pid == other.pid && self.start_ms.abs_diff(other.start_ms) < SAME_START_MS as u64
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Reader {
    #[serde(flatten)]
    run: Run,
    pub exe: String,
    pub uid: u64,
}

/// The last ones, the newest at the end.
#[derive(Default)]
pub(super) struct KnownReaders {
    list: Vec<Reader>,
    changed: bool,
}

fn file(env: &dyn SystemEnv) -> Option<PathBuf> {
    let folder = if env.is_live_desktop() {
        crate::notices::state_directory()?
    } else {
        env.home_dir().join(".local/state/aegis")
    };
    Some(folder.join("edr-readers.json"))
}

impl KnownReaders {
    pub fn load(env: &dyn SystemEnv) -> Self {
        let list = file(env)
            .and_then(|path| env.read_file(&path).ok())
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        Self {
            list,
            changed: false,
        }
    }

    /// If it cannot be saved, the alerts of a forgotten process come back: nothing is hidden.
    pub fn save(&self, env: &dyn SystemEnv) {
        if self.changed
            && let Some(path) = file(env)
            && let Ok(bytes) = serde_json::to_vec(&self.list)
        {
            let _ = crate::local_file::replace(&env.resolve_path(&path), &bytes);
        }
    }

    pub fn learn(&mut self, run: Run, exe: &str, uid: u64) {
        if self
            .find(&run)
            .is_some_and(|reader| reader.exe == exe && reader.uid == uid)
        {
            return;
        }
        self.list.retain(|reader| !reader.run.is(&run));
        self.list.push(Reader {
            run,
            exe: exe.to_owned(),
            uid,
        });
        self.list.sort_by_key(|reader| reader.run.start_ms);
        let extra = self.list.len().saturating_sub(MAX_KNOWN);
        self.list.drain(..extra);
        self.changed = true;
    }

    pub fn find(&self, run: &Run) -> Option<&Reader> {
        self.list.iter().find(|reader| reader.run.is(run))
    }
}
