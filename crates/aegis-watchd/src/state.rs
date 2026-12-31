use aegis_core::model::Severity;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

static LAST_SAVED_JSON: Mutex<Option<String>> = Mutex::new(None);

#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct WatchState {
    pub(super) initialized: bool,
    pub(super) last_staged_ostree_commit: Option<String>,
    pub(super) last_flatpak_commits: BTreeMap<String, String>,
    pub(super) last_nvidia_mismatch: Option<String>,
    pub(super) last_blocky_image_id: Option<String>,
    pub(super) last_shield_statuses: BTreeMap<String, Severity>,
    #[serde(default)]
    pub(super) last_check_statuses: BTreeMap<String, Severity>,
    #[serde(default)]
    pub(super) notified_vault_suggestions: BTreeSet<String>,
    #[serde(default)]
    pub(super) notified_edr_alerts: BTreeSet<String>,
    /// Whether `notified_edr_alerts` also has the alerts that did not fit in a notice.
    #[serde(default)]
    pub(super) edr_seen_beyond_window: bool,
    /// When the last container update of this boot ended, in µs. 0 if there was none.
    #[serde(skip)]
    pub(super) podman_update_ended: u64,
    #[serde(default)]
    pub(super) tetragon_log: aegis_core::edr::EventLogStatus,
    #[serde(default)]
    pub(super) persistence_fingerprints: BTreeMap<String, String>,
    /// Which places the fingerprints are of.
    #[serde(default)]
    pub(super) persistence_version: u32,
}

fn state_path() -> Option<PathBuf> {
    Some(aegis_core::notices::state_directory()?.join("watchd-state.json"))
}

pub(super) fn load_state() -> WatchState {
    let Some(p) = state_path() else {
        return WatchState::default();
    };
    let Ok(txt) = fs::read_to_string(p) else {
        return WatchState::default();
    };
    let parsed: WatchState = serde_json::from_str(&txt).unwrap_or_default();
    if let Ok(mut guard) = LAST_SAVED_JSON.lock() {
        *guard = serde_json::to_string_pretty(&parsed).ok();
    }
    parsed
}

pub(super) fn save_state(state: &WatchState) {
    let Some(p) = state_path() else {
        return;
    };
    let Ok(txt) = serde_json::to_string_pretty(state) else {
        return;
    };
    if let Ok(guard) = LAST_SAVED_JSON.lock()
        && guard.as_deref() == Some(txt.as_str())
    {
        return;
    }
    if aegis_core::local_file::replace(&p, txt.as_bytes()).is_ok()
        && let Ok(mut guard) = LAST_SAVED_JSON.lock()
    {
        *guard = Some(txt);
    }
}
