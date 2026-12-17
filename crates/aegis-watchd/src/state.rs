use aegis_core::model::Severity;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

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
    #[serde(default)]
    pub(super) tetragon_log: aegis_core::edr::EventLogStatus,
    #[serde(default)]
    pub(super) persistence_fingerprints: BTreeMap<String, String>,
}

fn state_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".local/state/aegis/watchd-state.json")
}

pub(super) fn load_state() -> WatchState {
    let p = state_path();
    fs::read_to_string(p)
        .ok()
        .and_then(|txt| serde_json::from_str(&txt).ok())
        .unwrap_or_default()
}

pub(super) fn save_state(state: &WatchState) {
    let p = state_path();
    if let Some(parent) = p.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(txt) = serde_json::to_string_pretty(state) {
        let tmp = p.with_extension("json.tmp");
        if fs::write(&tmp, txt).is_ok() {
            let _ = fs::rename(&tmp, &p);
        }
    }
}
