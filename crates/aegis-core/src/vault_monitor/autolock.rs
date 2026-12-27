use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::{l10n::tr, trf};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultAutolockConfig {
    #[serde(default = "default_true")]
    pub autolock_enabled: bool,
    #[serde(default = "default_idle_secs")]
    pub idle_seconds: u64,
    #[serde(default = "default_grace_secs")]
    pub grace_seconds: u64,
    #[serde(default = "default_poll_secs")]
    pub poll_seconds: u64,
    #[serde(default = "default_true")]
    pub notify: bool,
    /// Explicitly selected wallet IDs. Never infer consent from existing mounts.
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub open_on_unlock: std::collections::BTreeSet<String>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub manual: std::collections::BTreeSet<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OpenMode {
    OnDemand,
    Session,
    Manual,
}

impl VaultAutolockConfig {
    pub fn mode(&self, id: &str) -> OpenMode {
        if self.manual.contains(id) {
            OpenMode::Manual
        } else if self.open_on_unlock.contains(id) {
            OpenMode::Session
        } else {
            OpenMode::OnDemand
        }
    }
    pub fn set_mode(&mut self, id: &str, mode: OpenMode) {
        self.manual.remove(id);
        self.open_on_unlock.remove(id);
        match mode {
            OpenMode::Manual => {
                self.manual.insert(id.into());
            }
            OpenMode::Session => {
                self.open_on_unlock.insert(id.into());
            }
            OpenMode::OnDemand => {}
        }
    }
}

#[test]
fn legacy_modes_and_manual_precedence() {
    use OpenMode::*;
    let mut cfg: VaultAutolockConfig = serde_json::from_str(r#"{"open_on_unlock":["a"]}"#).unwrap();
    assert_eq!(cfg.mode("a"), Session);
    assert_eq!(cfg.mode("b"), OnDemand);
    cfg.manual.insert("a".into());
    assert_eq!(cfg.mode("a"), Manual);
    for mode in [Session, Manual, OnDemand] {
        cfg.set_mode("a", mode);
        assert_eq!(cfg.mode("a"), mode);
        assert!(cfg.manual.is_disjoint(&cfg.open_on_unlock));
    }
}

fn default_true() -> bool {
    true
}
fn default_idle_secs() -> u64 {
    10
}
fn default_grace_secs() -> u64 {
    25
}
fn default_poll_secs() -> u64 {
    3
}

impl Default for VaultAutolockConfig {
    fn default() -> Self {
        Self {
            autolock_enabled: true,
            idle_seconds: 10,
            grace_seconds: 25,
            poll_seconds: 3,
            notify: true,
            open_on_unlock: Default::default(),
            manual: Default::default(),
        }
    }
}

pub fn autolock_config_path_with_env(env: &dyn SystemEnv) -> PathBuf {
    env.home_dir().join(".config/vault-autolock.json")
}

pub fn load_autolock_config() -> VaultAutolockConfig {
    load_autolock_config_with_env(&RealEnv)
}

pub fn load_autolock_config_with_env(env: &dyn SystemEnv) -> VaultAutolockConfig {
    let p = autolock_config_path_with_env(env);
    env.read_file(&p)
        .ok()
        .and_then(|s| serde_json::from_str::<VaultAutolockConfig>(&s).ok())
        .unwrap_or_default()
}

pub fn save_autolock_config(cfg: &VaultAutolockConfig) -> Result<()> {
    save_autolock_config_with_env(cfg, &RealEnv)
}

pub fn save_autolock_config_with_env(cfg: &VaultAutolockConfig, env: &dyn SystemEnv) -> Result<()> {
    let p = autolock_config_path_with_env(env);
    let content = format!("{}\n", serde_json::to_string_pretty(cfg)?);
    env.write_file(&p, &content, 0o600)?;
    Ok(())
}

pub fn toggle_autolock() -> ActionOutcome {
    toggle_autolock_with_env(&RealEnv)
}

pub fn toggle_autolock_with_env(env: &dyn SystemEnv) -> ActionOutcome {
    let mut cfg = load_autolock_config_with_env(env);
    cfg.autolock_enabled = !cfg.autolock_enabled;
    match save_autolock_config_with_env(&cfg, env) {
        Ok(()) => ActionOutcome {
            action_id: "vault-toggle-autolock".into(),
            success: true,
            message: if cfg.autolock_enabled {
                tr("Automatic closing of vaults turned ON.").into()
            } else {
                tr("Automatic closing of vaults PAUSED.").into()
            },
        },
        Err(e) => ActionOutcome {
            action_id: "vault-toggle-autolock".into(),
            success: false,
            message: trf!(
                "The configuration of automatic closing could not be saved: {error}",
                error = e
            ),
        },
    }
}
