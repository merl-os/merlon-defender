use super::inventory::{complete, list_briefly};
use super::validation::validate_flatpak_id;
use super::{FlatpakAppVaultInfo, FlatpakVaultMode, VaultSuggestionPrefs};
use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use std::collections::BTreeSet;
use std::path::PathBuf;

fn suggestion_prefs_path_with_env(env: &dyn SystemEnv) -> PathBuf {
    env.home_dir().join(".config/aegis/vault-suggestions.json")
}

/// Loads the set of Flatpak App IDs for which the user chose "Don't remind me again".
pub fn load_dismissed_vault_suggestions() -> BTreeSet<String> {
    load_dismissed_vault_suggestions_with_env(&RealEnv)
}

pub fn load_dismissed_vault_suggestions_with_env(env: &dyn SystemEnv) -> BTreeSet<String> {
    let path = suggestion_prefs_path_with_env(env);
    env.read_file(&path)
        .ok()
        .and_then(|txt| serde_json::from_str::<VaultSuggestionPrefs>(&txt).ok())
        .map(|p| p.dismissed_apps)
        .unwrap_or_default()
}

fn save_dismissed_vault_suggestions_with_env(
    dismissed: &BTreeSet<String>,
    env: &dyn SystemEnv,
) -> Result<(), String> {
    let path = suggestion_prefs_path_with_env(env);
    let prefs = VaultSuggestionPrefs {
        dismissed_apps: dismissed.clone(),
    };
    let json = serde_json::to_string_pretty(&prefs).map_err(|e| e.to_string())?;
    env.write_file(&path, &format!("{json}\n"), 0o600)
        .map_err(|e| e.to_string())
}

/// Permanently suppresses vault encryption reminders for a specific Flatpak App ID.
pub fn dismiss_flatpak_suggestion(app_id: &str) -> ActionOutcome {
    dismiss_flatpak_suggestion_with_env(app_id, &RealEnv)
}

pub fn dismiss_flatpak_suggestion_with_env(app_id: &str, env: &dyn SystemEnv) -> ActionOutcome {
    let action_id = format!("vault-dismiss-{app_id}");
    if let Err(msg) = validate_flatpak_id(app_id) {
        return ActionOutcome {
            action_id,
            success: false,
            message: msg,
        };
    }

    let mut dismissed = load_dismissed_vault_suggestions_with_env(env);
    dismissed.insert(app_id.to_string());
    match save_dismissed_vault_suggestions_with_env(&dismissed, env) {
        Ok(()) => ActionOutcome {
            action_id,
            success: true,
            message: format!("Encryption reminders dismissed permanently for '{app_id}'."),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Failed saving dismissal preference: {e}"),
        },
    }
}

/// Re-enables vault encryption reminders for one Flatpak App ID, or all of them if `app_id` is `None`.
pub fn reset_flatpak_suggestion(app_id: Option<&str>) -> ActionOutcome {
    reset_flatpak_suggestion_with_env(app_id, &RealEnv)
}

pub fn reset_flatpak_suggestion_with_env(
    app_id: Option<&str>,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let mut dismissed = load_dismissed_vault_suggestions_with_env(env);
    let msg = match app_id {
        Some(id) => {
            if let Err(err) = validate_flatpak_id(id) {
                return ActionOutcome {
                    action_id: format!("vault-undismiss-{id}"),
                    success: false,
                    message: err,
                };
            }
            dismissed.remove(id);
            format!("Encryption reminders re-enabled for '{id}'.")
        }
        None => {
            dismissed.clear();
            "All dismissed encryption reminders have been reset.".into()
        }
    };
    match save_dismissed_vault_suggestions_with_env(&dismissed, env) {
        Ok(()) => ActionOutcome {
            action_id: "vault-undismiss".into(),
            success: true,
            message: msg,
        },
        Err(e) => ActionOutcome {
            action_id: "vault-undismiss".into(),
            success: false,
            message: format!("Failed updating dismissal preferences: {e}"),
        },
    }
}

/// Returns installed Flatpaks that are recommended to encrypt, currently unprotected,
/// and have NOT been dismissed by the user ("Don't remind me again"). The watchdog asks every
/// minute, so their sizes and whether they run stay empty until [`complete_suggestions`].
pub fn pending_vault_suggestions(cfg: &AegisConfig) -> Vec<FlatpakAppVaultInfo> {
    pending_vault_suggestions_with_env(cfg, &RealEnv)
}

pub fn pending_vault_suggestions_with_env(
    cfg: &AegisConfig,
    env: &dyn SystemEnv,
) -> Vec<FlatpakAppVaultInfo> {
    list_briefly(cfg, env)
        .into_iter()
        .filter(|app| {
            matches!(app.mode, FlatpakVaultMode::Unprotected)
                && app.recommended_to_encrypt
                && !app.suggestion_dismissed
        })
        .collect()
}

/// Fills in how much each of the suggested applications keeps, and whether it runs.
pub fn complete_suggestions(apps: &mut [FlatpakAppVaultInfo]) {
    complete(apps, &RealEnv);
}
