pub mod access;
mod closing;
mod creation;
mod decrypt;
mod encrypt;
mod filesystem;
mod inventory;
mod journal;
mod launchers;
mod migration;
pub mod mount_artifacts;
mod plasma;
pub mod private;
pub mod recovery;
mod registration;
pub(crate) mod runtime;
pub mod session;
mod suggestions;
mod validation;

pub use closing::{
    close_after_app_exit, close_vault_by_device, close_vault_by_device_with_env,
    close_vault_by_name_or_app,
};
pub use creation::{create_custom_vault_interactive, create_vault};
pub use decrypt::{decrypt_flatpak_app, decrypt_flatpak_app_with_env};
pub use encrypt::{encrypt_flatpak_app, encrypt_flatpak_app_with_env};
pub use inventory::{
    list_flatpak_apps, list_flatpak_apps_for_config, list_flatpak_apps_for_config_with_env,
    list_flatpak_apps_with_env,
};
pub use launchers::{protect_autostart, protect_autostart_with_env};
pub(crate) use plasma::{expand_tilde_path, is_path_mounted_with_env};
pub use plasma::{
    is_vault_mounted, open_vault_by_device, open_vault_by_device_with_env,
    open_vault_by_name_or_app, open_vault_by_name_or_app_with_env, parse_plasmavaultrc,
    resolve_vault_device_with_env, vault_exists,
};
pub use suggestions::{
    complete_suggestions, dismiss_flatpak_suggestion, dismiss_flatpak_suggestion_with_env,
    load_dismissed_vault_suggestions, load_dismissed_vault_suggestions_with_env,
    pending_vault_suggestions, pending_vault_suggestions_with_env, reset_flatpak_suggestion,
    reset_flatpak_suggestion_with_env,
};
pub use validation::validate_flatpak_id;

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::PathBuf;

/// Protection state of an installed Flatpak application under Universal Flatpak Vaulting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FlatpakVaultMode {
    /// Plain unencrypted `~/.var/app/<app_id>`.
    Unprotected,
    /// Encrypted `gocryptfs` vault mounted directly onto `~/.var/app/<app_id>` (zero symlinks).
    DirectVault,
}

/// Whether the encryption of an application is under way or was cut short.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationStatus {
    #[default]
    None,
    Running,
    /// Unencrypted data remains. Encrypting the application again finishes the work.
    Interrupted,
}

/// Complete live vaulting status for any installed Flatpak application.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlatpakAppVaultInfo {
    pub app_id: String,
    pub name: String,
    pub version: String,
    pub installation: String,
    pub mode: FlatpakVaultMode,
    pub vault_device: Option<String>,
    pub vault_name: Option<String>,
    pub mount_point: String,
    pub vault_open: bool,
    #[serde(default)]
    pub mount_occupied: bool,
    pub launcher_wrapped: bool,
    pub data_size_bytes: u64,
    pub running: bool,
    /// True if this Flatpak ID is in `AegisConfig::recommended_vault_flatpaks`.
    #[serde(default)]
    pub recommended_to_encrypt: bool,
    /// True if the user explicitly chose "Don't remind me again" for this Flatpak.
    #[serde(default)]
    pub suggestion_dismissed: bool,
    /// True if this vault's unique 256-bit key is stored in the Aegis `oo7` Master Wallet.
    #[serde(default)]
    pub managed_by_wallet: bool,
    #[serde(default)]
    pub migration: MigrationStatus,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct VaultSuggestionPrefs {
    dismissed_apps: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct PlasmaVaultRecord {
    pub device: String,
    pub name: String,
    pub mount_point: String,
    pub backend: String,
}

#[derive(Debug, Clone)]
struct VaultSymlinkRef {
    /// Path relative to `~/.var/app/<app_id>` (e.g. `.mozilla/firefox` or `.local/share/Steam`).
    rel_path: PathBuf,
    /// Absolute target inside `~/Vaults/<vault_name>/...`.
    target: PathBuf,
    /// Vault name extracted from `~/Vaults/<vault_name>/...`.
    vault_name: String,
}

fn home_dir() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()))
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}
