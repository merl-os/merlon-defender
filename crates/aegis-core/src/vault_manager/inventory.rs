use super::filesystem::dir_size_bounded;
use super::launchers::is_launcher_wrapped_with_env;
use super::plasma::{is_path_mounted_with_env, parse_plasmavaultrc};
use super::suggestions::load_dismissed_vault_suggestions_with_env;
use super::validation::validate_flatpak_id;
use super::{FlatpakAppVaultInfo, FlatpakVaultMode, MigrationStatus};
use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::wallet;
use std::collections::HashSet;
use std::path::Path;

/// Discovers all installed Flatpak applications and inspects their Universal Flatpak Vaulting state.
pub fn list_flatpak_apps() -> Vec<FlatpakAppVaultInfo> {
    let cfg = AegisConfig::load();
    list_flatpak_apps_for_config_with_env(&cfg, &RealEnv)
}

pub fn list_flatpak_apps_with_env(env: &dyn SystemEnv) -> Vec<FlatpakAppVaultInfo> {
    let cfg = AegisConfig::load_with_env(env);
    list_flatpak_apps_for_config_with_env(&cfg, env)
}

pub fn list_flatpak_apps_for_config(cfg: &AegisConfig) -> Vec<FlatpakAppVaultInfo> {
    list_flatpak_apps_for_config_with_env(cfg, &RealEnv)
}

pub fn list_flatpak_apps_for_config_with_env(
    cfg: &AegisConfig,
    env: &dyn SystemEnv,
) -> Vec<FlatpakAppVaultInfo> {
    let Ok(out) = env.run_cmd(
        "flatpak",
        &[
            "list",
            "--app",
            "--columns=application,name,version,installation",
        ],
    ) else {
        return Vec::new();
    };
    if !out.success {
        return Vec::new();
    }

    let home = env.home_dir();
    let rc_content = env
        .read_file(&home.join(".config/plasmavaultrc"))
        .unwrap_or_default();
    let vault_records = parse_plasmavaultrc(&rc_content);
    let running_apps = super::runtime::RunningApps::query(env);
    let recommended_set: HashSet<&str> = cfg
        .recommended_vault_flatpaks
        .iter()
        .map(|s| s.as_str())
        .collect();
    let dismissed_set = load_dismissed_vault_suggestions_with_env(env);

    let mut apps = Vec::new();

    for raw in out.stdout.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = if line.contains('\t') {
            line.split('\t').map(|s| s.trim()).collect()
        } else {
            line.split_whitespace().collect()
        };
        let Some(app_id) = cols.first().copied() else {
            continue;
        };
        if validate_flatpak_id(app_id).is_err() {
            continue;
        }

        let name = cols
            .get(1)
            .copied()
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| app_id.rsplit('.').next().unwrap_or(app_id).to_string());
        let version = cols.get(2).copied().unwrap_or("").to_string();
        let installation = cols.get(3).copied().unwrap_or("system").to_string();

        let mount_dir = home.join(".var/app").join(app_id);
        let mount_dir_str = mount_dir.to_string_lossy().to_string();
        let default_enc = home
            .join(".local/share/plasma-vault")
            .join(format!("flatpak-{app_id}.enc"));

        let direct_rec = vault_records
            .iter()
            .find(|r| r.mount_point == mount_dir_str || r.device == default_enc.to_string_lossy());

        let managed_by_wallet = wallet::is_vault_in_wallet_with_env(app_id, env);
        let vault_exists = env.path_exists(&default_enc.join("gocryptfs.conf"));
        let migration = match super::journal::status(env, app_id) {
            // Without a key or a registration, nobody can open this vault.
            MigrationStatus::None if vault_exists && direct_rec.is_none() && !managed_by_wallet => {
                MigrationStatus::Interrupted
            }
            status => status,
        };

        let (mode, vault_device, vault_name, vault_open, data_size_bytes) =
            if let Some(rec) = direct_rec {
                let open = is_path_mounted_with_env(&mount_dir, env);
                let size_path = if open
                    && (!env.is_live_desktop()
                        || super::access::mode(app_id) == Ok(super::access::Mode::Monitor))
                {
                    env.resolve_path(&mount_dir)
                } else {
                    env.resolve_path(Path::new(&rec.device))
                };
                (
                    FlatpakVaultMode::DirectVault,
                    Some(rec.device.clone()),
                    Some(rec.name.clone()),
                    open,
                    dir_size_bounded(&size_path, 4000),
                )
            } else if vault_exists && migration == MigrationStatus::None {
                let open = is_path_mounted_with_env(&mount_dir, env);
                let size_path = if open
                    && (!env.is_live_desktop()
                        || super::access::mode(app_id) == Ok(super::access::Mode::Monitor))
                {
                    env.resolve_path(&mount_dir)
                } else {
                    env.resolve_path(&default_enc)
                };
                (
                    FlatpakVaultMode::DirectVault,
                    Some(default_enc.to_string_lossy().to_string()),
                    Some(format!("Flatpak: {name}")),
                    open,
                    dir_size_bounded(&size_path, 4000),
                )
            } else {
                let size_path = env.resolve_path(&mount_dir);
                (
                    FlatpakVaultMode::Unprotected,
                    None,
                    None,
                    false,
                    dir_size_bounded(&size_path, 4000),
                )
            };

        let launcher_wrapped = is_launcher_wrapped_with_env(app_id, env);
        let running = running_apps
            .as_ref()
            .is_ok_and(|apps| apps.contains(app_id));
        let recommended_to_encrypt = recommended_set.contains(app_id);
        let suggestion_dismissed = dismissed_set.contains(app_id);

        apps.push(FlatpakAppVaultInfo {
            mount_occupied: managed_by_wallet
                && !vault_open
                && vault_device.is_some()
                && super::mount_artifacts::has_unexpected_files(
                    app_id,
                    &env.resolve_path(&mount_dir),
                    cfg,
                ),
            app_id: app_id.to_string(),
            name,
            version,
            installation,
            mode,
            vault_device,
            vault_name,
            mount_point: mount_dir_str,
            vault_open,
            launcher_wrapped,
            data_size_bytes,
            running,
            recommended_to_encrypt,
            suggestion_dismissed,
            managed_by_wallet,
            migration,
        });
    }

    // Sort: DirectVault first, then Recommended Unprotected, then other Unprotected
    apps.sort_by(|a, b| {
        let rank = |app: &FlatpakAppVaultInfo| match app.mode {
            FlatpakVaultMode::DirectVault => 0u8,
            FlatpakVaultMode::Unprotected
                if app.recommended_to_encrypt && !app.suggestion_dismissed =>
            {
                1u8
            }
            FlatpakVaultMode::Unprotected => 2u8,
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    apps
}
