use super::creation::prompt_password_with_env;
use super::filesystem::{
    dir_is_non_empty, find_external_vault_symlinks, rewrite_internal_vault_symlinks,
    strip_vault_entries_from_flatpak_override, unmount_fuse_path_with_env,
};
use super::inventory::list_flatpak_apps_with_env;
use super::launchers::configure_launch;
use super::plasma::is_path_mounted_with_env;
use super::registration::{notify_kde_vault_daemon, register_in_plasmavaultrc_with_env};
use super::validation::validate_flatpak_id;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::wallet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use zeroize::Zeroizing;

/// Universal Flatpak Vaulting: creates a dedicated `gocryptfs` vault mounted directly on
/// `~/.var/app/<app_id>`, safely migrates existing app data (automatically dereferencing
/// any external `~/Vaults/...` symlinks directly into encrypted storage and cleaning obsolete
/// Flatpak overrides), registers the vault in KDE Plasma Vaults, and configures launch integration.
pub fn encrypt_flatpak_app(app_id: &str, password_override: Option<String>) -> ActionOutcome {
    encrypt_flatpak_app_with_env(app_id, password_override, &RealEnv)
}

pub fn encrypt_flatpak_app_with_env(
    app_id: &str,
    password_override: Option<String>,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let action_id = format!("vault-encrypt-{app_id}");

    if let Err(msg) = validate_flatpak_id(app_id) {
        return ActionOutcome {
            action_id,
            success: false,
            message: msg,
        };
    }

    // 1. Verify Flatpak app is installed
    let installed = env
        .run_cmd("flatpak", &["info", app_id])
        .map(|o| o.success)
        .unwrap_or(false);
    if !installed {
        return ActionOutcome {
            action_id,
            success: false,
            message: format!("Flatpak app '{app_id}' is not installed."),
        };
    }

    let friendly_name = list_flatpak_apps_with_env(env)
        .into_iter()
        .find(|a| a.app_id == app_id)
        .map(|a| a.name)
        .unwrap_or_else(|| app_id.rsplit('.').next().unwrap_or(app_id).to_string());

    // 2. Refuse if the Flatpak is currently running
    if let Err(message) = super::runtime::require_stopped(env, app_id, || {
        format!("Close {friendly_name} ({app_id}) before encrypting its Flatpak vault.")
    }) {
        return ActionOutcome {
            action_id,
            success: false,
            message,
        };
    }

    let home = env.home_dir();
    let app_dir = home.join(".var/app").join(app_id);
    let real_app_dir = env.resolve_path(&app_dir);
    let vaults_root = home.join("Vaults");
    let enc_dir = home
        .join(".local/share/plasma-vault")
        .join(format!("flatpak-{app_id}.enc"));
    let real_enc_dir = env.resolve_path(&enc_dir);
    let vault_display_name = format!("Flatpak: {friendly_name}");

    let _device_lock = if env.is_live_desktop() {
        match super::session::lock_device(&enc_dir) {
            Ok(guard) => Some(guard),
            Err(message) => {
                return ActionOutcome {
                    action_id,
                    success: false,
                    message,
                };
            }
        }
    } else {
        None
    };

    // 3. Idempotent path: direct vault already initialized -> ensure registration + launcher wrap
    if env.path_exists(&enc_dir.join("gocryptfs.conf")) {
        if let Err(e) =
            register_in_plasmavaultrc_with_env(env, &vault_display_name, &enc_dir, &app_dir)
        {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Vault exists, but failed updating plasmavaultrc: {e}"),
            };
        }
        notify_kde_vault_daemon(env);
        let wrapped = configure_launch(app_id, &enc_dir, &app_dir, env);
        return ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "{friendly_name} ({app_id}) is already encrypted in '{vault_display_name}'. {}",
                wrapped
            ),
        };
    }

    // 4. Detect any external ~/Vaults/<Name>/... symlinks to migrate seamlessly
    let external_vault_links = if real_app_dir.is_dir() {
        find_external_vault_symlinks(&real_app_dir, &env.resolve_path(&vaults_root))
    } else {
        Vec::new()
    };

    for link in &external_vault_links {
        let src_vault_mp = vaults_root.join(&link.vault_name);
        if !is_path_mounted_with_env(&src_vault_mp, env) {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!(
                    "Unlock vault '{}' first so Aegis can migrate {}'s existing data directly into its encrypted Flatpak vault.",
                    link.vault_name, friendly_name
                ),
            };
        }
        let real_target = env.resolve_path(&link.target);
        if !real_target.exists() {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!(
                    "Symlink target {} does not exist (is vault '{}' mounted properly?).",
                    link.target.display(),
                    link.vault_name
                ),
            };
        }
    }

    if !env.command_exists("gocryptfs") {
        return ActionOutcome {
            action_id,
            success: false,
            message: "gocryptfs is not installed. Install `gocryptfs` first.".into(),
        };
    }

    // 5. Obtain Aegis Master Password (oo7) and generate a unique 256-bit key for this app's vault
    let wallet_exists = wallet::wallet_exists_with_env(env);
    let master_password = match password_override {
        Some(p) if !p.is_empty() => p,
        _ => {
            let title = if wallet_exists {
                format!("Unlock Aegis Master Wallet — Encrypt {friendly_name}")
            } else {
                "Create Aegis Master Wallet (oo7)".into()
            };
            let prompt = if wallet_exists {
                format!(
                    "Enter your Aegis Master Password (oo7) to encrypt '{friendly_name}' ({app_id}) with a unique 256-bit key:"
                )
            } else {
                format!(
                    "Choose ONE strong Master Password for your Aegis oo7 Wallet.\nEvery encrypted Flatpak (starting with '{friendly_name}') will get its own unique 256-bit key:"
                )
            };
            match prompt_password_with_env(&title, &prompt, !wallet_exists, env) {
                Ok(p) => p,
                Err(e) => {
                    return ActionOutcome {
                        action_id,
                        success: false,
                        message: e,
                    };
                }
            }
        }
    };

    // Verify Master Password BEFORE touching any app files
    if wallet_exists && let Err(e) = wallet::verify_master_password_with_env(&master_password, env)
    {
        return ActionOutcome {
            action_id,
            success: false,
            message: format!("{e}"),
        };
    }

    let password = match wallet::generate_vault_key() {
        Ok(k) => k,
        Err(e) => {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed generating 256-bit vault key: {e}"),
            };
        }
    };

    // 6. Initialize encrypted backing directory (`0700`)
    if let Err(e) = fs::create_dir_all(&real_enc_dir)
        .and_then(|_| fs::set_permissions(&real_enc_dir, fs::Permissions::from_mode(0o700)))
    {
        return ActionOutcome {
            action_id,
            success: false,
            message: format!("Failed creating {}: {e}", enc_dir.display()),
        };
    }

    let init_stdin = format!("{password}\n{password}\n");
    let init_out = env.run_cmd_with_stdin(
        "gocryptfs",
        &["-init", "-q", &enc_dir.to_string_lossy()],
        &init_stdin,
    );
    match init_out {
        Ok(o) if o.success => {}
        Ok(o) => {
            let _ = fs::remove_dir_all(&real_enc_dir);
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("gocryptfs -init failed: {}", o.stderr.trim()),
            };
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&real_enc_dir);
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed to run gocryptfs -init: {e}"),
            };
        }
    }

    // 7. Special Steam optimization: if Steam has a local `steamapps/common` game library inside
    //    `~/.var/app/com.valvesoftware.Steam` (and no external SteamLibrary override already configured),
    //    keep large games outside FUSE at `~/SteamLibrary` for native NVMe speed.
    let mut steam_note = String::new();
    if app_id == "com.valvesoftware.Steam" {
        let existing_override = env
            .read_file(&home.join(".local/share/flatpak/overrides/com.valvesoftware.Steam"))
            .unwrap_or_default();
        let has_external_lib = existing_override.contains("SteamLibrary");
        if !has_external_lib {
            let games_dir = home.join("SteamLibrary");
            let real_games_dir = env.resolve_path(&games_dir);
            let steamapps_path = real_app_dir.join("data/Steam/steamapps");
            let has_local_games = steamapps_path.is_dir()
                && !steamapps_path.is_symlink()
                && dir_is_non_empty(&steamapps_path.join("common"));
            if has_local_games {
                let _ = fs::create_dir_all(&real_games_dir);
                let cp = env.run_cmd(
                    "cp",
                    &[
                        "-a",
                        &format!("{}/.", steamapps_path.to_string_lossy()),
                        &real_games_dir.to_string_lossy(),
                    ],
                );
                if cp.map(|o| o.success).unwrap_or(false) {
                    let old_steamapps = real_app_dir.join(format!(
                        "data/Steam/steamapps.aegis-old-{}",
                        std::process::id()
                    ));
                    if fs::rename(&steamapps_path, &old_steamapps).is_ok() {
                        if std::os::unix::fs::symlink(&games_dir, &steamapps_path).is_ok() {
                            let _ = fs::remove_dir_all(&old_steamapps);
                        } else {
                            let _ = fs::rename(&old_steamapps, &steamapps_path);
                        }
                    }
                }
                let fs_arg = format!("--filesystem={}", games_dir.display());
                let _ = env.run_cmd("flatpak", &["override", "--user", &fs_arg, app_id]);
                steam_note = " (~/SteamLibrary kept outside FUSE for native game speed)".into();
            }
        }
    }

    // 8. Safe migration into the encrypted vault using a private staging mount
    let pid = std::process::id();
    let staging_dir = home
        .join(".local/share/plasma-vault")
        .join(format!(".staging-{app_id}-{pid}"));
    let real_staging_dir = env.resolve_path(&staging_dir);

    let has_existing_data = real_app_dir.is_dir() && dir_is_non_empty(&real_app_dir);

    if has_existing_data {
        if let Err(e) = fs::create_dir_all(&real_staging_dir)
            .and_then(|_| fs::set_permissions(&real_staging_dir, fs::Permissions::from_mode(0o700)))
        {
            let _ = fs::remove_dir_all(&real_enc_dir);
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed creating staging dir: {e}"),
            };
        }

        let mount_stdin = Zeroizing::new(format!("{password}\n"));
        let mnt = env.run_cmd_with_stdin(
            "gocryptfs",
            &[
                "-q",
                &enc_dir.to_string_lossy(),
                &staging_dir.to_string_lossy(),
            ],
            mount_stdin.as_str(),
        );
        if !mnt.as_ref().map(|o| o.success).unwrap_or(false) {
            let err = match mnt {
                Ok(o) => o.stderr.trim().to_string(),
                Err(e) => e.to_string(),
            };
            let _ = fs::remove_dir_all(&real_staging_dir);
            let _ = fs::remove_dir_all(&real_enc_dir);
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed mounting new vault for migration: {err}"),
            };
        }

        let cp = env.run_cmd(
            "cp",
            &[
                "-a",
                &format!("{}/.", app_dir.to_string_lossy()),
                &staging_dir.to_string_lossy(),
            ],
        );

        // Materialize any external ~/Vaults/<V>/... symlinks directly inside the encrypted staging mount
        let mut deref_err: Option<String> = None;
        if cp.as_ref().map(|o| o.success).unwrap_or(false) && !external_vault_links.is_empty() {
            for link in &external_vault_links {
                let dst_logical = staging_dir.join(&link.rel_path);
                let dst_real = real_staging_dir.join(&link.rel_path);
                let src_real = env.resolve_path(&link.target);

                // Remove the copied symlink in staging before replacing with actual data
                let _ = fs::remove_file(&dst_real);

                if src_real.is_dir() {
                    if let Err(e) = fs::create_dir_all(&dst_real) {
                        deref_err = Some(format!("mkdir {}: {e}", dst_logical.display()));
                        break;
                    }
                    if dir_is_non_empty(&src_real) {
                        let res = env.run_cmd(
                            "cp",
                            &[
                                "-a",
                                &format!("{}/.", link.target.to_string_lossy()),
                                &dst_logical.to_string_lossy(),
                            ],
                        );
                        if !res.as_ref().map(|o| o.success).unwrap_or(false) {
                            deref_err = Some(match res {
                                Ok(o) => {
                                    format!("cp {}: {}", link.target.display(), o.stderr.trim())
                                }
                                Err(e) => format!("cp {}: {e}", link.target.display()),
                            });
                            break;
                        }
                    }
                } else {
                    let res = env.run_cmd(
                        "cp",
                        &[
                            "-a",
                            &link.target.to_string_lossy(),
                            &dst_logical.to_string_lossy(),
                        ],
                    );
                    if !res.as_ref().map(|o| o.success).unwrap_or(false) {
                        deref_err = Some(match res {
                            Ok(o) => format!("cp {}: {}", link.target.display(), o.stderr.trim()),
                            Err(e) => format!("cp {}: {e}", link.target.display()),
                        });
                        break;
                    }
                }
            }

            if deref_err.is_none() {
                rewrite_internal_vault_symlinks(&real_staging_dir, &external_vault_links);
            }
        }

        let unmounted = unmount_fuse_path_with_env(&staging_dir, env);
        let staging_still_mounted = !unmounted || is_path_mounted_with_env(&staging_dir, env);
        if !staging_still_mounted {
            let _ = fs::remove_dir(&real_staging_dir);
        }

        if !cp.as_ref().map(|o| o.success).unwrap_or(false)
            || deref_err.is_some()
            || staging_still_mounted
        {
            let err = if let Some(de) = deref_err {
                de
            } else {
                match cp {
                    Ok(o) if !o.success => format!("cp failed: {}", o.stderr.trim()),
                    Err(e) => format!("cp error: {e}"),
                    _ => "failed to cleanly unmount staging vault".into(),
                }
            };
            if !staging_still_mounted {
                let _ = fs::remove_dir_all(&real_enc_dir);
            }
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Migration aborted safely (original data untouched): {err}"),
            };
        }
    }

    // 9. Swap original ~/.var/app/<app_id> with an empty mountpoint, verify mount, then wipe plaintext backup
    let backup_dir = home
        .join(".var/app")
        .join(format!("{app_id}.aegis-backup-{pid}"));
    let real_backup_dir = env.resolve_path(&backup_dir);
    let mut moved_to_backup = false;

    if let Some(parent) = real_app_dir.parent() {
        let _ = fs::create_dir_all(parent);
    }

    if real_app_dir.exists() {
        if let Err(e) = fs::rename(&real_app_dir, &real_backup_dir) {
            let _ = fs::remove_dir_all(&real_enc_dir);
            return ActionOutcome {
                action_id,
                success: false,
                message: format!(
                    "Failed preparing mountpoint {} (original data untouched): {e}",
                    app_dir.display()
                ),
            };
        }
        moved_to_backup = true;
    }

    if let Err(e) = fs::create_dir_all(&real_app_dir)
        .and_then(|_| fs::set_permissions(&real_app_dir, fs::Permissions::from_mode(0o700)))
    {
        if moved_to_backup {
            let _ = fs::rename(&real_backup_dir, &real_app_dir);
        }
        let _ = fs::remove_dir_all(&real_enc_dir);
        return ActionOutcome {
            action_id,
            success: false,
            message: format!("Failed creating empty mountpoint: {e}"),
        };
    }

    // Verify end-to-end mount directly on ~/.var/app/<app_id>, then unmount cleanly so vault starts LOCKED
    let verify_stdin = Zeroizing::new(format!("{password}\n"));
    let verify_mnt = env.run_cmd_with_stdin(
        "gocryptfs",
        &["-q", &enc_dir.to_string_lossy(), &app_dir.to_string_lossy()],
        verify_stdin.as_str(),
    );
    let verify_mounted = verify_mnt.as_ref().map(|o| o.success).unwrap_or(false);
    let verify_unmounted = if verify_mounted {
        unmount_fuse_path_with_env(&app_dir, env)
    } else {
        true
    };
    let verified = verify_mounted && verify_unmounted && !is_path_mounted_with_env(&app_dir, env);

    if !verified {
        let mut still_mounted = is_path_mounted_with_env(&app_dir, env);
        if still_mounted || !verify_unmounted {
            let _ = unmount_fuse_path_with_env(&app_dir, env);
            still_mounted = is_path_mounted_with_env(&app_dir, env);
        }
        let rollback_note = if still_mounted {
            format!(
                "mountpoint still busy; backup safely preserved at {}",
                backup_dir.display()
            )
        } else {
            let _ = fs::remove_dir(&real_app_dir);
            if moved_to_backup {
                let _ = fs::rename(&real_backup_dir, &real_app_dir);
            }
            let _ = fs::remove_dir_all(&real_enc_dir);
            "rolled back cleanly".into()
        };
        let err = match verify_mnt {
            Ok(o) if !o.success => o.stderr.trim().to_string(),
            Err(e) => e.to_string(),
            _ => "unmount check failed".into(),
        };
        return ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Mount verification on {} failed ({rollback_note}): {err}",
                app_dir.display()
            ),
        };
    }

    // Store the unique 256-bit vault key in Aegis `oo7` Master Wallet BEFORE wiping backup!
    if let Err(e) = wallet::store_vault_key_with_env(
        app_id,
        &vault_display_name,
        &password,
        &master_password,
        env,
    ) {
        let _ = fs::remove_dir(&real_app_dir);
        if moved_to_backup {
            let _ = fs::rename(&real_backup_dir, &real_app_dir);
        }
        let _ = fs::remove_dir_all(&real_enc_dir);
        return ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Failed storing key in Aegis oo7 Master Wallet (rolled back cleanly): {e}"
            ),
        };
    }

    // Plaintext backup can now be safely removed so no unencrypted copy remains on disk
    if moved_to_backup {
        let _ = fs::remove_dir_all(&real_backup_dir);
    }

    // Clean obsolete ~/Vaults/... entries from Flatpak overrides when migrating from external vault symlinks
    let mut migrated_note = String::new();
    if !external_vault_links.is_empty() {
        strip_vault_entries_from_flatpak_override(app_id, env);
        migrated_note = format!(
            " (imported {} symlink(s) from external vault & cleaned Flatpak overrides)",
            external_vault_links.len()
        );
    }

    // 10. Register in KDE Plasma Vaults and wrap .desktop launcher
    if let Err(e) = register_in_plasmavaultrc_with_env(env, &vault_display_name, &enc_dir, &app_dir)
    {
        return ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "App encrypted at {}, but failed updating plasmavaultrc: {e}",
                enc_dir.display()
            ),
        };
    }

    notify_kde_vault_daemon(env);
    let launcher_note = configure_launch(app_id, &enc_dir, &app_dir, env);

    ActionOutcome {
        action_id,
        success: true,
        message: format!(
            "Encrypted {friendly_name} ({app_id}) in direct vault '{vault_display_name}' ({}) with unique 256-bit key in oo7 Master Wallet{migrated_note}{steam_note}.{launcher_note}",
            app_dir.display()
        ),
    }
}
