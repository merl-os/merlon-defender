use super::creation::prompt_password_with_env;
use super::filesystem::{dir_is_non_empty, unmount_fuse_path_with_env};
use super::launchers::unwrap_flatpak_launcher_with_env;
use super::plasma::{dbus_vault_cmd_with_env, is_path_mounted_with_env, parse_plasmavaultrc};
use super::registration::{notify_kde_vault_daemon, unregister_from_plasmavaultrc_with_env};
use super::validation::validate_flatpak_id;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::wallet;
use std::fs;
use std::path::PathBuf;
use zeroize::Zeroizing;

/// Safely decrypts and removes a direct-mount Flatpak vault, restoring all decrypted files
/// back to a normal `~/.var/app/<app_id>` directory and unwrapping its `.desktop` launcher.
pub fn decrypt_flatpak_app(app_id: &str, password_override: Option<String>) -> ActionOutcome {
    decrypt_flatpak_app_with_env(app_id, password_override, &RealEnv)
}

pub fn decrypt_flatpak_app_with_env(
    app_id: &str,
    password_override: Option<String>,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let action_id = format!("vault-decrypt-{app_id}");

    if let Err(msg) = validate_flatpak_id(app_id) {
        return ActionOutcome {
            action_id,
            success: false,
            message: msg,
        };
    }

    if let Err(message) = super::runtime::require_stopped(env, app_id, || {
        format!("Close {app_id} before decrypting and removing its vault.")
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

    let rc_content = env
        .read_file(&home.join(".config/plasmavaultrc"))
        .unwrap_or_default();
    let records = parse_plasmavaultrc(&rc_content);

    let default_enc = home
        .join(".local/share/plasma-vault")
        .join(format!("flatpak-{app_id}.enc"));

    let enc_dir = records
        .iter()
        .find(|r| r.mount_point == app_dir.to_string_lossy())
        .map(|r| PathBuf::from(&r.device))
        .unwrap_or(default_enc);
    let real_enc_dir = env.resolve_path(&enc_dir);

    if !env.path_exists(&enc_dir.join("gocryptfs.conf")) {
        return ActionOutcome {
            action_id,
            success: false,
            message: format!("No direct Flatpak vault found for '{app_id}'."),
        };
    }

    let _guard = if env.is_live_desktop() && enc_dir.is_dir() {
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

    if env.is_live_desktop() && super::access::mode(app_id) != Ok(super::access::Mode::Monitor) {
        return ActionOutcome {
            action_id,
            success: false,
            message: "Cierra la bóveda y selecciona Monitorización antes de quitar el cifrado."
                .into(),
        };
    }
    // 1. Ensure vault is mounted so we can copy decrypted files out
    let in_wallet = wallet::is_vault_in_wallet_with_env(app_id, env);
    let mut master_pw_for_cleanup: Option<String> = None;
    let was_already_open = is_path_mounted_with_env(&app_dir, env);

    if in_wallet {
        let mpw = match password_override {
            Some(p) if !p.is_empty() => p,
            _ => match prompt_password_with_env(
                &format!("Decrypt Flatpak Vault: {app_id}"),
                &format!(
                    "Enter your Aegis Master Password (oo7) to decrypt and restore '{app_id}':"
                ),
                false,
                env,
            ) {
                Ok(p) => p,
                Err(e) => {
                    return ActionOutcome {
                        action_id,
                        success: false,
                        message: e,
                    };
                }
            },
        };
        let vault_key = match wallet::get_vault_key_with_env(app_id, &mpw, env) {
            Ok(Some(k)) => k,
            Ok(None) => {
                return ActionOutcome {
                    action_id,
                    success: false,
                    message: format!("Key for '{app_id}' not found in oo7 Master Wallet."),
                };
            }
            Err(e) => {
                return ActionOutcome {
                    action_id,
                    success: false,
                    message: format!("{e}"),
                };
            }
        };
        master_pw_for_cleanup = Some(mpw);

        if !was_already_open {
            let _ = fs::create_dir_all(&real_app_dir);
            let key_stdin = Zeroizing::new(format!("{vault_key}\n"));
            let mnt = env.run_cmd_with_stdin(
                "gocryptfs",
                &[
                    "-q",
                    "-nonempty",
                    &enc_dir.to_string_lossy(),
                    &app_dir.to_string_lossy(),
                ],
                key_stdin.as_str(),
            );
            if !mnt.as_ref().map(|o| o.success).unwrap_or(false) {
                let err = match mnt {
                    Ok(o) => o.stderr.trim().to_string(),
                    Err(e) => e.to_string(),
                };
                return ActionOutcome {
                    action_id,
                    success: false,
                    message: format!("Failed unlocking vault for decryption: {err}"),
                };
            }
        }
    } else if !was_already_open {
        let password = match password_override {
            Some(p) if !p.is_empty() => p,
            _ => match prompt_password_with_env(
                &format!("Decrypt Flatpak Vault: {app_id}"),
                &format!("Enter the vault password to decrypt and restore '{app_id}':"),
                false,
                env,
            ) {
                Ok(p) => p,
                Err(e) => {
                    return ActionOutcome {
                        action_id,
                        success: false,
                        message: e,
                    };
                }
            },
        };

        let _ = fs::create_dir_all(&real_app_dir);
        let pw_stdin = Zeroizing::new(format!("{password}\n"));
        let mnt = env.run_cmd_with_stdin(
            "gocryptfs",
            &[
                "-q",
                "-nonempty",
                &enc_dir.to_string_lossy(),
                &app_dir.to_string_lossy(),
            ],
            pw_stdin.as_str(),
        );
        if !mnt.as_ref().map(|o| o.success).unwrap_or(false) {
            let err = match mnt {
                Ok(o) => o.stderr.trim().to_string(),
                Err(e) => e.to_string(),
            };
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed unlocking vault for decryption: {err}"),
            };
        }
    }

    // 2. Copy decrypted files to a temporary restore directory
    let pid = std::process::id();
    let restore_dir = home
        .join(".var/app")
        .join(format!("{app_id}.aegis-restore-{pid}"));
    let real_restore_dir = env.resolve_path(&restore_dir);

    if let Err(e) = fs::create_dir_all(&real_restore_dir) {
        if !was_already_open {
            let _ = unmount_fuse_path_with_env(&app_dir, env);
        }
        return ActionOutcome {
            action_id,
            success: false,
            message: format!("Failed creating restore directory: {e}"),
        };
    }

    if dir_is_non_empty(&real_app_dir) {
        let cp = env.run_cmd(
            "cp",
            &[
                "-a",
                &format!("{}/.", app_dir.to_string_lossy()),
                &restore_dir.to_string_lossy(),
            ],
        );
        if !cp.as_ref().map(|o| o.success).unwrap_or(false) {
            let err = match cp {
                Ok(o) => o.stderr.trim().to_string(),
                Err(e) => e.to_string(),
            };
            let _ = fs::remove_dir_all(&real_restore_dir);
            if !was_already_open {
                let _ = unmount_fuse_path_with_env(&app_dir, env);
            }
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed copying decrypted files (vault untouched): {err}"),
            };
        }
    }

    // 3. Unmount the vault cleanly before swapping restore_dir into app_dir
    if was_already_open {
        let _ = dbus_vault_cmd_with_env("closeVault", &enc_dir.to_string_lossy(), env);
    }
    let unmounted = if is_path_mounted_with_env(&app_dir, env) {
        unmount_fuse_path_with_env(&app_dir, env)
    } else {
        true
    };

    if !unmounted {
        let _ = fs::remove_dir_all(&real_restore_dir);
        return ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Could not unmount {} (close any app using it and retry; vault untouched).",
                app_dir.display()
            ),
        };
    }

    // 4. Replace mountpoint with decrypted restore directory (handling leftover files under `-nonempty` safely)
    let mut pre_restore_backup: Option<std::path::PathBuf> = None;
    let cleared = match fs::remove_dir(&real_app_dir) {
        Ok(()) => Ok(()),
        Err(err) if real_app_dir.exists() => {
            let aside = env.resolve_path(
                &home
                    .join(".var/app")
                    .join(format!("{app_id}.aegis-pre-restore-{pid}")),
            );
            fs::rename(&real_app_dir, &aside)
                .map(|_| pre_restore_backup = Some(aside))
                .map_err(|_| err)
        }
        Err(err) => Err(err),
    };
    if let Err(e) = cleared.and_then(|_| fs::rename(&real_restore_dir, &real_app_dir)) {
        if let Some(aside) = pre_restore_backup {
            let _ = fs::rename(&aside, &real_app_dir);
        }
        return ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Failed finalizing restored directory (decrypted backup kept at {}): {e}",
                restore_dir.display()
            ),
        };
    }
    if let Some(aside) = pre_restore_backup {
        let _ = fs::remove_dir_all(&aside);
    }

    // 5. Unregister from plasmavaultrc, remove oo7 wallet key, unwrap .desktop launcher, and remove encrypted backing store
    let mut cleanup_notes = Vec::new();
    if let Err(e) = unregister_from_plasmavaultrc_with_env(env, &enc_dir) {
        cleanup_notes.push(format!("plasmavaultrc: {e}"));
    }
    if let Some(ref mpw) = master_pw_for_cleanup
        && let Err(e) = wallet::remove_vault_key_with_env(app_id, mpw, env)
    {
        cleanup_notes.push(format!("oo7 key: {e}"));
    }
    notify_kde_vault_daemon(env);
    let _ = unwrap_flatpak_launcher_with_env(app_id, env);
    if let Err(e) = fs::remove_dir_all(&real_enc_dir) {
        cleanup_notes.push(format!("encrypted dir: {e}"));
    }

    let suffix = if cleanup_notes.is_empty() {
        "Vault removed and launcher restored.".to_string()
    } else {
        format!(
            "Restored with cleanup warnings ({}).",
            cleanup_notes.join("; ")
        )
    };

    ActionOutcome {
        action_id,
        success: true,
        message: format!(
            "Decrypted and restored '{app_id}' to normal directory {}. {suffix}",
            app_dir.display()
        ),
    }
}
