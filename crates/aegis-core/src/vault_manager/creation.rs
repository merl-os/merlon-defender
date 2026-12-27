use super::home_dir;
use super::registration::{notify_kde_vault_daemon, register_in_plasmavaultrc_with_env};
use super::validation::validate_vault_name;
use crate::env::RealEnv;
use crate::model::ActionOutcome;
use crate::sys::{command_exists, run_cmd};
use crate::wallet;
use crate::{l10n::tr, trf};
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

pub(super) use crate::wallet::prompt_password_with_env;
use std::os::unix::fs::DirBuilderExt;

fn prepare_dirs(encrypted: &std::path::Path, mount: &std::path::Path) -> std::io::Result<()> {
    for parent in [encrypted.parent().unwrap(), mount.parent().unwrap()] {
        if parent.is_symlink() {
            return Err(std::io::Error::other(tr(
                "The vaults folder is a symbolic link.",
            )));
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    if mount.is_symlink() || (mount.try_exists()? && fs::read_dir(mount)?.next().is_some()) {
        return Err(std::io::Error::other(tr(
            "The mount point must be an empty folder.",
        )));
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(mount)?;
    // Cleanup after a failed gocryptfs init must only remove directories we created.
    fs::DirBuilder::new().mode(0o700).create(encrypted)
}

#[test]
fn preparation_preserves_preexisting_directories() {
    let dir = tempfile::tempdir().unwrap();
    let enc = dir.path().join("files");
    let mount = dir.path().join("vault");
    fs::create_dir(&enc).unwrap();
    fs::write(enc.join("private"), "fixture").unwrap();
    assert!(prepare_dirs(&enc, &mount).is_err());
    assert_eq!(fs::read(enc.join("private")).unwrap(), b"fixture");
    fs::write(mount.join("private"), "fixture").unwrap();
    assert!(prepare_dirs(&dir.path().join("new"), &mount).is_err());
}

/// Creates a new standalone `gocryptfs` vault in `~/Vaults/<name>` and registers it in KDE Plasma Vaults.
pub fn create_vault(vault_name: &str, password_override: Option<String>) -> ActionOutcome {
    if let Err(msg) = validate_vault_name(vault_name) {
        return ActionOutcome {
            action_id: format!("vault-create-{vault_name}"),
            success: false,
            message: msg,
        };
    }

    if !command_exists("gocryptfs") {
        return ActionOutcome {
            action_id: format!("vault-create-{vault_name}"),
            success: false,
            message: tr("gocryptfs is not installed.").into(),
        };
    }

    let home = home_dir();
    let enc_dir = home
        .join(".local/share/plasma-vault")
        .join(format!("{vault_name}.enc"));
    let mount_dir = home.join("Vaults").join(vault_name);

    if enc_dir.join("gocryptfs.conf").exists() {
        return ActionOutcome {
            action_id: format!("vault-create-{vault_name}"),
            success: true,
            message: trf!(
                "The vault “{name}” already exists in {path}.",
                path = enc_dir.display(),
                name = vault_name
            ),
        };
    }

    let wallet_exists = wallet::wallet_exists_with_env(&RealEnv);
    let master_pw = match password_override {
        Some(p) if !p.is_empty() => p,
        _ => {
            let title = if wallet_exists {
                trf!("Unlock the wallet for “{name}”", name = vault_name)
            } else {
                tr("Create the wallet").into()
            };
            let prompt = if wallet_exists {
                trf!(
                    "Enter the master key to save the key of “{name}”.",
                    name = vault_name
                )
            } else {
                trf!(
                    "Choose a master key to protect “{name}” and your next vaults.",
                    name = vault_name
                )
            };
            match prompt_password_with_env(&title, &prompt, !wallet_exists, &RealEnv) {
                Ok(p) => p,
                Err(e) => {
                    return ActionOutcome {
                        action_id: format!("vault-create-{vault_name}"),
                        success: false,
                        message: e,
                    };
                }
            }
        }
    };

    if wallet_exists && let Err(e) = wallet::verify_master_password_with_env(&master_pw, &RealEnv) {
        return ActionOutcome {
            action_id: format!("vault-create-{vault_name}"),
            success: false,
            message: format!("{e}"),
        };
    }

    let password = match wallet::generate_vault_key() {
        Ok(k) => k,
        Err(e) => {
            return ActionOutcome {
                action_id: format!("vault-create-{vault_name}"),
                success: false,
                message: trf!(
                    "The key of the vault could not be generated. {error}",
                    error = e
                ),
            };
        }
    };

    if let Err(e) = prepare_dirs(&enc_dir, &mount_dir) {
        return ActionOutcome {
            action_id: format!("vault-create-{vault_name}"),
            success: false,
            message: trf!(
                "The folders of the vault could not be created. {error}",
                error = e
            ),
        };
    }

    // Initialize gocryptfs passing password via stdin (never in process args!)
    let init_res = Command::new("gocryptfs")
        .args(["-init", "-q", &enc_dir.to_string_lossy()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = writeln!(stdin, "{password}");
                let _ = writeln!(stdin, "{password}");
            }
            child.wait_with_output()
        });

    match init_res {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let _ = fs::remove_dir_all(&enc_dir);
            return ActionOutcome {
                action_id: format!("vault-create-{vault_name}"),
                success: false,
                message: trf!(
                    "gocryptfs could not be initialized. {error}",
                    error = String::from_utf8_lossy(&out.stderr).trim()
                ),
            };
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&enc_dir);
            return ActionOutcome {
                action_id: format!("vault-create-{vault_name}"),
                success: false,
                message: trf!("gocryptfs could not be run. {error}", error = e),
            };
        }
    }

    if let Err(e) = wallet::store_vault_key_with_env(
        vault_name,
        &format!("Aegis Vault: {vault_name}"),
        &password,
        &master_pw,
        &RealEnv,
    ) {
        let _ = fs::remove_dir_all(&enc_dir);
        return ActionOutcome {
            action_id: format!("vault-create-{vault_name}"),
            success: false,
            message: trf!(
                "The key could not be saved in the wallet. {error}",
                error = e
            ),
        };
    }

    if let Err(e) = register_in_plasmavaultrc_with_env(&RealEnv, vault_name, &enc_dir, &mount_dir) {
        return ActionOutcome {
            action_id: format!("vault-create-{vault_name}"),
            success: false,
            message: trf!(
                "Vault created. The update of plasmavaultrc failed. {error}",
                error = e
            ),
        };
    }

    notify_kde_vault_daemon(&RealEnv);

    ActionOutcome {
        action_id: format!("vault-create-{vault_name}"),
        success: true,
        message: trf!(
            "Vault “{name}” created. Its key has been saved in the wallet.",
            name = vault_name
        ),
    }
}

pub fn create_custom_vault_interactive() -> ActionOutcome {
    if !command_exists("kdialog") {
        return ActionOutcome {
            action_id: "vault-create-custom".into(),
            success: false,
            message: tr("KDialog is missing. Use `aegisctl vault create <Name>`.").into(),
        };
    }
    let out = match run_cmd(
        "kdialog",
        &[
            "--title",
            tr("New encrypted vault"),
            "--inputbox",
            tr("Choose the name of the folder that will be created in ~/Vaults."),
        ],
    ) {
        Ok(o) if o.success => o.stdout.trim().to_string(),
        _ => {
            return ActionOutcome {
                action_id: "vault-create-custom".into(),
                success: false,
                message: tr("Operation cancelled.").into(),
            };
        }
    };
    create_vault(&out, None)
}
