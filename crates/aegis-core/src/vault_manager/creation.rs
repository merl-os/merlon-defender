use super::home_dir;
use super::registration::{notify_kde_vault_daemon, register_in_plasmavaultrc_with_env};
use super::validation::validate_vault_name;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::sys::{command_exists, run_cmd};
use crate::wallet;
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

pub(super) fn prompt_password_with_env(
    title: &str,
    prompt: &str,
    new_password: bool,
    env: &dyn SystemEnv,
) -> Result<String, String> {
    if env.command_exists("kdialog") {
        let mode = if new_password {
            "--newpassword"
        } else {
            "--password"
        };
        let out = env
            .run_cmd("kdialog", &["--title", title, mode, prompt])
            .map_err(|e| format!("kdialog failed: {e}"))?;
        if !out.success {
            return Err("Operation cancelled by user.".into());
        }
        let pw = out.stdout.trim_end_matches(&['\r', '\n'][..]).to_string();
        if pw.is_empty() {
            return Err("Password cannot be empty.".into());
        }
        return Ok(pw);
    }

    if env.command_exists("zenity") {
        let out = env
            .run_cmd("zenity", &["--password", "--title", title])
            .map_err(|e| format!("zenity failed: {e}"))?;
        if !out.success {
            return Err("Operation cancelled by user.".into());
        }
        let pw = out.stdout.trim_end_matches(&['\r', '\n'][..]).to_string();
        if pw.is_empty() {
            return Err("Password cannot be empty.".into());
        }
        return Ok(pw);
    }

    Err("No GUI password dialog (kdialog/zenity) found; use `aegisctl vault encrypt <app_id> --password-stdin`.".into())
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
            message: "gocryptfs is not installed.".into(),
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
            message: format!(
                "Vault '{vault_name}' already exists at {}.",
                enc_dir.display()
            ),
        };
    }

    let wallet_exists = wallet::wallet_exists_with_env(&RealEnv);
    let master_pw = match password_override {
        Some(p) if !p.is_empty() => p,
        _ => {
            let title = if wallet_exists {
                format!("Unlock Aegis Master Wallet for '{vault_name}'")
            } else {
                "Create Aegis Master Wallet (oo7)".into()
            };
            let prompt = if wallet_exists {
                format!(
                    "Enter your Aegis Master Password (oo7) to generate & store a unique 256-bit key for '{vault_name}':"
                )
            } else {
                format!(
                    "Choose ONE Master Password for your Aegis oo7 Wallet (it will protect '{vault_name}' and all future vaults):"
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
                message: format!("Failed generating 256-bit vault key: {e}"),
            };
        }
    };

    if let Err(e) = fs::create_dir_all(&enc_dir).and_then(|_| fs::create_dir_all(&mount_dir)) {
        return ActionOutcome {
            action_id: format!("vault-create-{vault_name}"),
            success: false,
            message: format!("Failed to create vault directories: {e}"),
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
                message: format!(
                    "gocryptfs -init failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            };
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&enc_dir);
            return ActionOutcome {
                action_id: format!("vault-create-{vault_name}"),
                success: false,
                message: format!("Failed to execute gocryptfs: {e}"),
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
            message: format!("Failed saving vault key to Aegis oo7 Master Wallet: {e}"),
        };
    }

    if let Err(e) = register_in_plasmavaultrc_with_env(&RealEnv, vault_name, &enc_dir, &mount_dir) {
        return ActionOutcome {
            action_id: format!("vault-create-{vault_name}"),
            success: false,
            message: format!("Vault initialized, but failed to update plasmavaultrc: {e}"),
        };
    }

    notify_kde_vault_daemon(&RealEnv);

    ActionOutcome {
        action_id: format!("vault-create-{vault_name}"),
        success: true,
        message: format!(
            "Vault '{vault_name}' created with unique 256-bit key stored in Aegis oo7 Master Wallet."
        ),
    }
}

pub fn create_custom_vault_interactive() -> ActionOutcome {
    if !command_exists("kdialog") {
        return ActionOutcome {
            action_id: "vault-create-custom".into(),
            success: false,
            message: "kdialog not available; use `aegisctl vault create <Name>`.".into(),
        };
    }
    let out = match run_cmd(
        "kdialog",
        &[
            "--title",
            "New Encrypted Vault",
            "--inputbox",
            "Enter a name for the new folder vault in ~/Vaults (e.g. Documents, Work, Taxes):",
        ],
    ) {
        Ok(o) if o.success => o.stdout.trim().to_string(),
        _ => {
            return ActionOutcome {
                action_id: "vault-create-custom".into(),
                success: false,
                message: "Cancelled.".into(),
            };
        }
    };
    create_vault(&out, None)
}
