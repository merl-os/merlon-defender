use super::{
    change_master_password_with_env, init_wallet_with_env, keyring_file_path_with_env,
    store_vault_key_with_env, verify_master_password_with_env, wallet_exists_with_env,
};
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;

/// Interactive helper for GUI/CLI to initialize the `oo7` Master Wallet.
pub fn init_wallet_interactive(password_override: Option<String>) -> ActionOutcome {
    init_wallet_interactive_with_env(password_override, &RealEnv)
}

pub fn init_wallet_interactive_with_env(
    password_override: Option<String>,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let pw = match password_override {
        Some(p) if !p.is_empty() => p,
        _ => match prompt_wallet_password(
            "Create Aegis Master Wallet (oo7)",
            "Choose ONE strong Master Password for your Aegis oo7 Wallet.\nEvery encrypted vault will get its own unique 256-bit key protected by this password:",
            true,
            env,
        ) {
            Ok(p) => p,
            Err(e) => {
                return ActionOutcome {
                    action_id: "wallet-init".into(),
                    success: false,
                    message: e,
                };
            }
        },
    };

    match init_wallet_with_env(&pw, env) {
        Ok(()) => ActionOutcome {
            action_id: "wallet-init".into(),
            success: true,
            message: format!(
                "Aegis Master Wallet (oo7) ready at {}.",
                keyring_file_path_with_env(env).display()
            ),
        },
        Err(e) => ActionOutcome {
            action_id: "wallet-init".into(),
            success: false,
            message: format!("{e}"),
        },
    }
}

/// Interactive helper for GUI/CLI to change the `oo7` Master Password.
pub fn change_master_password_interactive(
    old_override: Option<String>,
    new_override: Option<String>,
) -> ActionOutcome {
    change_master_password_interactive_with_env(old_override, new_override, &RealEnv)
}

pub fn change_master_password_interactive_with_env(
    old_override: Option<String>,
    new_override: Option<String>,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    if !wallet_exists_with_env(env) {
        return ActionOutcome {
            action_id: "wallet-change-password".into(),
            success: false,
            message: "Aegis Master Wallet (oo7) is not initialized yet.".into(),
        };
    }

    let old_pw = match old_override {
        Some(p) if !p.is_empty() => p,
        _ => match prompt_wallet_password(
            "Aegis Master Wallet — Current Password",
            "Enter your current Aegis Master Password:",
            false,
            env,
        ) {
            Ok(p) => p,
            Err(e) => {
                return ActionOutcome {
                    action_id: "wallet-change-password".into(),
                    success: false,
                    message: e,
                };
            }
        },
    };

    if let Err(e) = verify_master_password_with_env(&old_pw, env) {
        return ActionOutcome {
            action_id: "wallet-change-password".into(),
            success: false,
            message: format!("{e}"),
        };
    }

    let new_pw = match new_override {
        Some(p) if !p.is_empty() => p,
        _ => match prompt_wallet_password(
            "Aegis Master Wallet — New Password",
            "Choose a new strong Aegis Master Password (re-encrypts all vault keys atomically):",
            true,
            env,
        ) {
            Ok(p) => p,
            Err(e) => {
                return ActionOutcome {
                    action_id: "wallet-change-password".into(),
                    success: false,
                    message: e,
                };
            }
        },
    };

    match change_master_password_with_env(&old_pw, &new_pw, env) {
        Ok(()) => ActionOutcome {
            action_id: "wallet-change-password".into(),
            success: true,
            message: "Aegis Master Wallet (oo7) password updated for all managed vaults.".into(),
        },
        Err(e) => ActionOutcome {
            action_id: "wallet-change-password".into(),
            success: false,
            message: format!("{e}"),
        },
    }
}

/// Interactive helper to enroll an existing vault's password into the `oo7` Master Wallet.
pub fn enroll_vault_interactive(
    vault_id: &str,
    master_override: Option<String>,
    vault_pw_override: Option<String>,
) -> ActionOutcome {
    enroll_vault_interactive_with_env(vault_id, master_override, vault_pw_override, &RealEnv)
}

pub fn enroll_vault_interactive_with_env(
    vault_id: &str,
    master_override: Option<String>,
    vault_pw_override: Option<String>,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let master_pw = match master_override {
        Some(p) if !p.is_empty() => p,
        _ => {
            let is_new = !wallet_exists_with_env(env);
            let title = if is_new {
                "Create Aegis Master Wallet (oo7)"
            } else {
                "Unlock Aegis Master Wallet (oo7)"
            };
            let prompt = if is_new {
                "Choose ONE Master Password for your Aegis oo7 Wallet:"
            } else {
                "Enter your Aegis Master Password:"
            };
            match prompt_wallet_password(title, prompt, is_new, env) {
                Ok(p) => p,
                Err(e) => {
                    return ActionOutcome {
                        action_id: format!("wallet-enroll-{vault_id}"),
                        success: false,
                        message: e,
                    };
                }
            }
        }
    };

    let vault_pw = match vault_pw_override {
        Some(p) if !p.is_empty() => p,
        _ => match prompt_wallet_password(
            &format!("Enroll Vault: {vault_id}"),
            &format!(
                "Enter the existing gocryptfs password for vault '{vault_id}' to store inside your oo7 Master Wallet:"
            ),
            false,
            env,
        ) {
            Ok(p) => p,
            Err(e) => {
                return ActionOutcome {
                    action_id: format!("wallet-enroll-{vault_id}"),
                    success: false,
                    message: e,
                };
            }
        },
    };

    match store_vault_key_with_env(
        vault_id,
        &format!("Aegis Vault: {vault_id}"),
        &vault_pw,
        &master_pw,
        env,
    ) {
        Ok(()) => ActionOutcome {
            action_id: format!("wallet-enroll-{vault_id}"),
            success: true,
            message: format!(
                "Vault '{vault_id}' enrolled in Aegis Master Wallet (oo7). You can now open it with your Master Password."
            ),
        },
        Err(e) => ActionOutcome {
            action_id: format!("wallet-enroll-{vault_id}"),
            success: false,
            message: format!("{e}"),
        },
    }
}

fn prompt_wallet_password(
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
            return Err("Cancelled by user.".into());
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
            return Err("Cancelled by user.".into());
        }
        let pw = out.stdout.trim_end_matches(&['\r', '\n'][..]).to_string();
        if pw.is_empty() {
            return Err("Password cannot be empty.".into());
        }
        return Ok(pw);
    }

    Err(
        "No GUI password dialog (kdialog/zenity) found; pass password via `--password-stdin`."
            .into(),
    )
}
