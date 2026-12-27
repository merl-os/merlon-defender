use super::{
    change_master_password_with_env, init_wallet_with_env, keyring_file_path_with_env,
    store_vault_key_with_env, verify_master_password_with_env, wallet_exists_with_env,
};
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::{l10n::tr, trf};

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
        _ => match prompt_password_with_env(
            tr("Create the wallet"),
            tr("Choose a master key to protect the individual keys of your vaults."),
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
            message: trf!(
                "Wallet set up in {path}.",
                path = keyring_file_path_with_env(env).display()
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
            message: tr("Set up the wallet first.").into(),
        };
    }

    let old_pw = match old_override {
        Some(p) if !p.is_empty() => p,
        _ => match prompt_password_with_env(
            tr("Current master key"),
            tr("Enter your current master key."),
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
        _ => match prompt_password_with_env(
            tr("New master key"),
            tr("Choose a new master key to protect your vaults."),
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
            message: tr("Master key updated for all the linked vaults.").into(),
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
                tr("Create the wallet")
            } else {
                tr("Unlock the wallet")
            };
            let prompt = if is_new {
                tr("Choose a master key for the wallet.")
            } else {
                tr("Enter the master key.")
            };
            match prompt_password_with_env(title, prompt, is_new, env) {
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
        _ => match prompt_password_with_env(
            &trf!("Link the vault “{name}”", name = vault_id),
            &trf!(
                "Enter the gocryptfs password of “{name}” to save it in the wallet.",
                name = vault_id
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
            message: trf!(
                "Vault “{name}” linked to the wallet. You can now open it with the master key.",
                name = vault_id
            ),
        },
        Err(e) => ActionOutcome {
            action_id: format!("wallet-enroll-{vault_id}"),
            success: false,
            message: format!("{e}"),
        },
    }
}

pub fn prompt_password_with_env(
    title: &str,
    prompt: &str,
    new_password: bool,
    env: &dyn SystemEnv,
) -> Result<String, String> {
    let get = |command: &str, args: &[&str]| {
        let out = env
            .run_cmd(command, args)
            .map_err(|e| trf!("{command} failed. {error}", command, error = e))?;
        if !out.success {
            return Err(tr("Operation cancelled.").to_string());
        }
        let pw = out.stdout.trim_end_matches(['\r', '\n']).to_string();
        if pw.is_empty() {
            return Err(tr("The password cannot be empty.").to_string());
        }
        Ok(pw)
    };
    if env.command_exists("kdialog") {
        let mode = if new_password {
            "--newpassword"
        } else {
            "--password"
        };
        return get("kdialog", &["--title", title, mode, prompt]);
    }
    if env.command_exists("zenity") {
        return confirmed_prompt(new_password, |repeat| {
            let label = if repeat {
                trf!("Repeat the password · {title}", title)
            } else {
                title.to_string()
            };
            get("zenity", &["--password", "--title", &label])
        });
    }
    Err(tr("KDialog or Zenity is missing. Use --password-stdin if the command accepts it.").into())
}

fn confirmed_prompt(
    new: bool,
    mut ask: impl FnMut(bool) -> Result<String, String>,
) -> Result<String, String> {
    let password = ask(false)?;
    if new && password != ask(true)? {
        return Err(tr("The passwords do not match.").into());
    }
    Ok(password)
}

#[test]
fn confirmation_preserves_spaces_and_respects_cancellation() {
    let ask = |repeat| Ok(if repeat { "clave" } else { " clave " }.to_owned());
    assert_eq!(confirmed_prompt(false, ask).unwrap(), " clave ");
    assert!(confirmed_prompt(true, ask).is_err());
    assert!(
        confirmed_prompt(true, |repeat| if repeat {
            Err("cancelado".into())
        } else {
            Ok("clave".into())
        })
        .is_err()
    );
    assert_eq!(
        confirmed_prompt(true, |_| Ok(" clave ".into())).unwrap(),
        " clave "
    );
}
