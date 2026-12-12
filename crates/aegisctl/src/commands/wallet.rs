use crate::output::{BOLD, DIM, RESET};
use aegis_core::AegisEngine;
use clap::Subcommand;
use std::process::ExitCode;

#[derive(Subcommand)]
pub(crate) enum WalletCommands {
    /// Show Aegis oo7 Master Wallet status and enrolled vaults
    Status {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Initialize the Aegis oo7 Master Wallet with ONE Master Password
    Init {
        /// Read Master Password from stdin instead of GUI dialog
        #[arg(long)]
        password_stdin: bool,
    },
    /// Change the Master Password (re-encrypts all vault keys inside oo7 atomically)
    ChangePassword,
    /// Verify Master Password and list all vault IDs stored in the oo7 keyring
    List {
        /// Read Master Password from stdin instead of GUI dialog
        #[arg(long)]
        password_stdin: bool,
    },
    /// Enroll an existing vault's password into the oo7 Master Wallet
    Enroll {
        /// Vault name (e.g. Privado) or Flatpak App ID (e.g. org.mozilla.firefox)
        vault_id: String,
    },
}

pub(super) fn wallet(engine: &AegisEngine, action: WalletCommands) -> ExitCode {
    match action {
        WalletCommands::Status { json } => {
            let st = engine.wallet_status();
            if json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap());
                return ExitCode::SUCCESS;
            }
            let state = if st.initialized {
                "\x1b[32mINITIALIZED\x1b[0m"
            } else {
                "\x1b[33mNOT INITIALIZED\x1b[0m"
            };
            println!("{BOLD}Aegis Master Wallet (oo7):{RESET} [{state}]");
            println!("  {DIM}Backend:{RESET} {}", st.backend);
            println!("  {DIM}Keyring:{RESET} {}", st.keyring_path);
            println!(
                "  {DIM}Managed vaults ({}):{RESET} {}",
                st.managed_vaults.len(),
                if st.managed_vaults.is_empty() {
                    "(none yet)".into()
                } else {
                    st.managed_vaults.join(", ")
                }
            );
            ExitCode::SUCCESS
        }
        WalletCommands::Init { password_stdin } => {
            let pw = if password_stdin {
                let mut buf = String::new();
                if std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf).is_err() {
                    eprintln!("\x1b[31m[ERR]\x1b[0m Failed reading password from stdin.");
                    return ExitCode::from(1);
                }
                Some(buf.lines().next().unwrap_or("").to_string())
            } else {
                None
            };
            let res = aegis_core::wallet::init_wallet_interactive(pw);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &res);
            if res.success {
                println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                ExitCode::from(1)
            }
        }
        WalletCommands::ChangePassword => {
            let res = aegis_core::wallet::change_master_password_interactive(None, None);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &res);
            if res.success {
                println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                ExitCode::from(1)
            }
        }
        WalletCommands::List { password_stdin } => {
            let pw = if password_stdin {
                let mut buf = String::new();
                if std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf).is_err() {
                    eprintln!("\x1b[31m[ERR]\x1b[0m Failed reading password from stdin.");
                    return ExitCode::from(1);
                }
                buf.lines().next().unwrap_or("").to_string()
            } else {
                match aegis_core::sys::run_cmd(
                    "kdialog",
                    &[
                        "--title",
                        "Unlock Aegis Master Wallet (oo7)",
                        "--password",
                        "Enter your Aegis Master Password to list stored vaults:",
                    ],
                ) {
                    Ok(o) if o.success => o.stdout.trim_end_matches(&['\r', '\n'][..]).to_string(),
                    _ => {
                        eprintln!(
                            "\x1b[31m[ERR]\x1b[0m Cancelled or kdialog unavailable (use --password-stdin)."
                        );
                        return ExitCode::from(1);
                    }
                }
            };
            match aegis_core::wallet::list_wallet_vault_ids_with_env(&pw, &aegis_core::env::RealEnv)
            {
                Ok(ids) => {
                    println!(
                        "{BOLD}Vault keys stored in Aegis oo7 Master Wallet ({}):{RESET}",
                        ids.len()
                    );
                    for id in ids {
                        println!("  • {id}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {e}");
                    ExitCode::from(1)
                }
            }
        }
        WalletCommands::Enroll { vault_id } => {
            let res = aegis_core::wallet::enroll_vault_interactive(&vault_id, None, None);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &res);
            if res.success {
                println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                ExitCode::from(1)
            }
        }
    }
}
