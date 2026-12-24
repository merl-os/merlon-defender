use aegis_core::{
    AegisEngine,
    env::RealEnv,
    history,
    model::ActionOutcome,
    wallet::{self, recovery},
};
use anyhow::{Result, ensure};
use clap::Subcommand;
use std::{io::BufRead, path::PathBuf, process::ExitCode};

#[derive(Subcommand)]
pub(crate) enum WalletCommands {
    /// Show the state of the wallet and the linked vaults
    Status {
        /// Show the state as JSON
        #[arg(long)]
        json: bool,
    },
    /// Set up the wallet with a master key
    Init {
        /// Read the master key from standard input
        #[arg(long)]
        password_stdin: bool,
    },
    /// Change the master key and keep the vault keys
    ChangePassword,
    /// Verify the master key and show the linked vaults
    List {
        /// Read the master key from standard input
        #[arg(long)]
        password_stdin: bool,
    },
    /// Add the password of an existing vault to the wallet
    Enroll { vault_id: String },
    /// Create an encrypted backup of the keys in a new file. The data has to be copied separately
    Export {
        archivo: PathBuf,
        /// Three lines with the master key, the recovery password and its confirmation
        #[arg(long)]
        password_stdin: bool,
    },
    /// Verify the backup without changing the wallet
    Verify {
        archivo: PathBuf,
        /// One line with the recovery password
        #[arg(long)]
        password_stdin: bool,
    },
    /// Restore the keys from a backup and set a new master key
    Restore {
        archivo: PathBuf,
        /// Three lines with the recovery password, the new master key and its confirmation
        #[arg(long)]
        password_stdin: bool,
        /// Allow replacing the current wallet; the previous encrypted file is kept
        #[arg(long)]
        replace: bool,
    },
}

fn line(input: &mut impl BufRead) -> Result<String> {
    let mut value = String::new();
    input.read_line(&mut value)?;
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    ensure!(
        !value.is_empty(),
        "Falta una contraseña en la entrada estándar."
    );
    Ok(value)
}

pub(super) fn stdin_password(enabled: bool) -> Result<Option<String>> {
    enabled
        .then(|| line(&mut std::io::stdin().lock()))
        .transpose()
}

fn prompt(stdin: bool, label: &str, new: bool) -> Result<String> {
    if !stdin {
        return wallet::prompt_password_with_env(label, label, new, &RealEnv)
            .map_err(anyhow::Error::msg);
    }
    let mut input = std::io::stdin().lock();
    let pw = line(&mut input)?;
    if new {
        ensure!(pw == line(&mut input)?, "Las contraseñas no coinciden.");
    }
    Ok(pw)
}

fn outcome(result: ActionOutcome) -> Result<()> {
    history::record_outcome(history::Origin::Cli, &result);
    ensure!(result.success, "{}", result.message);
    println!("{}", result.message);
    Ok(())
}

pub(super) fn wallet(engine: &AegisEngine, action: WalletCommands) -> ExitCode {
    match run(engine, action) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("[ERR] {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(engine: &AegisEngine, action: WalletCommands) -> Result<()> {
    match action {
        WalletCommands::Status { json } => {
            let st = engine.wallet_status();
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
                return Ok(());
            }
            println!(
                "Cartera de Aegis · {}",
                if st.initialized {
                    "Configurada"
                } else {
                    "Sin configurar"
                }
            );
            println!("  {}\n  {}", st.backend, st.keyring_path);
            println!(
                "  Bóvedas vinculadas ({})  {}",
                st.managed_vaults.len(),
                st.managed_vaults.join(", ")
            );
        }
        WalletCommands::Init { password_stdin } => outcome(wallet::init_wallet_interactive(
            stdin_password(password_stdin)?,
        ))?,
        WalletCommands::ChangePassword => {
            outcome(wallet::change_master_password_interactive(None, None))?
        }
        WalletCommands::Enroll { vault_id } => {
            outcome(wallet::enroll_vault_interactive(&vault_id, None, None))?
        }
        WalletCommands::List { password_stdin } => {
            let master = prompt(password_stdin, "Clave maestra de Aegis", false)?;
            let ids = wallet::list_wallet_vault_ids_with_env(&master, &RealEnv)?;
            println!("Bóvedas vinculadas ({})", ids.len());
            for id in ids {
                println!("  • {id}");
            }
        }
        WalletCommands::Export {
            archivo,
            password_stdin,
        } => {
            let master = prompt(password_stdin, "Clave maestra de Aegis", false)?;
            let password = prompt(password_stdin, "Nueva contraseña de recuperación", true)?;
            let n = recovery::export(&RealEnv, &archivo, &master, &password)?;
            println!(
                "Copia cifrada y verificada. Claves guardadas · {n}. Guarda los datos de las bóvedas por separado."
            );
        }
        WalletCommands::Verify {
            archivo,
            password_stdin,
        } => {
            let password = prompt(password_stdin, "Contraseña de recuperación", false)?;
            let n = recovery::verify(&archivo, &password)?;
            println!("Copia válida. Claves verificadas · {n}.");
        }
        WalletCommands::Restore {
            archivo,
            password_stdin,
            replace,
        } => {
            ensure!(
                replace || !wallet::wallet_exists(),
                "Ya tienes una cartera. Usa --replace para sustituirla y conservar una copia cifrada de la anterior."
            );
            let password = prompt(password_stdin, "Contraseña de recuperación", false)?;
            let master = prompt(password_stdin, "Nueva clave maestra de Aegis", true)?;
            let result = recovery::restore(&RealEnv, &archivo, &password, &master, replace)?;
            println!(
                "Claves restauradas · {}. Si usabas el llavero del escritorio, vuelve a vincularlo.",
                result.count
            );
            if let Some(previous) = result.previous {
                println!("Cartera anterior guardada en {}", previous.display());
            }
        }
    }
    Ok(())
}

#[test]
fn password_input_keeps_spaces_and_rejects_empty_lines() {
    let mut source = &b"  clave  \r\n\n"[..];
    assert_eq!(line(&mut source).unwrap(), "  clave  ");
    assert!(line(&mut source).is_err());
    assert!(line(&mut source).is_err());
}
