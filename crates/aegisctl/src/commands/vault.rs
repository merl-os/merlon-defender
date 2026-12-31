use crate::output::{BOLD, DIM, RESET};
use aegis_core::l10n::tr;
use aegis_core::{AegisEngine, trf};
use clap::Subcommand;
use std::process::ExitCode;

#[derive(Subcommand)]
pub(crate) enum VaultCommands {
    /// List configured Plasma Vaults and Universal Flatpak Vaulting summary
    List,
    /// List all installed Flatpak apps and their vault encryption status
    Apps {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// List sensitive unprotected Flatpak apps recommended for encryption
    Suggestions {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Dismiss encryption reminders permanently for a Flatpak app (or reset dismissed reminders)
    Dismiss {
        /// Flatpak application ID to silence (omit when using --reset-all)
        app_id: Option<String>,
        /// Re-enable reminders for the given app_id
        #[arg(long)]
        reset: bool,
        /// Re-enable reminders for all previously dismissed apps
        #[arg(long)]
        reset_all: bool,
    },
    /// Encrypt any installed Flatpak app into a dedicated direct-mount gocryptfs vault (~/.var/app/<app_id>)
    Encrypt {
        /// Flatpak application ID (e.g. org.mozilla.firefox, org.telegram.desktop, com.valvesoftware.Steam)
        app_id: String,
        /// Read vault password from stdin instead of prompting via GUI dialog
        #[arg(long)]
        password_stdin: bool,
    },
    /// Safely decrypt and restore a direct-vaulted Flatpak app back to a normal directory
    Decrypt {
        /// Flatpak application ID (e.g. org.telegram.desktop)
        app_id: String,
        /// Read vault password from stdin instead of prompting via GUI dialog
        #[arg(long)]
        password_stdin: bool,
    },
    /// Create a new standalone folder vault in ~/Vaults/<name> (prompts via kdialog)
    Create {
        /// Vault name (e.g. Documents, Work)
        name: String,
    },
    /// Read or change the next Aegis mount policy for a managed Flatpak
    Access {
        id: String,
        #[arg(value_parser=["monitor","interactive","strict"])]
        mode: Option<String>,
    },
    /// Launch a closed Flatpak vault inside a private mount namespace (experimental)
    RunPrivate { id: String },
    /// Verify a direct encrypted data mount before Flatpak launches an app
    PrepareFlatpak { id: String },
    /// Open a vault (by vault name or Flatpak App ID) via oo7 Master Wallet or KDE Plasma Vault D-Bus
    Open {
        /// Vault name or Flatpak App ID (e.g. org.mozilla.firefox)
        name: String,
        /// Read Master Password from stdin instead of GUI dialog
        #[arg(long)]
        password_stdin: bool,
    },
    /// Close a vault (by vault name or Flatpak App ID) via KDE Plasma Vault D-Bus
    Close {
        /// Vault name or Flatpak App ID (e.g. org.mozilla.firefox)
        name: String,
    },
}

pub(super) fn vault(engine: &AegisEngine, action: VaultCommands) -> ExitCode {
    match action {
        VaultCommands::List => {
            if let Some(st) = aegis_core::shields::vaults::load_vault_state(&engine.config) {
                println!(
                    "{BOLD}Configured Encrypted Vaults ({} total, {} open, auto-lock {}):{RESET}\n",
                    st.vaults.len(),
                    st.open_count,
                    if st.autolock_enabled { "ON" } else { "PAUSED" }
                );
                for v in &st.vaults {
                    let tag = if v.open {
                        format!("\x1b[32mOPEN\x1b[0m ({} app(s))", v.apps.len())
                    } else {
                        format!("\x1b[36mLOCKED\x1b[0m ({})", v.backend)
                    };
                    println!(
                        "  {BOLD}{:<28}{RESET} [{tag}] {DIM}{}{RESET}",
                        v.name, v.mount_point
                    );
                }
            }
            let fp_apps = engine.flatpak_vault_apps();
            if !fp_apps.is_empty() {
                use aegis_core::vault_manager::FlatpakVaultMode;
                let direct_cnt = fp_apps
                    .iter()
                    .filter(|a| matches!(a.mode, FlatpakVaultMode::DirectVault))
                    .count();
                let unprot_cnt = fp_apps.len().saturating_sub(direct_cnt);
                println!(
                    "\n{BOLD}Universal Flatpak Vaulting:{RESET} {} app(s) installed · \x1b[32m{} encrypted\x1b[0m · {DIM}{} unprotected{RESET}",
                    fp_apps.len(),
                    direct_cnt,
                    unprot_cnt
                );
                println!(
                    "  {DIM}Run `aegisctl vault apps` to inspect or `aegisctl vault encrypt <app_id>` to encrypt any Flatpak.{RESET}"
                );
            }
            ExitCode::SUCCESS
        }
        VaultCommands::Apps { json } => {
            let apps = engine.flatpak_vault_apps();
            if json {
                println!("{}", serde_json::to_string_pretty(&apps).unwrap());
                return ExitCode::SUCCESS;
            }
            if apps.is_empty() {
                println!("{DIM}No installed Flatpak apps detected.{RESET}");
                return ExitCode::SUCCESS;
            }
            use aegis_core::vault_manager::{FlatpakVaultMode, MigrationStatus, format_bytes};
            println!(
                "{BOLD}Universal Flatpak Vaulting ({} installed apps):{RESET}\n",
                apps.len()
            );
            for app in apps {
                let status_badge = match &app.mode {
                    FlatpakVaultMode::DirectVault => {
                        if app.vault_open {
                            "\x1b[32mENCRYPTED · OPEN  \x1b[0m"
                        } else {
                            "\x1b[36mENCRYPTED · LOCKED\x1b[0m"
                        }
                    }
                    FlatpakVaultMode::Unprotected => "\x1b[90mUNPROTECTED       \x1b[0m",
                };
                let status_badge = match app.migration {
                    MigrationStatus::None => status_badge,
                    MigrationStatus::Running => "\x1b[36mENCRYPTING        \x1b[0m",
                    MigrationStatus::Interrupted => "\x1b[33mINTERRUPTED       \x1b[0m",
                };
                let run_tag = if app.running {
                    " \x1b[33m[RUNNING]\x1b[0m"
                } else {
                    ""
                };
                let rec_tag = if matches!(app.mode, FlatpakVaultMode::Unprotected)
                    && app.recommended_to_encrypt
                    && !app.suggestion_dismissed
                {
                    " \x1b[33m[RECOMMENDED]\x1b[0m"
                } else {
                    ""
                };
                let wrap_tag = if app.launcher_wrapped {
                    " · launcher wrapped"
                } else {
                    ""
                };
                println!(
                    "  [{status_badge}] {BOLD}{:<24}{RESET} {DIM}{:<34}{RESET} {:>8}{rec_tag}{run_tag}",
                    app.name,
                    app.app_id,
                    format_bytes(app.data_size_bytes)
                );
                if app.migration == MigrationStatus::Interrupted {
                    println!(
                        "                       \x1b[33mUnencrypted data remains. Run `aegisctl vault encrypt {}` to finish.\x1b[0m",
                        app.app_id
                    );
                }
                if let Some(ref vn) = app.vault_name {
                    println!(
                        "                       {DIM}Vault: {} · Mount: {}{}{RESET}",
                        vn, app.mount_point, wrap_tag
                    );
                }
            }
            println!(
                "\n{DIM}Encrypt any app: `aegisctl vault encrypt <app_id>` · Remove vault: `aegisctl vault decrypt <app_id>`{RESET}"
            );
            ExitCode::SUCCESS
        }
        VaultCommands::Suggestions { json } => {
            let mut suggestions = engine.pending_vault_suggestions();
            aegis_core::vault_manager::complete_suggestions(&mut suggestions);
            if json {
                println!("{}", serde_json::to_string_pretty(&suggestions).unwrap());
                return ExitCode::SUCCESS;
            }
            if suggestions.is_empty() {
                println!(
                    "\x1b[32m[OK]\x1b[0m No pending sensitive Flatpak encryption suggestions."
                );
                return ExitCode::SUCCESS;
            }
            use aegis_core::vault_manager::format_bytes;
            println!(
                "{BOLD}Recommended Sensitive Flatpaks to Encrypt ({}):{RESET}\n",
                suggestions.len()
            );
            for app in suggestions {
                let run_tag = if app.running {
                    " \x1b[33m[RUNNING]\x1b[0m"
                } else {
                    ""
                };
                println!(
                    "  \x1b[33m[RECOMMENDED]\x1b[0m {BOLD}{:<24}{RESET} {DIM}{:<34}{RESET} {:>8}{run_tag}",
                    app.name,
                    app.app_id,
                    format_bytes(app.data_size_bytes)
                );
            }
            println!(
                "\n{DIM}Encrypt: `aegisctl vault encrypt <app_id>` · Mute reminder: `aegisctl vault dismiss <app_id>`{RESET}"
            );
            ExitCode::SUCCESS
        }
        VaultCommands::Dismiss {
            app_id,
            reset,
            reset_all,
        } => {
            let res = if reset_all {
                aegis_core::vault_manager::reset_flatpak_suggestion(None)
            } else if reset {
                let Some(id) = app_id.as_deref() else {
                    eprintln!(
                        "\x1b[31m[ERR]\x1b[0m Provide an <app_id> with `--reset` (or use `--reset-all`)."
                    );
                    return ExitCode::from(1);
                };
                aegis_core::vault_manager::reset_flatpak_suggestion(Some(id))
            } else {
                let Some(id) = app_id.as_deref() else {
                    eprintln!(
                        "\x1b[31m[ERR]\x1b[0m Provide a Flatpak <app_id> to dismiss (e.g. `aegisctl vault dismiss org.telegram.desktop`)."
                    );
                    return ExitCode::from(1);
                };
                aegis_core::vault_manager::dismiss_flatpak_suggestion(id)
            };
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &res);
            if res.success {
                println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                ExitCode::from(1)
            }
        }
        VaultCommands::Encrypt {
            app_id,
            password_stdin,
        } => {
            let pw = match super::wallet::stdin_password(password_stdin) {
                Ok(value) => value,
                Err(e) => {
                    eprintln!("[ERR] {e}");
                    return ExitCode::FAILURE;
                }
            };
            let res = aegis_core::vault_manager::encrypt_flatpak_app(&app_id, pw);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &res);
            if res.success {
                println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                ExitCode::from(1)
            }
        }
        VaultCommands::Decrypt {
            app_id,
            password_stdin,
        } => {
            let pw = match super::wallet::stdin_password(password_stdin) {
                Ok(value) => value,
                Err(e) => {
                    eprintln!("[ERR] {e}");
                    return ExitCode::FAILURE;
                }
            };
            let res = aegis_core::vault_manager::decrypt_flatpak_app(&app_id, pw);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &res);
            if res.success {
                println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                ExitCode::from(1)
            }
        }
        VaultCommands::Create { name } => {
            let res = aegis_core::vault_manager::create_vault(&name, None);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &res);
            if res.success {
                println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                ExitCode::from(1)
            }
        }
        VaultCommands::Access { id, mode } => {
            use aegis_core::vault_manager::access;
            let result = if let Some(mode) = mode {
                access::Mode::parse(&mode)
                    .and_then(|m| access::set_mode(&id, m))
                    .and_then(|_| access::mode(&id))
            } else {
                access::mode(&id)
            };
            match result {
                Ok(m) => {
                    println!("{}", m.label());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Aegis: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        VaultCommands::RunPrivate { id } => match aegis_core::vault_manager::private::launch(&id) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("Aegis: {e}");
                ExitCode::FAILURE
            }
        },
        VaultCommands::PrepareFlatpak { id } => {
            match aegis_core::vault_manager::session::prepare_flatpak(&id) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("Aegis: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        VaultCommands::Open {
            name,
            password_stdin,
        } => {
            let pw = match super::wallet::stdin_password(password_stdin) {
                Ok(value) => value,
                Err(e) => {
                    eprintln!("[ERR] {e}");
                    return ExitCode::FAILURE;
                }
            };
            let res = aegis_core::vault_manager::open_vault_by_name_or_app_with_env(
                &name,
                pw,
                &aegis_core::env::RealEnv,
            );
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &res);
            if res.success {
                println!("\x1b[32m[OK]\x1b[0m {}", res.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", res.message);
                // `lanzar-con-boveda` runs it from an icon, where nobody sees the terminal.
                let from_icon = std::env::var("VAULT_NAME").is_ok_and(|vault| vault == name);
                if from_icon && !aegis_core::dialog::user_knows() {
                    let text = trf!(
                        "{id} cannot be opened. {error}",
                        id = name,
                        error = res.message
                    );
                    let notice = ["--title", tr("Security"), "--sorry", &text];
                    let _ = aegis_core::sys::run_cmd("/usr/bin/kdialog", &notice);
                }
                ExitCode::from(1)
            }
        }
        VaultCommands::Close { name } => {
            let res = aegis_core::vault_manager::close_vault_by_name_or_app(&name);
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
