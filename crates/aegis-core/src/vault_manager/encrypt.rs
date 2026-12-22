use super::creation::prompt_password_with_env;
use super::filesystem::{
    find_external_vault_symlinks, strip_vault_entries_from_flatpak_override,
    unmount_fuse_path_with_env,
};
use super::inventory::list_flatpak_apps_with_env;
use super::launchers::configure_launch;
use super::migration::{self, Migration};
use super::plasma::is_path_mounted_with_env;
use super::registration::{notify_kde_vault_daemon, register_in_plasmavaultrc_with_env};
use super::validation::validate_flatpak_id;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::wallet;
use anyhow::{Context, Result, ensure};
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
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
        format!("Cierra {friendly_name} ({app_id}) antes de cifrar sus datos.")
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

    let _device_lock = if env.is_live_desktop() && real_enc_dir.exists() {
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

    if real_app_dir.is_symlink()
        || (real_app_dir.exists()
            && (!real_app_dir.is_dir() || super::recovery::mounted_below_path(&real_app_dir)))
    {
        return ActionOutcome {
            action_id,
            success: false,
            message: "El perfil debe ser una carpeta local sin montajes activos.".into(),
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
                    "Abre la bóveda «{}» para importar los datos de {}.",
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
    let master_password = Zeroizing::new(match password_override {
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
    });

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

    let password = Zeroizing::new(password);
    let operation = Encryption {
        id: app_id,
        name: &vault_display_name,
        env,
        app: &app_dir,
        device: &enc_dir,
        password: &password,
        master: &master_password,
    };
    let result = operation.run(&external_vault_links);
    ActionOutcome {
        action_id,
        success: result.is_ok(),
        message: match result {
            Ok(note) => format!("Datos de {friendly_name} cifrados. {note}"),
            Err(error) => format!("{error:#}"),
        },
    }
}

struct Encryption<'a> {
    id: &'a str,
    name: &'a str,
    env: &'a dyn SystemEnv,
    app: &'a Path,
    device: &'a Path,
    password: &'a str,
    master: &'a str,
}

impl Encryption<'_> {
    fn run(&self, links: &[super::VaultSymlinkRef]) -> Result<String> {
        let env = self.env;
        let device = env.resolve_path(self.device);
        let source = env.resolve_path(self.app);
        let base = device.parent().context("Ruta de bóveda no válida")?;
        fs::create_dir_all(base)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&source)?;
        let stage = migration::private_dir(base, ".staging-")?;
        let logical = self.device.with_file_name(stage.file_name().unwrap());
        // All cleanup below is restricted to this new, exclusively created directory.
        if let Err(e) = fs::DirBuilder::new().mode(0o700).create(&device) {
            let _ = fs::remove_dir(&stage);
            anyhow::bail!(
                "No se puede crear la bóveda sin sobrescribir datos en {}. {e}",
                device.display()
            );
        }
        let _lock = super::session::lock_device(&device).map_err(anyhow::Error::msg)?;
        let prepared = self.prepare(&logical, links);
        let detached = !is_path_mounted_with_env(&logical, env)
            && !super::recovery::mounted_below_path(&stage);
        ensure!(
            detached,
            "No se pudo desmontar la carpeta temporal {}. Se conserva el perfil original.",
            stage.display()
        );
        fs::remove_dir(&stage)?;
        let plan = match prepared {
            Ok(plan) => plan,
            Err(error) => {
                fs::remove_dir_all(&device)?;
                return Err(error.context("Migración cancelada. El perfil original está intacto"));
            }
        };

        // One atomic exchange leaves no gap in which a new profile can replace the old one.
        let backup = migration::private_dir(source.parent().unwrap(), ".aegis-backup-")?;
        if let Err(e) = plan
            .check_source(&source, self.id, env)
            .and_then(|_| migration::exchange(&source, &backup))
        {
            fs::remove_dir(&backup)?;
            fs::remove_dir_all(&device)?;
            return Err(e.context("No se sustituyó el perfil"));
        }
        if let Err(e) = self.commit(&plan, &backup) {
            // Never replace a new profile that has already received data.
            if migration::check_stopped(env, self.id).is_ok()
                && fs::read_dir(&source).is_ok_and(|mut dir| dir.next().is_none())
                && !super::recovery::mounted_below_path(&source)
                && migration::exchange(&source, &backup).is_ok()
            {
                fs::remove_dir(&backup)?;
                fs::remove_dir_all(&device)?;
                return Err(e.context("Se restauró el perfil original"));
            }
            return Err(e.context(format!(
                "Se conserva el original sin cifrar en {}",
                backup.display()
            )));
        }

        let finish = || -> Result<()> {
            register_in_plasmavaultrc_with_env(env, self.name, self.device, self.app)
                .map_err(anyhow::Error::msg)?;
            plan.check_source(&backup, self.id, env)?;
            ensure!(
                fs::read_dir(&source)?.next().is_none(),
                "Aparecieron datos nuevos fuera de la bóveda"
            );
            env.remove_path(&backup)?;
            ensure!(
                !backup.try_exists()?,
                "No se pudo eliminar la copia temporal"
            );
            Ok(())
        };
        if let Err(error) = finish() {
            return Err(error.context(format!(
                "Cifrado verificado. Revisa la copia sin cifrar en {}",
                backup.display()
            )));
        }
        if !links.is_empty() {
            strip_vault_entries_from_flatpak_override(self.id, env);
        }
        notify_kde_vault_daemon(env);
        let mut note = configure_launch(self.id, self.device, self.app, env).to_owned();
        if !links.is_empty() {
            note.push_str(&format!(
                " Enlaces importados de otras bóvedas · {}",
                links.len()
            ));
        }
        if plan.has_games() {
            note.push_str(" Los juegos están en ~/SteamLibrary.");
        }
        Ok(note)
    }

    fn mount(&self, stage: &Path) -> Result<()> {
        let input = Zeroizing::new(format!("{}\n", self.password));
        let out = self.env.run_cmd_with_stdin(
            "gocryptfs",
            &[
                "-q",
                &self.device.to_string_lossy(),
                &stage.to_string_lossy(),
            ],
            &input,
        )?;
        ensure!(
            out.success && is_path_mounted_with_env(stage, self.env),
            "No se pudo montar la bóveda temporal"
        );
        Ok(())
    }

    fn prepare(&self, stage: &Path, links: &[super::VaultSymlinkRef]) -> Result<Migration> {
        let input = Zeroizing::new(format!("{0}\n{0}\n", self.password));
        let init = self.env.run_cmd_with_stdin(
            "gocryptfs",
            &["-init", "-q", &self.device.to_string_lossy()],
            &input,
        )?;
        ensure!(init.success, "No se pudo inicializar gocryptfs");
        self.mount(stage)?;
        let copied = Migration::prepare(self.env, self.id, self.app, stage, links);
        ensure!(
            unmount_fuse_path_with_env(stage, self.env),
            "No se pudo desmontar la copia"
        );
        let plan = copied?;
        // Reopen the encrypted copy independently before touching the original.
        self.mount(stage)?;
        let checked = migration::verify(&self.env.resolve_path(stage), plan.encrypted);
        ensure!(
            unmount_fuse_path_with_env(stage, self.env),
            "No se pudo desmontar la copia verificada"
        );
        checked?;
        Ok(plan)
    }

    fn commit(&self, plan: &Migration, backup: &Path) -> Result<()> {
        plan.check_source(backup, self.id, self.env)?;
        wallet::store_vault_key_with_env(self.id, self.name, self.password, self.master, self.env)?;
        let saved = Zeroizing::new(wallet::get_vault_key_with_env(
            self.id,
            self.master,
            self.env,
        )?);
        ensure!(
            saved.as_deref() == Some(self.password),
            "No se pudo verificar la clave guardada"
        );
        Ok(())
    }
}
