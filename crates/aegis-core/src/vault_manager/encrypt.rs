use super::creation::prompt_password_with_env;
use super::filesystem::{
    dir_is_non_empty, find_external_vault_symlinks, strip_vault_entries_from_flatpak_override,
};
use super::inventory::list_briefly;
use super::journal::{self, Journal, Swap};
use super::launchers::configure_launch;
use super::migration::{self, Migration};
use super::plasma::is_path_mounted_with_env;
use super::registration::{notify_kde_vault_daemon, register_in_plasmavaultrc_with_env};
use super::validation::validate_flatpak_id;
use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::wallet;
use crate::{l10n::tr, trf};
use anyhow::{Context, Result, ensure};
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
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

    let friendly_name = list_briefly(&AegisConfig::load_with_env(env), env)
        .into_iter()
        .find(|a| a.app_id == app_id)
        .map(|a| a.name)
        .unwrap_or_else(|| app_id.rsplit('.').next().unwrap_or(app_id).to_string());

    // 2. Refuse if the Flatpak is currently running
    if let Err(message) = super::runtime::require_stopped(env, app_id, || {
        trf!(
            "Close {app} ({id}) before encrypting its data.",
            app = friendly_name,
            id = app_id
        )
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

    let encryption = Encryption {
        id: app_id,
        name: &vault_display_name,
        env,
        app: &app_dir,
        device: &enc_dir,
    };
    let finished = |result: Result<String>| ActionOutcome {
        action_id: format!("vault-encrypt-{app_id}"),
        success: result.is_ok(),
        message: match result {
            Ok(note) => trf!("Data of {app} encrypted. {note}", app = friendly_name, note),
            Err(error) => format!("{error:#}"),
        },
    };

    // 3. An interrupted migration is completed or undone before anything else
    let mut journal = match Journal::open(env, app_id) {
        Ok(journal) => journal,
        Err(e) => return finished(Err(e)),
    };
    if let Some(pending) = journal.take() {
        if pending.switched(&env.resolve_path(&home.join(".var/app"))) {
            if pending.state.cleaning {
                return finished(encryption.complete(pending));
            }
            let master = match master_password(password_override, app_id, &friendly_name, env) {
                Ok(password) => password,
                Err(e) => return finished(Err(e)),
            };
            return finished(encryption.resume(pending, &master));
        }
        // The original never moved, so the partial copy is worthless.
        journal = match encryption.discard(pending) {
            Ok(rest) => rest,
            Err(e) => return finished(Err(e)),
        };
    }

    // 4. Idempotent path: direct vault already initialized -> ensure registration + launcher wrap
    if env.path_exists(&enc_dir.join("gocryptfs.conf")) {
        if !super::registration::is_registered_with_env(env, &enc_dir, &app_dir)
            && !wallet::is_vault_in_wallet_with_env(app_id, env)
        {
            return finished(Err(anyhow::anyhow!(trf!(
                "There is an unfinished vault, or one with another key, in {path}. The data of {app} is still unencrypted. Move that folder elsewhere and try again.",
                path = enc_dir.display(),
                app = friendly_name
            ))));
        }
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
            message: tr("The profile must be a local folder without active mounts.").into(),
        };
    }
    // 5. Detect any external ~/Vaults/<Name>/... symlinks to migrate seamlessly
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
                message: trf!(
                    "Open the vault “{name}” to import the data of {app}.",
                    name = link.vault_name,
                    app = friendly_name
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

    // 6. Check that the copy fits, and only then ask for the password
    let library = journal.as_ref().and_then(|j| j.state.library);
    let base = enc_dir.parent().unwrap_or(&home);
    let fits = fs::create_dir_all(env.resolve_path(base))
        .map_err(anyhow::Error::from)
        .and_then(|_| {
            migration::require_space(env, app_id, &app_dir, &external_vault_links, base, library)
        });
    if let Err(e) = fits {
        return finished(Err(e));
    }
    let master = match master_password(password_override, app_id, &friendly_name, env) {
        Ok(password) => password,
        Err(e) => return finished(Err(e)),
    };
    finished(encryption.run(journal, &external_vault_links, &master))
}

/// Obtains the Aegis master password and verifies it before any application file is touched.
fn master_password(
    password_override: Option<String>,
    app_id: &str,
    friendly_name: &str,
    env: &dyn SystemEnv,
) -> Result<Zeroizing<String>> {
    let wallet_exists = wallet::wallet_exists_with_env(env);
    let password = match password_override {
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
            prompt_password_with_env(&title, &prompt, !wallet_exists, env)
                .map_err(anyhow::Error::msg)?
        }
    };
    let password = Zeroizing::new(password);
    if wallet_exists {
        wallet::verify_master_password_with_env(&password, env)?;
    }
    Ok(password)
}

struct Encryption<'a> {
    id: &'a str,
    name: &'a str,
    env: &'a dyn SystemEnv,
    app: &'a Path,
    device: &'a Path,
}

impl Encryption<'_> {
    fn source(&self) -> PathBuf {
        self.env.resolve_path(self.app)
    }

    /// Encrypts the profile. `journal` comes from an earlier attempt that was undone.
    fn run(
        &self,
        journal: Option<Journal>,
        links: &[super::VaultSymlinkRef],
        master: &str,
    ) -> Result<String> {
        let mut journal = match journal {
            Some(journal) => journal,
            None => Journal::create(self.env, self.id)?,
        };
        match self.build(&mut journal, links, master) {
            Ok(_lock) => self.complete(journal),
            Err(error) => match self.discard(journal) {
                Ok(_) => {
                    Err(error.context(tr("Migration cancelled. The original profile is intact")))
                }
                Err(e) => Err(error.context(trf!(
                    "Migration cancelled. The original profile is intact. {error}",
                    error = format_args!("{e:#}")
                ))),
            },
        }
    }

    /// Fills and verifies the vault, and replaces the profile as the very last step.
    fn build(
        &self,
        journal: &mut Journal,
        links: &[super::VaultSymlinkRef],
        master: &str,
    ) -> Result<fs::File> {
        let env = self.env;
        let device = env.resolve_path(self.device);
        let source = self.source();
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&source)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&device)
            .with_context(|| {
                trf!(
                    "The vault cannot be created without overwriting data in {path}",
                    path = device.display()
                )
            })?;
        journal.state.device = Some(journal::inode(&device)?);
        journal.save()?;
        let lock = super::session::lock_device(&device).map_err(anyhow::Error::msg)?;
        let key = Zeroizing::new(wallet::generate_vault_key()?);
        let stage = journal.stage()?;
        let plan = self.prepare(journal, &stage, links, &key)?;
        journal.detach(env)?;

        // From here on the vault can be opened even if this process never comes back.
        self.store_key(&key, master)?;
        let switched =
            migration::sync(&device).and_then(|_| self.switch(journal, plan, &source, links.len()));
        if let Err(e) = switched {
            let _ = wallet::remove_vault_key_with_env(self.id, master, env);
            return Err(e);
        }
        Ok(lock)
    }

    /// One atomic exchange leaves no gap in which a new profile can replace the old one.
    fn switch(
        &self,
        journal: &mut Journal,
        plan: Migration,
        source: &Path,
        imported: usize,
    ) -> Result<()> {
        let profiles = source.parent().context(tr("Invalid profile path"))?;
        let backup = migration::private_dir(profiles, journal::BACKUP_PREFIX)?;
        let name = backup.file_name().and_then(|name| name.to_str());
        journal.state.swap = Some(Swap {
            backup: name.context(tr("Invalid copy path"))?.to_owned(),
            plan: plan.clone(),
            imported,
        });
        journal.save()?;
        plan.check_source(source, self.id, self.env)?;
        migration::exchange(source, &backup)
    }

    /// Removes an unfinished vault. The original profile must still be in its place.
    fn discard(&self, mut journal: Journal) -> Result<Option<Journal>> {
        journal.detach(self.env)?;
        if let Some(swap) = journal.state.swap.take() {
            journal.save()?;
            let backup = self.source().with_file_name(&swap.backup);
            if backup.try_exists()? {
                // Fails on purpose if it holds any data.
                fs::remove_dir(&backup)?;
            }
        }
        let device = self.env.resolve_path(self.device);
        match journal.state.device {
            Some(created) if device.try_exists()? => {
                ensure!(
                    journal::inode(&device)? == created,
                    trf!(
                        "The folder {path} does not belong to this encryption",
                        path = device.display()
                    )
                );
                fs::remove_dir_all(&device)?;
            }
            // Interrupted before taking note of the folder: only an empty one can be ours.
            None => drop(fs::remove_dir(&device)),
            _ => {}
        }
        journal.state.device = None;
        journal.release()
    }

    /// Continues after the original left its place, checking the vault again before trusting it.
    fn resume(&self, journal: Journal, master: &str) -> Result<String> {
        match self.recheck(&journal, master) {
            Ok(()) => self.complete(journal),
            Err(error) => Err(self.restore(journal, error)),
        }
    }

    fn recheck(&self, journal: &Journal, master: &str) -> Result<()> {
        let swap = journal
            .state
            .swap
            .as_ref()
            .context(tr("The destination is missing"))?;
        let key = wallet::get_vault_key_with_env(self.id, master, self.env)?
            .context(tr("The key of the vault is not in the wallet"))?;
        journal.detach(self.env)?;
        let stage = journal.stage()?;
        self.verify_vault(&stage, swap.plan.encrypted, &Zeroizing::new(key))?;
        journal.detach(self.env)
    }

    /// The vault is complete and its key is stored: put it into use and remove the original.
    fn complete(&self, mut journal: Journal) -> Result<String> {
        let env = self.env;
        let source = self.source();
        let swap = journal
            .state
            .swap
            .clone()
            .context(tr("The destination is missing"))?;
        let backup = source.with_file_name(&swap.backup);
        if !journal.state.cleaning {
            // The application may have kept writing to the folder that was moved away.
            if backup.try_exists()?
                && let Err(e) = swap.plan.check_source(&backup, self.id, env)
            {
                return Err(self.restore(journal, e));
            }
            journal.state.cleaning = true;
            journal.save()?;
        }
        let clean = || -> Result<()> {
            register_in_plasmavaultrc_with_env(env, self.name, self.device, self.app)
                .map_err(anyhow::Error::msg)?;
            env.remove_path(&backup)?;
            ensure!(!backup.try_exists()?, tr("Could not delete it"));
            Ok(())
        };
        if let Err(error) = clean() {
            return Err(error.context(trf!(
                "Encryption verified, but an unencrypted copy is left in {path}. Try again to delete it",
                path = backup.display()
            )));
        }
        journal.detach(env)?;
        journal.close()?;
        if swap.imported > 0 {
            strip_vault_entries_from_flatpak_override(self.id, env);
        }
        notify_kde_vault_daemon(env);
        let mut note = configure_launch(self.id, self.device, self.app, env).to_owned();
        if swap.imported > 0 {
            note.push_str(&trf!(
                " Links imported from other vaults · {n}",
                n = swap.imported
            ));
        }
        if swap.plan.has_games() {
            note.push_str(tr(" The games are in ~/SteamLibrary."));
        }
        if dir_is_non_empty(&source) && !is_path_mounted_with_env(self.app, env) {
            note.push_str(tr(
                " There are new files outside the vault. Review them from Vaults.",
            ));
        }
        Ok(note)
    }

    /// Puts the original back unless something else already took its place.
    fn restore(&self, journal: Journal, error: anyhow::Error) -> anyhow::Error {
        let Some(swap) = &journal.state.swap else {
            return error;
        };
        let source = self.source();
        let backup = source.with_file_name(&swap.backup);
        // Never replace a new profile that has already received data.
        let restored = migration::check_stopped(self.env, self.id).is_ok()
            && fs::read_dir(&source).is_ok_and(|mut dir| dir.next().is_none())
            && !super::recovery::mounted_below_path(&source)
            && migration::exchange(&source, &backup).is_ok();
        if !restored {
            return error.context(trf!(
                "The unencrypted original is kept in {path}",
                path = backup.display()
            ));
        }
        match self.discard(journal) {
            Ok(_) => error.context(tr("The original profile was restored")),
            Err(e) => error.context(trf!(
                "The original profile was restored. {error}",
                error = format_args!("{e:#}")
            )),
        }
    }

    fn mount(&self, stage: &Path, key: &str) -> Result<()> {
        let input = Zeroizing::new(format!("{key}\n"));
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
            tr("The temporary vault could not be mounted")
        );
        Ok(())
    }

    fn prepare(
        &self,
        journal: &mut Journal,
        stage: &Path,
        links: &[super::VaultSymlinkRef],
        key: &str,
    ) -> Result<Migration> {
        let input = Zeroizing::new(format!("{key}\n{key}\n"));
        let init = self.env.run_cmd_with_stdin(
            "gocryptfs",
            &["-init", "-q", &self.device.to_string_lossy()],
            &input,
        )?;
        ensure!(init.success, tr("gocryptfs could not be initialized"));
        self.mount(stage, key)?;
        let copied = Migration::prepare(self.env, self.id, self.app, stage, links, journal);
        journal::unmount(stage, self.env)?;
        let plan = copied?;
        // Reopen the encrypted copy independently before touching the original.
        self.verify_vault(stage, plan.encrypted, key)?;
        Ok(plan)
    }

    fn verify_vault(&self, stage: &Path, expected: migration::Snapshot, key: &str) -> Result<()> {
        self.mount(stage, key)?;
        let checked = migration::verify(&self.env.resolve_path(stage), expected);
        journal::unmount(stage, self.env)?;
        checked
    }

    fn store_key(&self, key: &str, master: &str) -> Result<()> {
        wallet::store_vault_key_with_env(self.id, self.name, key, master, self.env)?;
        let saved = Zeroizing::new(wallet::get_vault_key_with_env(self.id, master, self.env)?);
        ensure!(
            saved.as_deref() == Some(key),
            tr("The saved key could not be verified")
        );
        Ok(())
    }
}
