//! Records a migration on disk so that an interruption can be completed or undone.
//! It stores folder names and fingerprints, never keys. While it exists, its folder
//! stays locked by the process that is migrating the application.
use super::MigrationStatus;
use super::filesystem::{dir_is_non_empty, unmount_fuse_path_with_env};
use super::migration::Migration;
use super::plasma::is_path_mounted_with_env;
use crate::env::SystemEnv;
use crate::{l10n::tr, trf};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(super) const BACKUP_PREFIX: &str = ".aegis-backup-";
const STAGE_PREFIX: &str = "stage-";
const STATE: &str = "state.json";

#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct State {
    /// Inode of the vault folder created by this migration. Any other folder is left alone.
    pub device: Option<u64>,
    /// Inode of the Steam library created by this migration.
    pub library: Option<u64>,
    /// Set once the vault is verified and its key is stored, right before replacing the profile.
    pub swap: Option<Swap>,
    /// The original is no longer needed and its removal may have started.
    pub cleaning: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Swap {
    /// Folder next to the profile that receives the original.
    pub backup: String,
    pub plan: Migration,
    /// The profile linked to other vaults, whose Flatpak permissions are no longer needed.
    pub imported: usize,
}

pub(super) struct Journal {
    path: PathBuf,
    real: PathBuf,
    pub state: State,
    _lock: fs::File,
}

fn location(env: &dyn SystemEnv, id: &str) -> PathBuf {
    env.home_dir()
        .join(".local/share/plasma-vault")
        .join(format!(".migration-{id}"))
}

/// Distinguishes a migration in progress from one that was cut short.
pub(super) fn status(env: &dyn SystemEnv, id: &str) -> MigrationStatus {
    let Ok(dir) = fs::File::open(env.resolve_path(&location(env, id))) else {
        return MigrationStatus::None;
    };
    match dir.try_lock_shared() {
        Ok(()) => MigrationStatus::Interrupted,
        Err(_) => MigrationStatus::Running,
    }
}

pub(super) fn inode(path: &Path) -> Result<u64> {
    Ok(path.symlink_metadata()?.ino())
}

impl Journal {
    /// Takes over an interrupted migration, if there is one.
    pub fn open(env: &dyn SystemEnv, id: &str) -> Result<Option<Self>> {
        let path = location(env, id);
        let real = env.resolve_path(&path);
        if !real.try_exists()? {
            return Ok(None);
        }
        let lock = lock(&real)?;
        let file = real.join(STATE);
        let state: State = if file.try_exists()? {
            serde_json::from_slice(&fs::read(&file)?).with_context(|| {
                trf!(
                    "The state of the encryption could not be read in {path}",
                    path = file.display()
                )
            })?
        } else {
            State::default()
        };
        if let Some(swap) = &state.swap {
            ensure!(
                swap.backup.starts_with(BACKUP_PREFIX) && !swap.backup.contains('/'),
                tr("The state of the encryption is not valid")
            );
        }
        Ok(Some(Self {
            path,
            real,
            state,
            _lock: lock,
        }))
    }

    pub fn create(env: &dyn SystemEnv, id: &str) -> Result<Self> {
        let path = location(env, id);
        let real = env.resolve_path(&path);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&real)
            .context(tr("Another process is encrypting this application"))?;
        let journal = Self {
            _lock: lock(&real)?,
            path,
            real,
            state: State::default(),
        };
        journal.save()?;
        Ok(journal)
    }

    pub fn save(&self) -> Result<()> {
        crate::local_file::replace(&self.real.join(STATE), &serde_json::to_vec(&self.state)?)
            .context(tr("The state of the encryption could not be saved"))
    }

    /// Whether the original already left its place. Before that, it is always safe to start over.
    pub fn switched(&self, profiles: &Path) -> bool {
        self.state.cleaning
            || self.state.swap.as_ref().is_some_and(|swap| {
                let backup = profiles.join(&swap.backup);
                !backup.exists() || dir_is_non_empty(&backup)
            })
    }

    /// Creates a private mount point to fill and check the vault. Each one has its own name, so
    /// a mount that an interrupted attempt left halfway can never land on it.
    pub fn stage(&self) -> Result<PathBuf> {
        let stage = super::migration::private_dir(&self.real, STAGE_PREFIX)?;
        Ok(self
            .path
            .join(stage.file_name().context(tr("Invalid path"))?))
    }

    /// Closes the private mounts. Never deletes what they contain.
    pub fn detach(&self, env: &dyn SystemEnv) -> Result<()> {
        for entry in fs::read_dir(&self.real)? {
            let name = entry?.file_name();
            if !name.to_string_lossy().starts_with(STAGE_PREFIX) {
                continue;
            }
            let real = self.real.join(&name);
            unmount(&self.path.join(&name), env)?;
            ensure!(
                !super::recovery::mounted_below_path(&real),
                trf!(
                    "There is a mount inside the temporary folder {path}",
                    path = real.display()
                )
            );
            fs::remove_dir(&real)?;
        }
        Ok(())
    }

    /// Forgets the migration unless a later attempt still has to reuse the Steam library.
    pub fn release(self) -> Result<Option<Self>> {
        if self.state.library.is_some() {
            self.save()?;
            return Ok(Some(self));
        }
        self.close()?;
        Ok(None)
    }

    pub fn close(self) -> Result<()> {
        // An interrupted save leaves its temporary file next to the state.
        for entry in fs::read_dir(&self.real)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                fs::remove_file(entry.path())?;
            }
        }
        fs::remove_dir(&self.real)?;
        Ok(())
    }
}

/// Unmounts a private folder. The `cp` of an interrupted attempt outlives it for a while and
/// keeps the mount busy, as an indexer can do at any time.
pub(super) fn unmount(stage: &Path, env: &dyn SystemEnv) -> Result<()> {
    for _ in 0..40 {
        if !is_path_mounted_with_env(stage, env)
            || (unmount_fuse_path_with_env(stage, env) && !is_path_mounted_with_env(stage, env))
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    anyhow::bail!(trf!(
        "The temporary folder {path} is still in use. Wait for the previous copy to finish and try again",
        path = stage.display()
    ))
}

/// The inventory holds a shared lock for an instant, so a busy folder deserves a few attempts.
fn lock(dir: &Path) -> Result<fs::File> {
    let file = fs::File::open(dir)?;
    for _ in 0..10 {
        if file.try_lock().is_ok() {
            ensure!(
                inode(dir).ok() == Some(file.metadata()?.ino()),
                tr("The encryption of this application has just finished")
            );
            return Ok(file);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    anyhow::bail!(tr("This application is already being encrypted"))
}
