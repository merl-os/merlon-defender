//! Check the bytes that will survive the transition, including empty directories
//! and symlinks. Never follow a symlink during a comparison.
use super::journal::{self, Journal};
use super::{VaultSymlinkRef, filesystem, format_bytes, recovery, runtime};
use crate::env::SystemEnv;
use crate::{l10n::tr, trf};
use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{CWD, RenameFlags, renameat_with};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Snapshot([u8; 32]);

pub(super) fn snapshot(root: &Path) -> Result<Snapshot> {
    let mut digest = Sha256::new();
    let mut pending = vec![root.to_owned()];
    let mut buffer = vec![0u8; 128 * 1024];
    while let Some(path) = pending.pop() {
        let rel = path.strip_prefix(root)?.as_os_str().as_encoded_bytes();
        digest.update((rel.len() as u64).to_le_bytes());
        digest.update(rel);
        let meta = path.symlink_metadata()?;
        if meta.is_dir() {
            digest.update(b"d");
            let mut entries = fs::read_dir(&path)?
                .map(|entry| entry.map(|e| e.path()))
                .collect::<std::io::Result<Vec<_>>>()?;
            entries.sort_unstable();
            pending.extend(entries);
        } else if meta.is_symlink() {
            digest.update(b"l");
            let target = fs::read_link(path)?;
            let bytes = target.as_os_str().as_encoded_bytes();
            digest.update((bytes.len() as u64).to_le_bytes());
            digest.update(bytes);
        } else if meta.is_file() {
            digest.update(b"f");
            digest.update(meta.len().to_le_bytes());
            let mut file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
                .open(&path)?;
            let mut total = 0;
            loop {
                let read = file.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                total += read as u64;
                digest.update(&buffer[..read]);
            }
            let after = file.metadata()?;
            ensure!(
                total == meta.len()
                    && after.ino() == meta.ino()
                    && after.dev() == meta.dev()
                    && after.ctime() == meta.ctime()
                    && after.ctime_nsec() == meta.ctime_nsec(),
                tr("A file changed during the check")
            );
        } else {
            bail!(tr(
                "A special file of the profile cannot be verified. Close the application before continuing."
            ));
        }
    }
    Ok(Snapshot(digest.finalize().into()))
}

pub(super) fn check_stopped(env: &dyn SystemEnv, id: &str) -> Result<()> {
    runtime::require_stopped(env, id, || {
        tr("The application was opened during the migration. Close it before trying again.").into()
    })
    .map_err(anyhow::Error::msg)
}

pub(super) fn verify(path: &Path, original: Snapshot) -> Result<()> {
    ensure!(
        snapshot(path)? == original,
        tr("The contents of the profile changed or the copy is incomplete")
    );
    Ok(())
}

pub(super) fn exchange(left: &Path, right: &Path) -> Result<()> {
    renameat_with(CWD, left, CWD, right, RenameFlags::EXCHANGE)
        .context(tr("The folders could not be exchanged atomically"))
}

pub(super) fn private_dir(parent: &Path, prefix: &str) -> Result<PathBuf> {
    fs::create_dir_all(parent)?;
    // No implicit cleanup. A directory can hold an active mount or the only
    // intact original when a later operation fails.
    Ok(tempfile::Builder::new()
        .prefix(prefix)
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?
        .keep())
}

fn copy(src: &Path, dst: &Path, env: &dyn SystemEnv) -> Result<()> {
    let source = env.resolve_path(src);
    let from = if source.is_dir() {
        src.join(".")
    } else {
        src.to_owned()
    };
    let out = env.run_cmd(
        "cp",
        &[
            "-a",
            from.to_str().context(tr("Invalid source path"))?,
            dst.to_str().context(tr("Invalid destination path"))?,
        ],
    )?;
    ensure!(
        out.success,
        trf!(
            "The profile could not be copied. {error}",
            error = out.stderr.trim()
        )
    );
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Migration {
    source: Snapshot,
    pub encrypted: Snapshot,
    games: Option<(PathBuf, Snapshot)>,
}

impl Migration {
    pub fn prepare(
        env: &dyn SystemEnv,
        id: &str,
        source: &Path,
        staging: &Path,
        links: &[VaultSymlinkRef],
        journal: &mut Journal,
    ) -> Result<Self> {
        let src = env.resolve_path(source);
        let dst = env.resolve_path(staging);
        let before = snapshot(&src)?;
        copy(source, staging, env)?;
        verify(&dst, before)?;
        for link in links {
            let from = env.resolve_path(&link.target);
            let dest = dst.join(&link.rel_path);
            let contents = snapshot(&from)?;
            ensure!(
                fs::read_link(&dest)? == link.target,
                tr("The target of the link has changed")
            );
            fs::remove_file(&dest)?;
            if from.is_dir() {
                fs::create_dir(&dest)?;
            }
            copy(&link.target, &staging.join(&link.rel_path), env)?;
            verify(&dest, contents)?;
        }
        filesystem::rewrite_internal_vault_symlinks(&dst, links)?;
        // Only alter the staged copy. The original Steam profile is kept
        // intact until both the vault and the external library are verified.
        let games = if moves_games(env, id, staging, journal.state.library)? {
            Some(externalize_games(env, staging, journal)?)
        } else {
            None
        };
        let encrypted = if links.is_empty() && games.is_none() {
            before
        } else {
            snapshot(&dst)?
        };
        Ok(Self {
            source: before,
            encrypted,
            games,
        })
    }

    pub fn check_source(&self, source: &Path, id: &str, env: &dyn SystemEnv) -> Result<()> {
        ensure!(
            !recovery::mounted_below_path(source),
            tr("There is an active mount inside the profile")
        );
        verify(source, self.source)?;
        if let Some((library, expected)) = &self.games {
            verify(library, *expected)?;
        }
        check_stopped(env, id)
    }

    pub fn has_games(&self) -> bool {
        self.games.is_some()
    }
}

const STEAM_GAMES: &str = "data/Steam/steamapps";

/// Whether the installed games go to a library outside the vault. `library` is the inode of
/// the one that an interrupted attempt created, which can be completed.
fn moves_games(
    env: &dyn SystemEnv,
    id: &str,
    profile: &Path,
    library: Option<u64>,
) -> Result<bool> {
    let home = env.home_dir();
    let games = env.resolve_path(&profile.join(STEAM_GAMES));
    if id != "com.valvesoftware.Steam"
        || !filesystem::dir_is_non_empty(&games.join("common"))
        || games.canonicalize()? != games
    {
        return Ok(false);
    }
    let dest = env.resolve_path(&home.join("SteamLibrary"));
    if library.is_some() && journal::inode(&dest).ok() == library {
        return Ok(true);
    }
    Ok(dest.symlink_metadata().is_err()
        && !env
            .read_file(&home.join(".local/share/flatpak/overrides/com.valvesoftware.Steam"))
            .unwrap_or_default()
            .contains("SteamLibrary"))
}

/// Refuses to start when the encrypted copy would not fit next to the original.
pub(super) fn require_space(
    env: &dyn SystemEnv,
    id: &str,
    source: &Path,
    links: &[VaultSymlinkRef],
    destination: &Path,
    library: Option<u64>,
) -> Result<()> {
    let mut bytes = tree_size(&env.resolve_path(source))?;
    for link in links {
        bytes += tree_size(&env.resolve_path(&link.target))?;
    }
    // Games are copied into the vault first and then to their library.
    if moves_games(env, id, source, library)? {
        bytes += tree_size(&env.resolve_path(&source.join(STEAM_GAMES)))?;
    }
    let needed = bytes + bytes / 20 + SPARE_BYTES;
    let free = env.free_space(destination)?;
    ensure!(
        free >= needed,
        trf!(
            "There is no space to encrypt without touching the original. {needed} free are needed and {free} are left.",
            needed = format_bytes(needed),
            free = format_bytes(free)
        )
    );
    Ok(())
}

/// Room left for the rest of the system, on top of the encryption overhead.
const SPARE_BYTES: u64 = 256 * 1024 * 1024;

fn tree_size(root: &Path) -> Result<u64> {
    let mut total = 0;
    let mut pending = vec![root.to_owned()];
    while let Some(path) = pending.pop() {
        let Ok(meta) = path.symlink_metadata() else {
            continue;
        };
        if meta.is_dir() {
            for entry in fs::read_dir(&path)? {
                pending.push(entry?.path());
            }
        } else if meta.is_file() {
            total += meta.len();
        }
    }
    Ok(total)
}

/// Makes the copy durable, so that a power cut cannot lose it after the original is removed.
pub(super) fn sync(path: &Path) -> Result<()> {
    rustix::fs::syncfs(fs::File::open(path)?).context(tr("The copy could not be saved to the disk"))
}

fn externalize_games(
    env: &dyn SystemEnv,
    staging: &Path,
    journal: &mut Journal,
) -> Result<(PathBuf, Snapshot)> {
    let dest = env.home_dir().join("SteamLibrary");
    let real_dest = env.resolve_path(&dest);
    let games = staging.join(STEAM_GAMES);
    let real_games = env.resolve_path(&games);
    let contents = snapshot(&real_games)?;
    if journal.state.library.is_none() || journal::inode(&real_dest).ok() != journal.state.library {
        fs::create_dir(&real_dest)?;
        journal.state.library = Some(journal::inode(&real_dest)?);
        journal.save()?;
    }
    copy(&games, &dest, env)?;
    verify(&real_dest, contents)
        .with_context(|| trf!("Check the folder {path}", path = real_dest.display()))?;
    fs::remove_dir_all(&real_games)?;
    symlink(&dest, &real_games)?;
    let result = env.run_cmd(
        "flatpak",
        &[
            "override",
            "--user",
            &format!("--filesystem={}", dest.display()),
            "com.valvesoftware.Steam",
        ],
    )?;
    ensure!(result.success, tr("The Steam library could not be set up"));
    sync(&real_dest)?;
    Ok((real_dest, contents))
}
