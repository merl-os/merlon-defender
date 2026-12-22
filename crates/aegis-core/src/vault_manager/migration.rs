//! Check the bytes that will survive the transition, including empty directories
//! and symlinks. Never follow a symlink during a comparison.
use super::{VaultSymlinkRef, filesystem, recovery, runtime};
use crate::env::SystemEnv;
use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{CWD, RenameFlags, renameat_with};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
                "Un archivo cambió durante la comprobación"
            );
        } else {
            bail!(
                "No se puede verificar un archivo especial del perfil. Cierra la aplicación antes de continuar."
            );
        }
    }
    Ok(Snapshot(digest.finalize().into()))
}

pub(super) fn check_stopped(env: &dyn SystemEnv, id: &str) -> Result<()> {
    runtime::require_stopped(env, id, || {
        "La aplicación se abrió durante la migración. Ciérrala antes de volver a intentarlo.".into()
    })
    .map_err(anyhow::Error::msg)
}

pub(super) fn verify(path: &Path, original: Snapshot) -> Result<()> {
    ensure!(
        snapshot(path)? == original,
        "El contenido del perfil cambió o la copia está incompleta"
    );
    Ok(())
}

pub(super) fn exchange(left: &Path, right: &Path) -> Result<()> {
    renameat_with(CWD, left, CWD, right, RenameFlags::EXCHANGE)
        .context("No se pudieron intercambiar las carpetas de forma atómica")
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
            from.to_str().context("Ruta de origen no válida")?,
            dst.to_str().context("Ruta de destino no válida")?,
        ],
    )?;
    ensure!(
        out.success,
        "No se pudo copiar el perfil. {}",
        out.stderr.trim()
    );
    Ok(())
}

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
                "El destino del enlace ha cambiado"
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
        let games = if id == "com.valvesoftware.Steam" {
            externalize_games(env, staging)?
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
            "Hay un montaje activo dentro del perfil"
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

fn externalize_games(env: &dyn SystemEnv, staging: &Path) -> Result<Option<(PathBuf, Snapshot)>> {
    let home = env.home_dir();
    let dest = home.join("SteamLibrary");
    let real_dest = env.resolve_path(&dest);
    let games = staging.join("data/Steam/steamapps");
    let real_games = env.resolve_path(&games);
    if real_dest.symlink_metadata().is_ok()
        || !filesystem::dir_is_non_empty(&real_games.join("common"))
        || real_games.canonicalize()? != real_games
        || env
            .read_file(&home.join(".local/share/flatpak/overrides/com.valvesoftware.Steam"))
            .unwrap_or_default()
            .contains("SteamLibrary")
    {
        return Ok(None);
    }
    let contents = snapshot(&real_games)?;
    fs::create_dir(&real_dest)?;
    copy(&games, &dest, env)?;
    verify(&real_dest, contents)?;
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
    ensure!(
        result.success,
        "No se pudo configurar la biblioteca de Steam"
    );
    Ok(Some((real_dest, contents)))
}
