//! Portable recovery copies use oo7's own encrypted format. Work on a private
//! copy, never re-key the source. Do not write decrypted keys or passwords.
use super::{
    SENTINEL_SERVICE, SERVICE_ATTR, keyring_file_path_with_env, save_index_with_env, unlock_file,
    write_lock,
};
use crate::env::SystemEnv;
use crate::l10n::tr;
use anyhow::{Context, Result, ensure};
use futures_lite::future::block_on;
use oo7::{Secret, file::UnlockedKeyring};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn validated_ids(ring: &UnlockedKeyring) -> Result<BTreeSet<String>> {
    let mut ids = BTreeSet::new();
    let mut sentinel = false;
    for item in block_on(ring.all_items())? {
        let item = item.map_err(|_| anyhow::anyhow!(tr("The copy contains a damaged entry.")))?;
        let attrs = item.attributes();
        match attrs.get("service").map(String::as_str) {
            Some(SENTINEL_SERVICE) if !sentinel => sentinel = true,
            Some(SERVICE_ATTR) => {
                let id = attrs
                    .get("vault_id")
                    .context(tr("The identifier of a vault is missing"))?;
                ensure!(
                    !id.is_empty()
                        && !id.contains('/')
                        && !id.chars().any(char::is_control)
                        && ids.insert(id.clone())
                        && !item.secret().as_bytes().is_empty(),
                    tr("The copy contains an empty key, or an invalid or repeated identifier")
                );
            }
            _ => anyhow::bail!(tr(
                "The file contains entries that do not belong to the wallet."
            )),
        }
    }
    ensure!(sentinel, tr("The identification of the wallet is missing."));
    Ok(ids)
}

fn read_copy(path: &Path) -> Result<Vec<u8>> {
    let meta = path
        .symlink_metadata()
        .context(tr("The wallet or the copy could not be found"))?;
    ensure!(
        meta.is_file() && meta.len() > 0 && meta.len() <= 64 * 1024 * 1024,
        tr("Select a valid wallet file of up to 64 MiB.")
    );
    Ok(fs::read(path)?)
}

fn rekey(bytes: &[u8], current: &str, new: &str) -> Result<(Vec<u8>, BTreeSet<String>)> {
    ensure!(
        !current.is_empty() && !new.is_empty(),
        tr("The keys cannot be empty.")
    );
    ensure!(
        current != new,
        tr("Use a recovery password different from the master key.")
    );
    let dir = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let path = dir.path().join("recovery.keyring");
    crate::local_file::replace(&path, bytes)?;
    let ring = unlock_file(&path, current)?;
    let original = validated_ids(&ring)?;
    ensure!(
        !original.is_empty(),
        tr("The wallet contains no vault keys.")
    );
    block_on(ring.change_secret(Secret::text(new)))?;
    drop(ring);
    let checked = unlock_file(&path, new)?;
    ensure!(
        validated_ids(&checked)? == original,
        tr("Not all the keys of the copy could be verified.")
    );
    Ok((fs::read(&path)?, original))
}

fn save_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)
        .context(tr("The copy could not be saved. Select a new file."))?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub fn export(env: &dyn SystemEnv, path: &Path, master: &str, recovery: &str) -> Result<usize> {
    let _lock = write_lock(env)?;
    let source = read_copy(&keyring_file_path_with_env(env))?;
    let (bytes, ids) = rekey(&source, master, recovery)?;
    ensure!(
        super::read_index(env)?.is_subset(&ids),
        tr("Keys of registered vaults are missing. Check the wallet.")
    );
    save_new(path, &bytes)?;
    ensure!(
        read_copy(path)? == bytes,
        tr("The written copy does not match the verified one.")
    );
    Ok(ids.len())
}

pub fn verify(path: &Path, recovery: &str) -> Result<usize> {
    ensure!(
        !recovery.is_empty(),
        tr("The recovery password cannot be empty.")
    );
    let bytes = read_copy(path)?;
    let dir = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let staged = dir.path().join("verify.keyring");
    crate::local_file::replace(&staged, &bytes)?;
    let ring = unlock_file(&staged, recovery)?;
    let ids = validated_ids(&ring)?;
    ensure!(!ids.is_empty(), tr("The copy contains no keys."));
    Ok(ids.len())
}

pub struct Restored {
    pub count: usize,
    pub previous: Option<PathBuf>,
}

pub fn restore(
    env: &dyn SystemEnv,
    path: &Path,
    recovery: &str,
    master: &str,
    replace: bool,
) -> Result<Restored> {
    let _lock = write_lock(env)?;
    let target = keyring_file_path_with_env(env);
    ensure!(
        !target.is_symlink(),
        tr("The path of the wallet is a symbolic link.")
    );
    let exists = target.try_exists()?;
    ensure!(
        !exists || replace,
        tr("A wallet already exists. Confirm its replacement to continue.")
    );
    let (bytes, ids) = rekey(&read_copy(path)?, recovery, master)?;
    let index = super::read_index(env)?;
    ensure!(
        index.is_subset(&ids),
        tr(
            "The copy does not include all the registered vaults. The wallet has not been replaced."
        )
    );
    let parent = target.parent().unwrap();
    fs::create_dir_all(parent)?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    let previous = if exists {
        let old = fs::read(&target)?;
        let mut saved = tempfile::Builder::new()
            .prefix("anterior-")
            .suffix(".keyring")
            .tempfile_in(parent)?;
        saved.write_all(&old)?;
        saved.as_file().sync_all()?;
        let (_, previous) = saved.keep()?;
        File::open(parent)?.sync_all()?;
        ensure!(
            fs::read(&target)? == old,
            tr("The wallet was modified during the recovery.")
        );
        crate::local_file::replace(&target, &bytes)?;
        Some(previous)
    } else {
        save_new(&target, &bytes)?;
        None
    };
    let finish = || -> Result<()> {
        File::open(parent)?.sync_all()?;
        ensure!(
            read_copy(&target)? == bytes,
            tr("The restored file could not be verified")
        );
        save_index_with_env(&ids, env)
    };
    if let Err(e) = finish() {
        if let Some(old) = &previous {
            fs::rename(old, &target)?;
        } else {
            fs::remove_file(&target)?;
        }
        return Err(e.context(tr(
            "The restoration could not be finished. The change was undone.",
        )));
    }
    Ok(Restored {
        count: ids.len(),
        previous,
    })
}
