//! Portable recovery copies use oo7's own encrypted format. Work on a private
//! copy, never re-key the source. Do not write decrypted keys or passwords.
use super::{
    SENTINEL_SERVICE, SERVICE_ATTR, keyring_file_path_with_env, save_index_with_env, unlock_file,
    write_lock,
};
use crate::env::SystemEnv;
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
        let item = item.map_err(|_| anyhow::anyhow!("La copia contiene una entrada dañada."))?;
        let attrs = item.attributes();
        match attrs.get("service").map(String::as_str) {
            Some(SENTINEL_SERVICE) if !sentinel => sentinel = true,
            Some(SERVICE_ATTR) => {
                let id = attrs
                    .get("vault_id")
                    .context("Falta el identificador de una bóveda")?;
                ensure!(
                    !id.is_empty()
                        && !id.contains('/')
                        && !id.chars().any(char::is_control)
                        && ids.insert(id.clone())
                        && !item.secret().as_bytes().is_empty(),
                    "La copia contiene una clave vacía o un identificador no válido o repetido"
                );
            }
            _ => anyhow::bail!("El archivo contiene entradas ajenas a la cartera de Aegis."),
        }
    }
    ensure!(sentinel, "Falta la identificación de la cartera.");
    Ok(ids)
}

fn read_copy(path: &Path) -> Result<Vec<u8>> {
    let meta = path
        .symlink_metadata()
        .context("No se pudo localizar la cartera o la copia")?;
    ensure!(
        meta.is_file() && meta.len() > 0 && meta.len() <= 64 * 1024 * 1024,
        "Selecciona un archivo de cartera válido de hasta 64 MiB."
    );
    Ok(fs::read(path)?)
}

fn rekey(bytes: &[u8], current: &str, new: &str) -> Result<(Vec<u8>, BTreeSet<String>)> {
    ensure!(
        !current.is_empty() && !new.is_empty(),
        "Las claves no pueden estar vacías."
    );
    ensure!(
        current != new,
        "Utiliza una contraseña de recuperación diferente de la clave maestra."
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
        "La cartera no contiene claves de bóvedas."
    );
    block_on(ring.change_secret(Secret::text(new)))?;
    drop(ring);
    let checked = unlock_file(&path, new)?;
    ensure!(
        validated_ids(&checked)? == original,
        "No se pudieron verificar todas las claves de la copia."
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
        .context("No se pudo guardar la copia. Selecciona un archivo nuevo.")?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub fn export(env: &dyn SystemEnv, path: &Path, master: &str, recovery: &str) -> Result<usize> {
    let _lock = write_lock(env)?;
    let source = read_copy(&keyring_file_path_with_env(env))?;
    let (bytes, ids) = rekey(&source, master, recovery)?;
    ensure!(
        super::read_index(env)?.is_subset(&ids),
        "Faltan claves de las bóvedas registradas. Revisa la cartera."
    );
    save_new(path, &bytes)?;
    ensure!(
        read_copy(path)? == bytes,
        "La copia escrita no coincide con la verificada."
    );
    Ok(ids.len())
}

pub fn verify(path: &Path, recovery: &str) -> Result<usize> {
    ensure!(
        !recovery.is_empty(),
        "La contraseña de recuperación no puede estar vacía."
    );
    let bytes = read_copy(path)?;
    let dir = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let staged = dir.path().join("verify.keyring");
    crate::local_file::replace(&staged, &bytes)?;
    let ring = unlock_file(&staged, recovery)?;
    let ids = validated_ids(&ring)?;
    ensure!(!ids.is_empty(), "La copia no contiene claves.");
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
        "La ruta de la cartera es un enlace simbólico."
    );
    let exists = target.try_exists()?;
    ensure!(
        !exists || replace,
        "Ya existe una cartera. Confirma su sustitución para continuar."
    );
    let (bytes, ids) = rekey(&read_copy(path)?, recovery, master)?;
    let index = super::read_index(env)?;
    ensure!(
        index.is_subset(&ids),
        "La copia no incluye todas las bóvedas registradas. No se ha sustituido la cartera."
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
            "La cartera se modificó durante la recuperación."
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
            "No se pudo verificar el archivo restaurado"
        );
        save_index_with_env(&ids, env)
    };
    if let Err(e) = finish() {
        if let Some(old) = &previous {
            fs::rename(old, &target)?;
        } else {
            fs::remove_file(&target)?;
        }
        return Err(e.context("No se pudo finalizar la restauración. Se deshizo el cambio."));
    }
    Ok(Restored {
        count: ids.len(),
        previous,
    })
}
