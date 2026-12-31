//! Per-privilege write-ahead manifest for bootstrap's configuration files.
//! Only the original is backed up. Later runs update the installed fingerprint.
use super::ExecutedStep;
use crate::env::SystemEnv;
use crate::{
    l10n::{mark, tr},
    trf,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, Permissions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::path::{Component, Path, PathBuf};

#[derive(Serialize, Deserialize)]
enum State {
    Missing,
    Link(PathBuf),
    File {
        data: Vec<u8>,
        mode: u32,
        uid: u32,
        gid: u32,
    },
}

impl State {
    fn read(path: &Path) -> Result<Self> {
        let meta = match path.symlink_metadata() {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Self::Missing),
            Err(e) => return Err(e.into()),
        };
        if meta.is_symlink() {
            return Ok(Self::Link(fs::read_link(path)?));
        }
        ensure!(
            meta.is_file() && meta.nlink() == 1,
            trf!(
                "Not an independent regular file: {path}",
                path = path.display()
            )
        );
        Ok(Self::File {
            data: fs::read(path)?,
            mode: meta.mode() & 0o7777,
            uid: meta.uid(),
            gid: meta.gid(),
        })
    }

    fn digest(&self) -> Result<[u8; 32]> {
        Ok(Sha256::digest(serde_json::to_vec(self)?).into())
    }

    fn restore(&self, path: &Path) -> Result<()> {
        let parent = path.parent().context(tr("Path without a directory"))?;
        match self {
            Self::Missing => fs::remove_file(path)?,
            Self::Link(target) => {
                let staging = tempfile::tempdir_in(parent)?;
                let link = staging.path().join("link");
                symlink(target, &link)?;
                fs::rename(link, path)?;
            }
            Self::File {
                data,
                mode,
                uid,
                gid,
            } => {
                let mut file = tempfile::NamedTempFile::new_in(parent)?;
                file.write_all(data)?;
                let meta = file.as_file().metadata()?;
                if meta.uid() != *uid || meta.gid() != *gid {
                    chown(file.path(), Some(*uid), Some(*gid))?;
                }
                file.as_file()
                    .set_permissions(Permissions::from_mode(*mode))?;
                file.as_file().sync_all()?;
                file.persist(path)?;
            }
        }
        File::open(parent)?.sync_all()?;
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct Record {
    original: State,
    installed: [u8; 32],
}

struct Manifest {
    path: PathBuf,
    records: BTreeMap<PathBuf, Record>,
    directory: File,
}

fn regular_path(env: &dyn SystemEnv, path: &Path, user: bool, create: bool) -> Result<PathBuf> {
    let base = if user {
        env.home_dir()
    } else {
        PathBuf::from("/etc")
    };
    ensure!(
        path.starts_with(&base) && path != base && path.is_absolute(),
        trf!(
            "Path outside the scope of the bootstrap: {path}",
            path = path.display()
        )
    );
    ensure!(
        !user || !super::privileged(),
        tr("The user phase cannot run as root")
    );
    checked_path(env, path, create)
}

// Walk from the selected root, rejecting symlinks before creating each directory.
// Privileged writes are confined to directories controlled by root.
fn checked_path(env: &dyn SystemEnv, path: &Path, create: bool) -> Result<PathBuf> {
    let mut full = env.root().to_path_buf();
    if super::privileged() {
        let root = full.symlink_metadata()?;
        ensure!(
            root.is_dir() && root.uid() == 0 && root.mode() & 0o022 == 0,
            tr("The target root is not controlled by the administrator")
        );
    }
    let mut parts = path.strip_prefix("/")?.components().peekable();
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else {
            bail!(trf!("Invalid path: {path}", path = path.display()))
        };
        full.push(name);
        if parts.peek().is_none() {
            break;
        }
        let metadata = match full.symlink_metadata() {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound && create => {
                fs::create_dir(&full)?;
                full.symlink_metadata()?
            }
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        ensure!(
            metadata.is_dir(),
            trf!(
                "Unsafe directory or symbolic link: {path}",
                path = full.display()
            )
        );
        if super::privileged() {
            ensure!(
                metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
                trf!(
                    "Directory not controlled by root: {path}",
                    path = full.display()
                )
            );
        }
    }
    Ok(full)
}

impl Manifest {
    fn open(env: &dyn SystemEnv, user: bool, create: bool) -> Result<Option<Self>> {
        ensure!(
            !user || !super::privileged(),
            tr("User manifest not accessible from root")
        );
        let file = if user {
            env.home_dir()
                .join(".local/state/aegis/bootstrap/manifest.json")
        } else {
            PathBuf::from("/var/lib/aegis/bootstrap/manifest.json")
        };
        let path = checked_path(env, &file, create)?;
        let dir = path.parent().context(tr("Manifest without a directory"))?;
        if !create && !dir.try_exists()? {
            return Ok(None);
        }
        let directory = File::open(dir)?;
        if create {
            directory.set_permissions(Permissions::from_mode(0o700))?;
        }
        directory.lock()?;
        let records = match State::read(&path)? {
            State::Missing if !create => return Ok(None),
            State::Missing => BTreeMap::new(),
            State::File {
                data, mode, uid, ..
            } => {
                ensure!(
                    mode & 0o077 == 0 && uid == directory.metadata()?.uid(),
                    trf!(
                        "Unsafe owner or permissions in {path}",
                        path = path.display()
                    )
                );
                serde_json::from_slice(&data).context(tr("Damaged bootstrap manifest"))?
            }
            State::Link(_) => bail!(tr("The manifest cannot be a symbolic link")),
        };
        Ok(Some(Self {
            path,
            records,
            directory,
        }))
    }

    fn save(&self) -> Result<()> {
        if self.records.is_empty() {
            fs::remove_file(&self.path)?;
        } else {
            let mut temp = tempfile::NamedTempFile::new_in(self.path.parent().unwrap())?;
            temp.as_file()
                .set_permissions(Permissions::from_mode(0o600))?;
            serde_json::to_writer(&mut temp, &self.records)?;
            temp.as_file().sync_all()?;
            temp.persist(&self.path)?;
        }
        self.directory.sync_all()?;
        Ok(())
    }
}

pub(super) fn write_managed(
    env: &dyn SystemEnv,
    path: &Path,
    content: &str,
    mode: u32,
    dry_run: bool,
) -> Result<bool> {
    write(env, path, Some((content, mode)), false, dry_run)
}

pub(super) fn write_if_missing(
    env: &dyn SystemEnv,
    path: &Path,
    content: &str,
    mode: u32,
    dry_run: bool,
) -> Result<bool> {
    write(env, path, Some((content, mode)), true, dry_run)
}

pub(super) fn install_resolver(env: &dyn SystemEnv) -> Result<bool> {
    write(env, Path::new("/etc/resolv.conf"), None, false, false)
}

fn write(
    env: &dyn SystemEnv,
    path: &Path,
    file: Option<(&str, u32)>,
    missing_only: bool,
    dry_run: bool,
) -> Result<bool> {
    let user = !path.starts_with("/etc");
    if dry_run {
        // A non-root plan cannot inspect protected directories such as /etc/wireguard.
        // Leave verification of the actual file and its parents to the applying phase.
        return Ok(true);
    }
    let target = regular_path(env, path, user, true)?;
    let mut manifest =
        Manifest::open(env, user, true)?.context(tr("The manifest could not be opened"))?;
    let before = State::read(&target)?;
    let desired = if let Some((content, mode)) = file {
        ensure!(
            !matches!(before, State::Link(_)),
            trf!("The link {path} is not overwritten", path = path.display())
        );
        let mode = if let State::File {
            data, mode: old, ..
        } = &before
        {
            if missing_only || data == content.as_bytes() {
                return Ok(false);
            }
            // Never make existing private configuration readable by more users.
            mode & old
        } else {
            mode
        };
        // Capture the actual owner and group of a new file, including setgid parents.
        let staged = tempfile::NamedTempFile::new_in(target.parent().unwrap())?;
        let meta = staged.as_file().metadata()?;
        State::File {
            data: content.as_bytes().to_vec(),
            mode,
            uid: meta.uid(),
            gid: meta.gid(),
        }
    } else {
        State::Link("../run/systemd/resolve/stub-resolv.conf".into())
    };
    let installed = desired.digest()?;
    let current = before.digest()?;
    if current == installed {
        return Ok(false);
    }
    if let Some(record) = manifest.records.get_mut(path) {
        ensure!(
            record.installed == current || record.original.digest()? == current,
            trf!(
                "The local changes in {path} are kept",
                path = path.display()
            )
        );
        record.installed = installed;
    } else {
        manifest.records.insert(
            path.to_owned(),
            Record {
                original: before,
                installed,
            },
        );
    }
    manifest.save()?;
    ensure!(
        State::read(&target)?.digest()? == current,
        trf!(
            "The file changed before writing {path}",
            path = path.display()
        )
    );
    desired
        .restore(&target)
        .with_context(|| trf!("{path} could not be installed", path = path.display()))?;
    ensure!(
        State::read(&target)?.digest()? == installed,
        trf!("{path} could not be verified", path = path.display())
    );
    Ok(true)
}

pub(super) fn rollback(env: &dyn SystemEnv, user: bool, dry_run: bool) -> Result<ExecutedStep> {
    let mut count = 0;
    let mut conflicts = Vec::new();
    if let Some(mut manifest) = Manifest::open(env, user, false)? {
        let keys: Vec<_> = manifest.records.keys().cloned().collect();
        for path in keys {
            let record = &manifest.records[&path];
            let target = regular_path(env, &path, user, false)?;
            let current = State::read(&target)?.digest()?;
            let original = record.original.digest()?;
            if current != original {
                if current != record.installed {
                    conflicts.push(path.display().to_string());
                    continue;
                }
                if !dry_run {
                    record.original.restore(&target)?;
                    ensure!(
                        State::read(&target)?.digest()? == original,
                        trf!("{path} could not be restored", path = path.display())
                    );
                }
                count += 1;
            }
            if !dry_run {
                manifest.records.remove(&path);
                manifest.save()?;
            }
        }
    }
    let scope = if user { mark("user") } else { mark("system") };
    Ok(ExecutedStep {
        id: "rollback".into(),
        module: tr(scope).into(),
        description: trf!(
            "Files of {scope} to restore or remove · {n}",
            scope,
            n = count
        ),
        changed: count > 0,
        skipped: count == 0,
        note: if !conflicts.is_empty() {
            Some(trf!(
                "The modified files and their original copies are kept · {conflicts}",
                conflicts = conflicts.join(", ")
            ))
        } else if count == 0 {
            Some(tr("No recorded changes pending").into())
        } else {
            Some(tr("The packages and the state of the services are kept.").into())
        },
        failures: Vec::new(),
    })
}
