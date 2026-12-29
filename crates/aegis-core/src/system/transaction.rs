//! Only internally generated paths and content belong here. Requests from
//! clients describe a setting, never an arbitrary file or command.
use crate::env::SystemEnv;
use crate::{l10n::tr, trf};
use anyhow::{Context, Result, ensure};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use tempfile::{NamedTempFile, TempDir};

struct Edit {
    path: PathBuf,
    before: Option<Vec<u8>>,
    after: Option<Vec<u8>>,
    mode: u32,
    backup: Option<TempDir>,
}

fn read(path: &Path) -> Result<Option<Vec<u8>>> {
    match path.symlink_metadata() {
        Ok(meta) => {
            ensure!(
                meta.is_file() && meta.len() <= 16 * 1024 * 1024,
                trf!("Invalid or too large file in {path}", path = path.display())
            );
            Ok(Some(fs::read(path)?))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn protected(env: &dyn SystemEnv, path: &Path) -> Result<PathBuf> {
    ensure!(
        path.starts_with("/etc")
            && path
                .components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
        tr("Invalid system path")
    );
    let mut full = env.root().to_path_buf();
    for component in path.strip_prefix("/")? {
        full.push(component);
        match full.symlink_metadata() {
            Ok(meta) => {
                ensure!(
                    !meta.is_symlink(),
                    trf!(
                        "A symbolic link was rejected in {path}",
                        path = full.display()
                    )
                );
                if env.root() == Path::new("/") {
                    ensure!(
                        meta.uid() == 0 && meta.mode() & 0o022 == 0,
                        trf!("Unprotected system path in {path}", path = full.display())
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(full)
}

pub(crate) struct Plan<'a> {
    env: &'a dyn SystemEnv,
    edits: Vec<Edit>,
}

impl<'a> Plan<'a> {
    pub fn new(env: &'a dyn SystemEnv) -> Self {
        Self {
            env,
            edits: Vec::new(),
        }
    }

    pub fn set(&mut self, path: &str, content: Option<&str>, mode: u32) -> Result<()> {
        self.update(path, mode, |_| Ok(content.map(str::to_owned)))
    }

    pub fn update(
        &mut self,
        path: &str,
        mode: u32,
        f: impl FnOnce(Option<&str>) -> Result<Option<String>>,
    ) -> Result<()> {
        let path = protected(self.env, Path::new(path))?;
        ensure!(
            !self.edits.iter().any(|e| e.path == path),
            trf!("Repeated change in {path}", path = path.display())
        );
        let before = read(&path)?;
        let text = before.as_deref().map(std::str::from_utf8).transpose()?;
        let after = f(text)?.map(String::into_bytes);
        let mode = if before.is_some() {
            path.metadata()?.mode() & mode
        } else {
            mode
        };
        self.edits.push(Edit {
            path,
            before,
            after,
            mode,
            backup: None,
        });
        Ok(())
    }

    /// Removes a file that we used to write, if `ours` says that nobody else has changed it.
    pub fn drop_if(&mut self, path: &str, ours: impl FnOnce(&str) -> bool) -> Result<()> {
        self.update(path, 0o644, |text| {
            Ok(text.filter(|text| !ours(text)).map(str::to_owned))
        })
    }

    /// Stage the entire plan, then publish each change with an atomic rename.
    /// On failure restore the original inodes before recovering services.
    pub fn apply(
        mut self,
        activate: impl FnOnce() -> Result<()>,
        recover: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut staged = Vec::new();
        self.edits.retain(|e| e.before != e.after);
        for edit in &mut self.edits {
            let parent = edit.path.parent().unwrap();
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(parent)?;
            if edit.before.is_some() {
                let backup = tempfile::Builder::new()
                    .prefix(".aegis-")
                    .permissions(fs::Permissions::from_mode(0o700))
                    .tempdir_in(parent)?;
                fs::hard_link(&edit.path, backup.path().join("original"))?;
                File::open(backup.path())?.sync_all()?;
                edit.backup = Some(backup);
            }
            staged.push(if let Some(content) = &edit.after {
                let mut file = NamedTempFile::new_in(parent)?;
                file.write_all(content)?;
                file.as_file()
                    .set_permissions(fs::Permissions::from_mode(edit.mode))?;
                file.as_file().sync_all()?;
                Some(file)
            } else {
                None
            });
        }
        let mut applied = 0;
        let mut started = false;
        let result = (|| -> Result<()> {
            for (edit, file) in self.edits.iter().zip(staged) {
                ensure!(
                    read(&edit.path)? == edit.before,
                    trf!("Simultaneous change in {path}", path = edit.path.display())
                );
                if let Some(file) = file {
                    file.persist(&edit.path)?;
                } else {
                    fs::remove_file(&edit.path)?;
                }
                applied += 1;
                File::open(edit.path.parent().unwrap())?.sync_all()?;
                ensure!(
                    read(&edit.path)? == edit.after,
                    trf!(
                        "The verification of {path} failed",
                        path = edit.path.display()
                    )
                );
            }
            started = true;
            activate()
        })();
        let Err(error) = result else {
            return Ok(());
        };
        let mut errors = Vec::new();
        for edit in self.edits[..applied].iter_mut().rev() {
            let undo = (|| -> Result<()> {
                ensure!(
                    read(&edit.path)? == edit.after,
                    trf!("External change in {path}", path = edit.path.display())
                );
                if let Some(backup) = &edit.backup {
                    fs::rename(backup.path().join("original"), &edit.path)?;
                } else {
                    fs::remove_file(&edit.path)?;
                }
                File::open(edit.path.parent().unwrap())?.sync_all()?;
                ensure!(
                    read(&edit.path)? == edit.before,
                    tr("The restoration could not be verified")
                );
                Ok(())
            })();
            if let Err(e) = undo {
                errors.push(format!("{} · {e}", edit.path.display()));
                if let Some(backup) = edit.backup.take() {
                    errors.push(trf!("Check {path}", path = backup.keep().display()));
                }
            }
        }
        if started && let Err(e) = recover() {
            errors.push(trf!(
                "The service could not be recovered. {error}",
                error = format_args!("{e:#}")
            ));
        }
        if errors.is_empty() {
            Err(error).context(tr("Operation cancelled. The previous files were kept"))
        } else {
            Err(error).context(trf!(
                "Incomplete restoration. {errors}",
                errors = errors.join(" · ")
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::ChrootFsEnv;
    use std::os::unix::fs::symlink;

    #[test]
    fn activation_failure_restores_content_permissions_and_deletions_before_reloading() {
        let dir = tempfile::tempdir().unwrap();
        let env = ChrootFsEnv::new(dir.path().into(), true, None);
        env.write_file(Path::new("/etc/old"), "old", 0o600).unwrap();
        env.write_file(Path::new("/etc/remove"), "keep", 0o640)
            .unwrap();
        let mut plan = Plan::new(&env);
        plan.set("/etc/old", Some("new"), 0o644).unwrap();
        plan.set("/etc/new", Some("created"), 0o644).unwrap();
        plan.set("/etc/remove", None, 0o644).unwrap();
        let file = dir.path().join("etc/old");
        let result = plan.apply(
            || {
                assert_eq!(fs::read(&file)?, b"new");
                assert!(!dir.path().join("etc/remove").exists());
                anyhow::bail!("test failure")
            },
            || {
                assert_eq!(fs::read(&file)?, b"old");
                assert_eq!(file.metadata()?.mode() & 0o777, 0o600);
                assert_eq!(fs::read(dir.path().join("etc/remove"))?, b"keep");
                assert!(!dir.path().join("etc/new").exists());
                Ok(())
            },
        );
        assert!(result.is_err());
    }

    #[test]
    fn refuses_symlinks_and_preserves_concurrent_changes() {
        let dir = tempfile::tempdir().unwrap();
        let env = ChrootFsEnv::new(dir.path().into(), true, None);
        env.write_file(Path::new("/etc/data"), "original", 0o644)
            .unwrap();
        let file = dir.path().join("etc/data");
        symlink(&file, dir.path().join("etc/link")).unwrap();
        let mut plan = Plan::new(&env);
        assert!(plan.set("/etc/link", Some("bad"), 0o644).is_err());
        assert!(plan.set("/etc/../bad", Some("bad"), 0o644).is_err());
        plan.set("/etc/new", Some("file"), 0o644).unwrap();
        plan.set("/etc/data", Some("replace"), 0o644).unwrap();
        fs::write(&file, b"another writer").unwrap();
        assert!(plan.apply(|| Ok(()), || Ok(())).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"another writer");
        assert!(!dir.path().join("etc/new").exists());
    }
}
