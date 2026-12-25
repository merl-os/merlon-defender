//! Interactive recovery for closed, registered Flatpak vaults.
//! The caller holds the device lock throughout the prompt and exchange.
use super::{migration, session};
use crate::{l10n::tr, trf};
use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

pub(super) fn occupied(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|m| m.is_dir())
        && fs::read_dir(path).is_ok_and(|mut items| matches!(items.next(), Some(Ok(_))))
}

fn mounted_below(info: &str, mount: &Path) -> bool {
    info.lines().any(|line| {
        let Some(target) = line.split_whitespace().nth(4) else {
            return true;
        };
        let decoded = target
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\");
        Path::new(&decoded).starts_with(mount)
    })
}

pub(super) fn mounted_below_path(mount: &Path) -> bool {
    let (Ok(info), Ok(real)) = (
        fs::read_to_string("/proc/self/mountinfo"),
        mount.canonicalize(),
    ) else {
        return true;
    };
    mounted_below(&info, &real)
}

fn check(id: &str, home: &Path, device: &Path, mount: &Path) -> io::Result<(u64, u64)> {
    let meta = mount.symlink_metadata()?;
    if !meta.is_dir()
        || !session::valid_paths(home, device, mount)
        || mounted_below(
            &fs::read_to_string("/proc/self/mountinfo")?,
            &mount.canonicalize()?,
        )
        || !occupied(mount)
        || !super::runtime::stopped(&crate::env::RealEnv, id).map_err(io::Error::other)?
    {
        return Err(io::Error::other(tr(
            "Close the application and check that the folder is unmounted.",
        )));
    }
    Ok((meta.dev(), meta.ino()))
}

fn exchange(
    home: &Path,
    mount: &Path,
    verify: impl FnOnce() -> io::Result<()>,
) -> io::Result<PathBuf> {
    let base = home.join(".local/share/aegis");
    if base.canonicalize()? != home.canonicalize()?.join(".local/share/aegis") {
        return Err(io::Error::other(tr("Invalid recovery path")));
    }
    let folder = base.join(format!(
        "recovery-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let backup = folder.join(
        mount
            .file_name()
            .ok_or_else(|| io::Error::other(tr("Invalid path")))?,
    );
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700).create(&folder)?;
    builder.create(&backup)?;
    verify()?;
    // One atomic swap. Never copy across filesystems or merge profiles.
    migration::exchange(mount, &backup).map_err(io::Error::other)?;
    Ok(backup)
}

pub fn review(id: &str) -> Result<(), String> {
    let (home, device, mount) = session::direct_paths(id)?;
    let _guard = session::lock_device(&device)?;
    let cfg = crate::config::AegisConfig::load();
    super::mount_artifacts::clean_benign_mountpoint(id, &home, &device, &mount, &cfg);
    offer(id, &home, &device, &mount, true)
}

pub(super) fn offer(
    id: &str,
    home: &Path,
    device: &Path,
    mount: &Path,
    interactive: bool,
) -> Result<(), String> {
    if !interactive
        || super::is_path_mounted_with_env(mount, &crate::env::RealEnv)
        || !session::valid_paths(home, device, mount)
        || !occupied(mount)
    {
        return Ok(());
    }
    let dialog = |args: &[&str]| crate::sys::run_cmd("/usr/bin/kdialog", args);
    let recover = || -> io::Result<Option<PathBuf>> {
        let original = check(id, home, device, mount)?;
        let (preview, extra) = super::mount_artifacts::preview_entries(mount, 5);
        let listing = if preview.is_empty() {
            ".\n".to_string()
        } else {
            let mut lines = String::from(":\n");
            for item in &preview {
                lines.push_str("  • ");
                lines.push_str(item);
                lines.push('\n');
            }
            if extra > 0 {
                lines.push_str(&trf!("  • … and {n} more\n", n = extra));
            }
            lines
        };
        let msg = trf!(
            "{id} has files outside the vault that keep it from opening{files}\nYou can move them to a private folder in ~/.local/share/aegis and continue. They will stay unencrypted and apart from the encrypted profile.",
            id,
            files = listing
        );
        let choice = dialog(&[
            "--title",
            tr("Security · Vault blocked"),
            "--default",
            "cancel",
            "--menu",
            &msg,
            "cancel",
            tr("Cancel"),
            "recover",
            tr("Set the files aside and continue"),
        ])
        .map_err(io::Error::other)?;
        if !choice.success || choice.stdout.trim() != "recover" {
            return Ok(None);
        }
        exchange(home, mount, || {
            if check(id, home, device, mount)? != original {
                return Err(io::Error::other(tr("The folder has changed. Try again.")));
            }
            Ok(())
        })
        .map(Some)
    };
    match recover() {
        Ok(Some(path)) => {
            let _ = dialog(&[
                "--msgbox",
                &trf!(
                    "Unencrypted files saved separately in\n{path}",
                    path = path.display()
                ),
            ]);
            Ok(())
        }
        Ok(None) => Err(tr("Opening canceled.").into()),
        Err(e) => {
            let msg = trf!("{id} cannot be opened. {error}", id, error = e);
            let _ = dialog(&["--sorry", &msg]);
            Err(msg)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nested_mounts() {
        let path = Path::new("/home/test name/app");
        assert!(mounted_below(
            r"1 2 3 / /home/test\040name/app/config rw",
            path
        ));
        assert!(!mounted_below(r"1 2 3 / /home/test\040name/app2 rw", path));
    }
    #[test]
    fn preserve_external_profile() -> io::Result<()> {
        let home = std::env::temp_dir().join(format!("aegis-recovery-{}", std::process::id()));
        fs::create_dir(&home)?;
        fs::create_dir_all(home.join(".local/share/aegis"))?;
        let mount = home.join(".var/app/org.example.Test");
        fs::create_dir_all(mount.join("config"))?;
        fs::write(mount.join("config/flags"), b"external")?;
        assert!(exchange(&home, &mount, || Err(io::Error::other("busy"))).is_err());
        assert!(occupied(&mount));
        let backup = exchange(&home, &mount, || Ok(()))?;
        assert!(!occupied(&mount));
        assert_eq!(mount.metadata()?.mode() & 0o777, 0o700);
        assert_eq!(fs::read(backup.join("config/flags"))?, b"external");
        fs::remove_dir_all(home)
    }
}
