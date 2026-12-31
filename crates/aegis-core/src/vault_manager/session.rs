//! Noninteractive opening after a local screen unlock. Only enrolled vaults
//! with a matching Plasma registration and a free mount point are eligible.
use super::access::Keeper;
use super::{PlasmaVaultRecord, is_path_mounted_with_env, parse_plasmavaultrc, registration};
use crate::env::{RealEnv, SystemEnv};
use crate::{l10n::tr, trf};
use crate::{vault_monitor, wallet};
use std::fs;
use std::path::{Path, PathBuf};

fn registered_paths(
    home: &Path,
    id: &str,
    records: &[PlasmaVaultRecord],
) -> Option<(PathBuf, PathBuf)> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || id.contains('/')
        || id.chars().any(char::is_control)
    {
        return None;
    }
    let base = home.join(".local/share/plasma-vault");
    let mut matching = [
        (base.join(format!("{id}.enc")), home.join("Vaults").join(id)),
        (
            base.join(format!("flatpak-{id}.enc")),
            home.join(".var/app").join(id),
        ),
    ]
    .into_iter()
    .filter(|(device, mount)| {
        records.iter().any(|r| {
            r.backend == "gocryptfs"
                && Path::new(&r.device) == device
                && Path::new(&r.mount_point) == mount
        })
    });
    let entry = matching.next()?;
    matching.next().is_none().then_some(entry)
}

pub(super) fn valid_paths(home: &Path, device: &Path, mount: &Path) -> bool {
    let Ok(real_home) = home.canonicalize() else {
        return false;
    };
    let exact = |path: &Path| {
        path.strip_prefix(home).is_ok_and(|suffix| {
            path.canonicalize()
                .is_ok_and(|real| real == real_home.join(suffix))
        })
    };
    exact(device) && exact(mount) && device.join("gocryptfs.conf").is_file()
}

pub(super) fn ready(home: &Path, device: &Path, mount: &Path) -> bool {
    valid_paths(home, device, mount)
        && fs::read_dir(mount).is_ok_and(|mut entries| entries.next().is_none())
}

/// Keep only aggregate counts for this login. Never record IDs or paths.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct UnlockReport {
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub opened: usize,
    pub already_open: usize,
    pub skipped: usize,
}

fn report_path() -> Option<PathBuf> {
    let dir = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?);
    dir.is_absolute()
        .then(|| dir.join("aegis-vault-unlock.json"))
}

pub fn last_unlock() -> Option<UnlockReport> {
    serde_json::from_slice(&fs::read(report_path()?).ok()?).ok()
}

/// Noninteractive. No fallback to a password dialog or a different backend.
pub fn open_selected() -> Option<UnlockReport> {
    let cfg = vault_monitor::load_autolock_config();
    let ids: std::collections::BTreeSet<_> = cfg
        .open_on_unlock
        .difference(&cfg.manual)
        .cloned()
        .collect();
    if ids.is_empty() {
        return None;
    }
    let selected = ids.len();
    let (opened, skipped) = open_ids(ids);
    let report = UnlockReport {
        timestamp: chrono::Utc::now(),
        opened,
        already_open: selected - opened - skipped,
        skipped,
    };
    if let Some(path) = report_path()
        && let Ok(payload) = serde_json::to_vec(&report)
    {
        let _ = crate::local_file::replace(&path, &payload);
    }
    Some(report)
}

fn open_ids(ids: std::collections::BTreeSet<String>) -> (usize, usize) {
    let home = RealEnv.home_dir();
    let Ok(text) = fs::read_to_string(home.join(".config/plasmavaultrc")) else {
        return (0, ids.len());
    };
    let records = parse_plasmavaultrc(&text);
    let managed = wallet::wallet_status().managed_vaults;
    let cfg = crate::config::AegisConfig::load();
    let (mut opened, mut skipped) = (0, 0);
    for id in ids {
        let Some((device, mount)) = registered_paths(&home, &id, &records) else {
            skipped += 1;
            continue;
        };
        let Ok(_guard) = lock_device(&device) else {
            skipped += 1;
            continue;
        };
        if is_path_mounted_with_env(&mount, &RealEnv) {
            continue;
        }
        if !managed.contains(&id) {
            skipped += 1;
            continue;
        }
        if mount.parent() == Some(home.join(".var/app").as_path()) {
            super::mount_artifacts::clean_benign_mountpoint(&id, &home, &device, &mount, &cfg);
        }
        if !ready(&home, &device, &mount) {
            skipped += 1;
            continue;
        }
        let Some(key) = wallet::desktop::vault_key(&id, &RealEnv) else {
            skipped += 1;
            continue;
        };
        if vault_monitor::load_autolock_config().mode(&id) != vault_monitor::OpenMode::Session
            || !ready(&home, &device, &mount)
            || !wallet::desktop::available()
        {
            skipped += 1;
            continue;
        }
        if mount_empty(&device, &mount, &key, Keeper::Itself) {
            opened += 1;
        } else {
            skipped += 1;
        }
    }
    if opened > 0 {
        registration::notify_kde_vault_daemon(&RealEnv);
    }
    (opened, skipped)
}

fn mount_empty(device: &Path, mount: &Path, key: &str, keeper: Keeper) -> bool {
    // Omit -nonempty so a concurrently started application cannot have
    // new files hidden by a mount.
    super::access::for_mount(mount)
        .is_ok_and(|mode| super::access::mount(mode, device, mount, key, keeper))
}

/// Host-side preflight. Never resolve a display name or fall back to another vault.
pub fn prepare_flatpak(id: &str) -> Result<(), String> {
    prepare_with_password(id, None)
}
pub(super) fn prepare_with_password(id: &str, password: Option<String>) -> Result<(), String> {
    let (home, device, mount) = direct_paths(id)?;
    let policy = super::access::mode(id)?;
    let mounted = || {
        let Ok(device) = device.canonicalize() else {
            return false;
        };
        let Ok(mount) = mount.canonicalize() else {
            return false;
        };
        fs::read_to_string("/proc/self/mounts")
            .is_ok_and(|s| matching_mount_as(&s, &device, &mount, policy.fstype()))
    };
    if mounted() {
        return Ok(());
    }
    let _guard = lock_device(&device).map_err(|busy| {
        if crate::dialog::recall(id) {
            tr("Answer the window of Security that is waiting.").into()
        } else {
            busy
        }
    })?;
    let cfg = crate::config::AegisConfig::load();
    super::mount_artifacts::clean_benign_mountpoint(id, &home, &device, &mount, &cfg);
    super::recovery::offer(id, &home, &device, &mount, password.is_none())?;
    if is_path_mounted_with_env(&mount, &RealEnv) || !ready(&home, &device, &mount) {
        return Err(tr("The folder of its data is in use or cannot be verified.").into());
    }
    let key = match password {
        Some(p) => wallet::get_vault_key_with_env(id, &p, &RealEnv)
            .map_err(|e| e.to_string())?
            .ok_or(tr("The key of its vault is missing."))?,
        None => direct_key(id)?,
    };
    if ready(&home, &device, &mount) && mount_empty(&device, &mount, &key, Keeper::Caller) {
        registration::notify_kde_vault_daemon(&RealEnv);
    }
    if mounted() {
        Ok(())
    } else {
        Err(tr("Its vault could not be opened.").into())
    }
}

pub(super) fn lock_device(path: &Path) -> Result<fs::File, String> {
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    file.try_lock().map_err(|_| {
        tr("Its vault is in use. Close the private window, or wait a moment, and try again.")
            .to_string()
    })?;
    Ok(file)
}

pub(super) fn direct_paths(id: &str) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    super::validation::validate_flatpak_id(id)?;
    let home = RealEnv.home_dir();
    let device = home
        .join(".local/share/plasma-vault")
        .join(format!("flatpak-{id}.enc"));
    let mount = home.join(".var/app").join(id);
    let registered =
        fs::read_to_string(home.join(".config/plasmavaultrc")).map_err(|e| e.to_string())?;
    if registered_paths(&home, id, &parse_plasmavaultrc(&registered)).as_ref()
        != Some(&(device.clone(), mount.clone()))
        || !wallet::is_vault_in_wallet_with_env(id, &RealEnv)
    {
        return Err(format!("Unregistered Aegis vault for {id}"));
    }
    Ok((home, device, mount))
}

pub(super) fn direct_key(id: &str) -> Result<String, String> {
    let mode = vault_monitor::load_autolock_config().mode(id);
    let auto = (mode != vault_monitor::OpenMode::Manual)
        .then(|| wallet::desktop::vault_key(id, &RealEnv))
        .flatten();
    let key = match auto {
        Some(k) => k,
        None => {
            let password = super::creation::prompt_password_with_env(
                tr("Security"),
                &trf!("Master key to open {id}", id),
                false,
                &RealEnv,
            )?;
            wallet::get_vault_key_with_env(id, &password, &RealEnv)
                .map_err(|e| e.to_string())?
                .ok_or(tr("The key of its vault is missing."))?
        }
    };
    Ok(key)
}

#[cfg(test)]
fn matching_mount(table: &str, device: &Path, mount: &Path) -> bool {
    matching_mount_as(table, device, mount, "fuse.gocryptfs")
}
fn matching_mount_as(table: &str, device: &Path, mount: &Path, expected: &str) -> bool {
    let matches = |field: Option<&str>, path: &Path| {
        field.is_some_and(|s| {
            let decoded = s
                .replace("\\040", " ")
                .replace("\\011", "\t")
                .replace("\\012", "\n")
                .replace("\\134", "\\");
            Path::new(&decoded) == path
        })
    };
    table.lines().any(|line| {
        let mut fields = line.split_whitespace();
        matches(fields.next(), device)
            && matches(fields.next(), mount)
            && fields.next() == Some(expected)
    })
}

#[test]
fn requires_expected_ciphertext_and_filesystem() {
    let valid = |line| matching_mount(line, Path::new("/cipher"), Path::new("/plain"));
    assert!(valid("/cipher /plain fuse.gocryptfs rw"));
    assert!(!valid("/another /plain fuse.gocryptfs rw"));
    assert!(!valid("/cipher /plain tmpfs rw"));
    assert!(!matching_mount_as(
        "/cipher /plain fuse.gocryptfs rw",
        Path::new("/cipher"),
        Path::new("/plain"),
        "fuse.gocryptfs-strict"
    ));
    assert!(!valid("/cipher /other fuse.gocryptfs rw"));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_known_destinations_and_unambiguous_ids() {
        let home = Path::new("/home/test");
        let records = parse_plasmavaultrc(
            "[/home/test/.local/share/plasma-vault/Docs.enc]\nmountPoint=/home/test/Vaults/Docs\n[/home/test/.local/share/plasma-vault/flatpak-Docs.enc]\nmountPoint=/home/test/.var/app/Docs\n",
        );
        assert!(registered_paths(home, "Docs", &records[..1]).is_some());
        assert!(registered_paths(home, "Docs", &records[1..]).is_some());
        assert!(registered_paths(home, "Docs", &records).is_none());
        for id in ["..", "../Docs", "", "Other"] {
            assert!(registered_paths(home, id, &records).is_none());
        }
        let mut bad = records[0].clone();
        bad.mount_point = "/tmp/unrelated".into();
        assert!(registered_paths(home, "Docs", &[bad]).is_none());
    }
    #[test]
    fn legacy_settings_keep_automatic_opening_off() {
        let cfg: vault_monitor::VaultAutolockConfig = serde_json::from_str("{}").unwrap();
        assert!(cfg.open_on_unlock.is_empty());
    }
}

#[cfg(test)]
mod destinations {
    use super::*;
    #[test]
    fn refuses_occupied_and_redirected_mounts() {
        let home = std::env::temp_dir().join(format!("aegis-session-{}", std::process::id()));
        fs::create_dir(&home).unwrap();
        let device = home.join("device");
        let mount = home.join("mount");
        fs::create_dir(&device).unwrap();
        fs::create_dir(&mount).unwrap();
        fs::write(device.join("gocryptfs.conf"), "{}").unwrap();
        assert!(ready(&home, &device, &mount));
        let link = home.join("redirect");
        std::os::unix::fs::symlink(&mount, &link).unwrap();
        assert!(!ready(&home, &device, &link));
        fs::write(mount.join("file"), "preserve").unwrap();
        assert!(!ready(&home, &device, &mount));
        fs::remove_dir_all(home).unwrap();
    }
}

#[cfg(test)]
mod fuse {
    use super::*;
    struct Sandbox(PathBuf);
    impl Drop for Sandbox {
        fn drop(&mut self) {
            let mount = self.0.join("mount");
            if is_path_mounted_with_env(&mount, &RealEnv) {
                let _ = RealEnv.run_cmd("/usr/bin/fusermount3", &["-u", &mount.to_string_lossy()]);
            }
            // Never recurse into a mount. Only remove the test ciphertext.
            if fs::remove_dir(&mount).is_ok() {
                let _ = fs::remove_dir_all(self.0.join("cipher"));
                let _ = fs::remove_dir(&self.0);
            }
        }
    }

    #[test]
    #[ignore = "requires local gocryptfs and a working user FUSE mount"]
    fn real_mount_with_disposable_key() {
        use std::os::unix::fs::DirBuilderExt;
        let home = std::env::temp_dir().join(format!("aegis-fuse-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
        let _sandbox = Sandbox(home.clone());
        let device = home.join("cipher");
        let mount = home.join("mount");
        fs::create_dir(&mount).unwrap();
        fs::create_dir(&device).unwrap();
        let key = wallet::generate_vault_key().unwrap();
        assert!(
            RealEnv
                .run_cmd_with_stdin(
                    "/usr/bin/gocryptfs",
                    &["-q", "-init", &device.to_string_lossy()],
                    &format!("{key}\n")
                )
                .unwrap()
                .success
        );
        assert!(ready(&home, &device, &mount));
        assert!(mount_empty(&device, &mount, &key, Keeper::Caller));
        assert!(matching_mount(
            &fs::read_to_string("/proc/self/mounts").unwrap(),
            &device,
            &mount
        ));
        fs::write(mount.join("example"), b"temporary test").unwrap();
        assert!(
            RealEnv
                .run_cmd("/usr/bin/fusermount3", &["-u", &mount.to_string_lossy()])
                .unwrap()
                .success
        );
        assert!(!mount.join("example").exists());
        assert!(mount_empty(&device, &mount, &key, Keeper::Caller));
        assert!(matching_mount(
            &fs::read_to_string("/proc/self/mounts").unwrap(),
            &device,
            &mount
        ));
        assert_eq!(fs::read(mount.join("example")).unwrap(), b"temporary test");
    }
}
