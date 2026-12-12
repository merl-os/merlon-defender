//! Noninteractive opening after a local screen unlock. Only enrolled vaults
//! with a matching Plasma registration and a free mount point are eligible.
use super::{PlasmaVaultRecord, is_path_mounted_with_env, parse_plasmavaultrc, registration};
use crate::env::{RealEnv, SystemEnv};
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

fn ready(home: &Path, device: &Path, mount: &Path) -> bool {
    let Ok(real_home) = home.canonicalize() else {
        return false;
    };
    let exact = |path: &Path| {
        path.strip_prefix(home).is_ok_and(|suffix| {
            path.canonicalize()
                .is_ok_and(|real| real == real_home.join(suffix))
        })
    };
    exact(device)
        && exact(mount)
        && device.join("gocryptfs.conf").is_file()
        && fs::read_dir(mount).is_ok_and(|mut entries| entries.next().is_none())
}

/// Returns counts of newly mounted and unavailable vaults. No password dialog
/// or fallback to another backend is allowed in the monitor.
pub fn open_selected() -> (usize, usize) {
    let ids = vault_monitor::load_autolock_config().open_on_unlock;
    if ids.is_empty() {
        return (0, 0);
    }
    let home = RealEnv.home_dir();
    let Ok(text) = fs::read_to_string(home.join(".config/plasmavaultrc")) else {
        return (0, ids.len());
    };
    let records = parse_plasmavaultrc(&text);
    let managed = wallet::wallet_status().managed_vaults;
    let (mut opened, mut skipped) = (0, 0);
    for id in ids {
        let Some((device, mount)) = registered_paths(&home, &id, &records) else {
            skipped += 1;
            continue;
        };
        if is_path_mounted_with_env(&mount, &RealEnv) {
            continue;
        }
        if !managed.contains(&id) || !ready(&home, &device, &mount) {
            skipped += 1;
            continue;
        }
        let Some(key) = wallet::desktop::vault_key(&id, &RealEnv) else {
            skipped += 1;
            continue;
        };
        if !vault_monitor::load_autolock_config()
            .open_on_unlock
            .contains(&id)
            || !ready(&home, &device, &mount)
            || !wallet::desktop::available()
        {
            skipped += 1;
            continue;
        }
        // Omit -nonempty so a concurrently started application cannot have
        // new files hidden by a mount.
        if RealEnv
            .run_cmd_with_stdin(
                "/usr/bin/gocryptfs",
                &["-q", &device.to_string_lossy(), &mount.to_string_lossy()],
                &format!("{key}\n"),
            )
            .is_ok_and(|out| out.success)
            && is_path_mounted_with_env(&mount, &RealEnv)
        {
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
