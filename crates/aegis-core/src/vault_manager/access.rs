//! Per-Flatpak policy selected before mounting. A protected mount never
//! retries with stock gocryptfs when the guard is missing or fails.
use super::{is_path_mounted_with_env, session, validate_flatpak_id};
use crate::env::{RealEnv, SystemEnv};
use crate::l10n::tr;
use crate::model::ActionOutcome;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Monitor,
    Interactive,
    Strict,
}

impl Mode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Monitor => "monitor",
            Self::Interactive => "interactive",
            Self::Strict => "strict",
        }
    }
    pub fn fstype(self) -> &'static str {
        match self {
            Self::Monitor => "fuse.gocryptfs",
            Self::Strict => "fuse.gocryptfs-strict",
            Self::Interactive => "fuse.gocryptfs-interactive",
        }
    }
    pub fn parse(text: &str) -> Result<Self, String> {
        match text.trim() {
            "monitor" => Ok(Self::Monitor),
            "interactive" => Ok(Self::Interactive),
            "strict" => Ok(Self::Strict),
            _ => Err(tr("Invalid access policy").into()),
        }
    }
}

fn path(home: &Path, id: &str) -> Result<PathBuf, String> {
    validate_flatpak_id(id)?;
    Ok(home
        .join(".config/aegis/vault-access")
        .join(format!("{id}.mode")))
}
fn read(home: &Path, id: &str) -> Result<Mode, String> {
    let file = path(home, id)?;
    match fs::read_to_string(&file) {
        Ok(text) => Mode::parse(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !file.is_symlink() => {
            Ok(Mode::Monitor)
        }
        Err(e) => Err(e.to_string()),
    }
}
pub fn known_filesystem(fs: &str) -> bool {
    mounted_mode(fs).is_some()
}
pub fn mounted_mode(fs: &str) -> Option<Mode> {
    [Mode::Monitor, Mode::Interactive, Mode::Strict]
        .into_iter()
        .find(|mode| mode.fstype() == fs)
}
pub fn mode(id: &str) -> Result<Mode, String> {
    read(&RealEnv.home_dir(), id)
}
/// That of the package or, if it is only installed for an account, its own.
pub fn guard_path() -> PathBuf {
    let system = Path::new("/usr/libexec/aegis-gocryptfs");
    if RealEnv.is_protected(system) {
        return system.into();
    }
    RealEnv.home_dir().join(".local/lib/aegis/aegis-gocryptfs")
}

/// Those that can be chosen in this computer.
pub fn modes() -> Vec<Mode> {
    [Mode::Monitor, Mode::Interactive, Mode::Strict]
        .into_iter()
        .filter(|mode| available(*mode).is_ok())
        .collect()
}

/// Whether the access can be limited at all.
pub fn can_be_limited() -> bool {
    guard_path().is_file()
}

/// Whether this computer has what the mode needs to mount a vault.
fn available(mode: Mode) -> Result<(), String> {
    if mode != Mode::Monitor && !guard_path().is_file() {
        return Err(tr("aegis-gocryptfs is not installed.").into());
    }
    if mode == Mode::Interactive && !Path::new("/usr/bin/kdialog").is_file() {
        return Err(tr("Interactive mode requires KDialog.").into());
    }
    Ok(())
}

/// With `close`, asks the application to quit and closes its vault before saving the mode.
/// Only pass it after an explicit user confirmation.
pub fn change_mode(device: &str, id: &str, mode: Mode, close: bool) -> ActionOutcome {
    let result = available(mode).and_then(|()| {
        if close {
            let closed = super::close_after_app_exit(device, id);
            if !closed.success {
                return Err(closed.message);
            }
        }
        set_mode(id, mode)
    });
    ActionOutcome {
        action_id: "vault-access".into(),
        success: result.is_ok(),
        message: result.err().unwrap_or_else(|| {
            tr("Access saved. It will apply when the vault is opened again.").into()
        }),
    }
}

pub fn set_mode(id: &str, mode: Mode) -> Result<(), String> {
    let (home, device, mount) = session::direct_paths(id)?;
    let _guard = session::lock_device(&device)?;
    if is_path_mounted_with_env(&mount, &RealEnv) || !super::runtime::stopped(&RealEnv, id)? {
        return Err(tr("Close the application and the vault before changing the access.").into());
    }
    available(mode)?;
    let file = path(&home, id)?;
    fs::create_dir_all(file.parent().unwrap())
        .and_then(|_| crate::local_file::replace(&file, mode.label().as_bytes()))
        .map_err(|e| e.to_string())
}

pub(super) fn for_mount(mount: &Path) -> Result<Mode, String> {
    if mount.parent() != Some(RealEnv.home_dir().join(".var/app").as_path()) {
        return Ok(Mode::Monitor);
    }
    mode(
        mount
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or(tr("Invalid ID"))?,
    )
}

/// Who keeps the vault open after mounting it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Keeper {
    /// The unit of this process, so the vault lasts as long as the application that uses it.
    Caller,
    /// A unit of its own. systemd ends every process of a service that stops, so a vault opened by
    /// the watchdog would otherwise vanish when it restarts, even with files being written.
    Itself,
}

pub(super) fn mount(mode: Mode, device: &Path, target: &Path, key: &str, keeper: Keeper) -> bool {
    let program = guard_path();
    let policy = format!("AEGIS_VAULT_ACCESS={}", mode.label());
    let device = device.to_string_lossy();
    let mount = target.to_string_lossy();
    let mut args = Vec::<&str>::new();
    let command = if mode == Mode::Monitor {
        "/usr/bin/gocryptfs"
    } else {
        let Some(bin) = program.to_str() else {
            return false;
        };
        args.extend([policy.as_str(), bin]);
        "/usr/bin/env"
    };
    args.extend(["-q", device.as_ref(), mount.as_ref()]);
    let command = match keeper {
        Keeper::Caller => command,
        Keeper::Itself => {
            let scope = ["--user", "--scope", "--collect", "--quiet", "--", command];
            args.splice(0..0, scope);
            "/usr/bin/systemd-run"
        }
    };
    RealEnv
        .run_cmd_with_stdin(command, &args, &format!("{key}\n"))
        .is_ok_and(|out| out.success)
        && is_path_mounted_with_env(target, &RealEnv)
}

#[test]
fn invalid_policy_does_not_downgrade() {
    assert_eq!(Mode::parse("strict"), Ok(Mode::Strict));
    assert!(Mode::parse("broken").is_err());
    assert!(path(Path::new("/home/test"), "../id").is_err());
    let home = std::env::temp_dir().join(format!("aegis-policy-{}", std::process::id()));
    let file = path(&home, "org.example.App").unwrap();
    assert_eq!(read(&home, "org.example.App"), Ok(Mode::Monitor));
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, "").unwrap();
    assert!(read(&home, "org.example.App").is_err());
    fs::remove_dir_all(home).unwrap();
}

/// Run it on a desktop session with gocryptfs. It only uses a temporary vault.
#[test]
#[ignore = "requires FUSE and a systemd user session"]
fn a_vault_of_its_own_does_not_belong_to_the_unit_that_opened_it() {
    let dir = tempfile::tempdir().unwrap();
    let (device, target) = (dir.path().join("enc"), dir.path().join("mnt"));
    fs::create_dir(&device).unwrap();
    fs::create_dir(&target).unwrap();
    let init = ["-q", "-init", "-scryptn", "10", device.to_str().unwrap()];
    let out = RealEnv.run_cmd_with_stdin("gocryptfs", &init, "key\n");
    assert!(out.unwrap().success);
    let unit_of = |pid: &str| fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
    let close = || {
        let target = target.to_str().unwrap();
        RealEnv
            .run_cmd("fusermount3", &["-u", target])
            .unwrap()
            .success
    };
    for (keeper, shared) in [(Keeper::Caller, true), (Keeper::Itself, false)] {
        assert!(!mount(Mode::Monitor, &device, &target, "wrong", keeper));
        assert!(mount(Mode::Monitor, &device, &target, "key", keeper));
        let found = RealEnv.run_cmd("pgrep", &["-f", device.to_str().unwrap()]);
        let pids = found.unwrap().stdout;
        let same = pids.lines().any(|pid| unit_of(pid) == unit_of("self"));
        assert!(close());
        assert_eq!(same, shared, "{pids}");
    }
}
