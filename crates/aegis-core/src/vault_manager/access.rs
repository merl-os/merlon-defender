//! Per-Flatpak policy selected before mounting. A protected mount never
//! retries with stock gocryptfs when the guard is missing or fails.
use super::{is_path_mounted_with_env, session, validate_flatpak_id};
use crate::env::{RealEnv, SystemEnv};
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
            _ => Err("Política de acceso no válida".into()),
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
pub fn guard_path() -> PathBuf {
    RealEnv.home_dir().join(".local/lib/aegis/aegis-gocryptfs")
}

/// Whether this computer has what the mode needs to mount a vault.
fn available(mode: Mode) -> Result<(), String> {
    if mode != Mode::Monitor && !guard_path().is_file() {
        return Err("Falta instalar aegis-gocryptfs.".into());
    }
    if mode == Mode::Interactive && !Path::new("/usr/bin/kdialog").is_file() {
        return Err("El modo interactivo requiere KDialog.".into());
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
        message: result
            .err()
            .unwrap_or_else(|| "Acceso guardado. Se aplicará al volver a abrir la bóveda.".into()),
    }
}

pub fn set_mode(id: &str, mode: Mode) -> Result<(), String> {
    let (home, device, mount) = session::direct_paths(id)?;
    let _guard = session::lock_device(&device)?;
    if is_path_mounted_with_env(&mount, &RealEnv) || !super::runtime::stopped(&RealEnv, id)? {
        return Err("Cierra la aplicación y la bóveda antes de cambiar el acceso.".into());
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
            .ok_or("ID inválido")?,
    )
}

pub(super) fn mount(mode: Mode, device: &Path, target: &Path, key: &str) -> bool {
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
