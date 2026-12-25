use super::{SandboxPolicy, SandboxProfile, enforce_landlock_self};
use crate::{l10n::tr, trf};
use anyhow::{Context, Result};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn wayland_name(name: &str) -> bool {
    name.strip_prefix("wayland-")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn runtime_dir() -> PathBuf {
    PathBuf::from(format!("/run/user/{}", crate::sys::current_uid()))
}

/// A caller-supplied runtime directory or display name must not select arbitrary sockets.
pub(super) fn media_sockets() -> Vec<PathBuf> {
    let dir = runtime_dir();
    let display = std::env::var("WAYLAND_DISPLAY")
        .ok()
        .filter(|s| wayland_name(s))
        .unwrap_or_else(|| "wayland-0".into());
    [display.as_str(), "pipewire-0", "pulse/native"]
        .into_iter()
        .map(|name| dir.join(name))
        .filter(|path| {
            path.symlink_metadata()
                .is_ok_and(|m| m.file_type().is_socket())
                && path.canonicalize().is_ok_and(|p| p == *path)
        })
        .collect()
}

fn command(program: &str, args: &[String], policy: &SandboxPolicy) -> Command {
    let mut cmd = Command::new(program);
    cmd.args(args).env_clear().env("PATH", "/usr/bin:/bin");
    for key in [
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "COLORTERM",
        "TMPDIR",
    ] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    // Derive the desktop directories from the disposable home. Do not copy
    // session, credential agent, loader, or application-specific settings.
    if let Some(home) = std::env::var_os("HOME")
        && std::env::var_os("TMPDIR").as_ref() == Some(&home)
    {
        let home = Path::new(&home);
        for (key, path) in [
            ("XDG_CONFIG_HOME", ".config"),
            ("XDG_CACHE_HOME", ".cache"),
            ("XDG_DATA_HOME", ".local/share"),
            ("XDG_STATE_HOME", ".local/state"),
        ] {
            cmd.env(key, home.join(path));
        }
    }
    if std::env::var("APPIMAGE_EXTRACT_AND_RUN").as_deref() == Ok("1") {
        cmd.env("APPIMAGE_EXTRACT_AND_RUN", "1");
    }
    if policy.profile == SandboxProfile::Media {
        cmd.env("XDG_RUNTIME_DIR", runtime_dir());
        if let Some(display) = policy
            .unix_sockets
            .iter()
            .filter_map(|p| p.file_name()?.to_str())
            .find(|name| wayland_name(name))
        {
            cmd.env("WAYLAND_DISPLAY", display);
        }
    }
    cmd
}

/// Replace this process, preserving only standard I/O across exec.
pub fn exec_sandboxed(program: &str, args: &[String], policy: &SandboxPolicy) -> Result<()> {
    let mut cmd = command(program, args, policy);
    crate::sys::mark_inherited_fds_cloexec()
        .context(tr("The inherited descriptors could not be isolated"))?;
    enforce_landlock_self(policy)?;
    let err = cmd.exec();
    Err(err).with_context(|| {
        trf!(
            "`{program}` could not be run in the isolated environment",
            program
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_numbered_wayland_displays_can_be_selected() {
        assert!(wayland_name("wayland-12"));
        for name in [
            "bus",
            "systemd/private",
            "../bus",
            "wayland-",
            "wayland-1/../bus",
        ] {
            assert!(!wayland_name(name));
        }
    }
}
