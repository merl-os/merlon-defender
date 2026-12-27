//! Makes the menu and login entries of an encrypted Flatpak open its vault first.
use super::{parse_plasmavaultrc, validate_flatpak_id};
use crate::env::{RealEnv, SystemEnv};
use crate::{l10n::tr, trf};
use std::path::{Path, PathBuf};

const WRAPPER: &str = ".local/bin/lanzar-con-boveda";

fn wrap_command(
    cmd: &str,
    app_id: &str,
    enc_dir: &Path,
    mount_dir: &Path,
    wrapper: &Path,
) -> String {
    format!(
        "env VAULT_DEVICE={} VAULT_MOUNT={} VAULT_NAME={app_id} {} {cmd}",
        enc_dir.display(),
        mount_dir.display(),
        wrapper.display()
    )
}

/// Returns the application and the original command of one made by `wrap_command`.
fn unwrap_command(cmd: &str) -> Option<(&str, &str)> {
    let (setup, original) = cmd.split_once(&format!("/{WRAPPER} "))?;
    let (_, name) = setup
        .strip_prefix("env VAULT_DEVICE=")?
        .split_once(" VAULT_NAME=")?;
    Some((name.split(' ').next()?, original))
}

/// Whether a command starts this Flatpak, directly or from a shell.
fn starts_flatpak(cmd: &str, app_id: &str) -> bool {
    let exported = format!("/flatpak/exports/bin/{app_id}");
    let mut words =
        cmd.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ';' | '&' | '|'));
    if words.clone().any(|w| w.ends_with(&exported)) {
        return true;
    }
    words.any(|w| w == "flatpak" || w.ends_with("/flatpak"))
        && words.any(|w| w == "run")
        // Flatpak also accepts `ID//branch` and `app/ID/arch/branch`.
        && words.any(|w| w.strip_prefix("app/").unwrap_or(w).split('/').next() == Some(app_id))
}

/// Applies `edit` to the command of every login entry and returns the files it changed.
fn edit_autostart(env: &dyn SystemEnv, edit: impl Fn(&str) -> Option<String>) -> Vec<PathBuf> {
    let dir = env.home_dir().join(".config/autostart");
    let mut changed = Vec::new();
    for path in env.list_dir(&dir).unwrap_or_default() {
        if path.extension().is_none_or(|ext| ext != "desktop") {
            continue;
        }
        let Ok(content) = env.read_file(&path) else {
            continue;
        };
        let mut edited = false;
        let mut out = String::with_capacity(content.len());
        for line in content.split_inclusive('\n') {
            let command = line
                .split_once('=')
                .filter(|(key, _)| key.trim() == "Exec")
                .and_then(|(_, cmd)| edit(cmd.trim()));
            if let Some(command) = command {
                out.push_str(&format!("Exec={command}\n"));
                edited = true;
            } else {
                out.push_str(line);
            }
        }
        if !edited {
            continue;
        }
        // Replaces a link instead of writing to the file that the application exports.
        match crate::local_file::replace(&env.resolve_path(&path), out.as_bytes()) {
            Ok(()) => changed.push(path),
            Err(e) => eprintln!(
                "{}",
                trf!(
                    "Aegis: {path} could not be updated: {error}",
                    path = path.display(),
                    error = e
                )
            ),
        }
    }
    changed
}

pub fn protect_autostart() -> Vec<PathBuf> {
    protect_autostart_with_env(&RealEnv)
}

/// Makes every login entry of an encrypted Flatpak open its vault before the application,
/// which would otherwise start with an empty unencrypted profile. Applications write these
/// entries again when their own setting changes, so this has to be repeated.
pub fn protect_autostart_with_env(env: &dyn SystemEnv) -> Vec<PathBuf> {
    let home = env.home_dir();
    let wrapper = home.join(WRAPPER);
    let Ok(rc) = env.read_file(&home.join(".config/plasmavaultrc")) else {
        return Vec::new();
    };
    if !env.path_exists(&wrapper) {
        return Vec::new();
    }
    let device = |id: &str| {
        home.join(".local/share/plasma-vault")
            .join(format!("flatpak-{id}.enc"))
    };
    let profiles = home.join(".var/app");
    let vaults: Vec<(String, PathBuf)> = parse_plasmavaultrc(&rc)
        .into_iter()
        .filter_map(|record| {
            let mount = PathBuf::from(record.mount_point);
            let id = mount.strip_prefix(&profiles).ok()?.to_str()?.to_owned();
            validate_flatpak_id(&id).ok()?;
            (Path::new(&record.device) == device(&id)).then_some((id, mount))
        })
        .collect();

    edit_autostart(env, |cmd| {
        if let Some((id, original)) = unwrap_command(cmd) {
            // Without its vault the application would never start.
            let gone = !vaults.iter().any(|(v, _)| v == id) && !env.path_exists(&device(id));
            return gone.then(|| original.to_owned());
        }
        if cmd.contains("lanzar-con-boveda") {
            return None;
        }
        let (id, mount) = vaults.iter().find(|(id, _)| starts_flatpak(cmd, id))?;
        Some(wrap_command(cmd, id, &device(id), mount, &wrapper))
    })
}

pub(super) fn unwrap_autostart_with_env(app_id: &str, env: &dyn SystemEnv) {
    edit_autostart(env, |cmd| {
        unwrap_command(cmd)
            .filter(|(id, _)| *id == app_id)
            .map(|(_, original)| original.to_owned())
    });
}

pub(super) fn is_launcher_wrapped_with_env(app_id: &str, env: &dyn SystemEnv) -> bool {
    let desktop = env
        .home_dir()
        .join(".local/share/applications")
        .join(format!("{app_id}.desktop"));
    env.read_file(&desktop)
        .map(|c| {
            c.contains("lanzar-con-boveda")
                && (c.contains("VAULT_MOUNT=") || c.contains(&format!("flatpak-{app_id}.enc")))
        })
        .unwrap_or(false)
}

pub(super) fn configure_launch(
    app_id: &str,
    enc_dir: &Path,
    mount_dir: &Path,
    env: &dyn SystemEnv,
) -> &'static str {
    protect_autostart_with_env(env);
    if env
        .run_cmd("/usr/bin/flatpak", &["--aegis-vault-api"])
        .is_ok_and(|out| out.success && out.stdout.trim() == "aegis-vault-v1")
    {
        " Native Flatpak vault integration detected."
    } else if wrap_flatpak_launcher_with_env(app_id, enc_dir, mount_dir, env) {
        tr("The launcher will open the vault automatically.")
    } else {
        tr("Automatic opening could not be set up. Check ~/.local/bin/lanzar-con-boveda.")
    }
}

fn wrap_flatpak_launcher_with_env(
    app_id: &str,
    enc_dir: &Path,
    mount_dir: &Path,
    env: &dyn SystemEnv,
) -> bool {
    let home = env.home_dir();
    let wrapper = home.join(WRAPPER);
    if !env.path_exists(&wrapper) {
        return false;
    }

    let desktop_name = format!("{app_id}.desktop");
    let candidates = [
        PathBuf::from("/var/lib/flatpak/exports/share/applications").join(&desktop_name),
        home.join(".local/share/flatpak/exports/share/applications")
            .join(&desktop_name),
        PathBuf::from("/usr/share/applications").join(&desktop_name),
    ];

    let Some(src) = candidates.into_iter().find(|p| env.path_exists(p)) else {
        return false;
    };

    let Ok(content) = env.read_file(&src) else {
        return false;
    };

    let mut out = String::new();
    for line in content.lines() {
        if line.trim() == "DBusActivatable=true" {
            out.push_str("DBusActivatable=false\n");
        } else if let Some(cmd) = line.strip_prefix("Exec=") {
            if cmd.contains("lanzar-con-boveda") {
                out.push_str(line);
                out.push('\n');
            } else {
                out.push_str(&format!(
                    "Exec={}\n",
                    wrap_command(cmd, app_id, enc_dir, mount_dir, &wrapper)
                ));
            }
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }

    let user_apps = home.join(".local/share/applications");
    let dst = user_apps.join(&desktop_name);
    if env.write_file(&dst, &out, 0o644).is_err() {
        return false;
    }

    let _ = env.run_cmd("update-desktop-database", &[&user_apps.to_string_lossy()]);
    let _ = env.run_cmd("kbuildsycoca6", &["--noincremental"]);
    true
}

pub(super) fn unwrap_flatpak_launcher_with_env(app_id: &str, env: &dyn SystemEnv) -> bool {
    let home = env.home_dir();
    let user_apps = home.join(".local/share/applications");
    let dst = user_apps.join(format!("{app_id}.desktop"));
    let Ok(content) = env.read_file(&dst) else {
        return false;
    };
    if !content.contains("lanzar-con-boveda") {
        return false;
    }
    if env.remove_path(&dst).is_err() {
        return false;
    }
    let _ = env.run_cmd("update-desktop-database", &[&user_apps.to_string_lossy()]);
    let _ = env.run_cmd("kbuildsycoca6", &["--noincremental"]);
    true
}
