use super::validation::validate_flatpak_id;
use crate::env::SystemEnv;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub(super) fn running_flatpak_ids_with_env(env: &dyn SystemEnv) -> HashSet<String> {
    checked_running(env).unwrap_or_default()
}

pub(crate) fn checked_running(env: &dyn SystemEnv) -> Result<HashSet<String>, String> {
    let out = env
        .run_cmd("flatpak", &["ps", "--columns=application"])
        .ok()
        .filter(|o| o.success)
        .ok_or("No se pudo comprobar si Flatpak sigue en ejecución.")?;
    Ok(out
        .stdout
        .lines()
        .map(str::trim)
        .filter(|id| validate_flatpak_id(id).is_ok())
        .map(str::to_owned)
        .collect())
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
    if env
        .run_cmd("/usr/bin/flatpak", &["--aegis-vault-api"])
        .is_ok_and(|out| out.success && out.stdout.trim() == "aegis-vault-v1")
    {
        " Native Flatpak vault integration detected."
    } else if wrap_flatpak_launcher_with_env(app_id, enc_dir, mount_dir, env) {
        " Desktop launcher wrapped for auto-unlock & auto-lock."
    } else {
        " Note: launcher `.desktop` not wrapped (install `~/.local/bin/lanzar-con-boveda`)."
    }
}

fn wrap_flatpak_launcher_with_env(
    app_id: &str,
    enc_dir: &Path,
    mount_dir: &Path,
    env: &dyn SystemEnv,
) -> bool {
    let home = env.home_dir();
    let wrapper = home.join(".local/bin/lanzar-con-boveda");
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
                    "Exec=env VAULT_DEVICE={} VAULT_MOUNT={} VAULT_NAME={} {} {cmd}\n",
                    enc_dir.display(),
                    mount_dir.display(),
                    app_id,
                    wrapper.display()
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
