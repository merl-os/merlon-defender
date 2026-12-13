//! A Flatpak can retain its own mount after the desktop mount disappears.
use super::filesystem::unmount_fuse_path_with_env;
use super::plasma::{dbus_vault_cmd_with_env, is_path_mounted_with_env, mounted_in_table};
use super::registration::notify_kde_vault_daemon;
use super::runtime::stopped;
use super::{PlasmaVaultRecord, parse_plasmavaultrc, resolve_vault_device_with_env};
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use std::path::Path;

fn quit_path(id: &str) -> String {
    format!("/{}", id.replace('.', "/").replace('-', "_"))
}

fn ensure_stopped(env: &dyn SystemEnv, id: &str, request_exit: bool) -> Result<(), String> {
    if stopped(env, id)? {
        return Ok(());
    }
    if request_exit {
        // Only ask an existing owner to quit. Never activate or force-kill an app.
        let sent = env
            .run_cmd(
                "/usr/bin/busctl",
                &[
                    "--user",
                    "--auto-start=no",
                    "--timeout=3s",
                    "call",
                    id,
                    &quit_path(id),
                    "org.gtk.Actions",
                    "Activate",
                    "sava{sv}",
                    "quit",
                    "0",
                    "0",
                ],
            )
            .is_ok_and(|out| out.success);
        if sent {
            for _ in 0..32 {
                std::thread::sleep(std::time::Duration::from_millis(250));
                if stopped(env, id)? {
                    return Ok(());
                }
            }
        }
    }
    Err(format!(
        "{id} sigue en ejecución. Usa Salir en la aplicación y vuelve a intentarlo."
    ))
}

pub fn close_vault_by_name_or_app(target: &str) -> ActionOutcome {
    close_vault_by_device(&resolve_vault_device_with_env(target, &RealEnv))
}

pub fn close_vault_by_device(device: &str) -> ActionOutcome {
    close_vault_by_device_with_env(device, &RealEnv)
}

pub fn close_vault_by_device_with_env(device: &str, env: &dyn SystemEnv) -> ActionOutcome {
    close(device, env, None)
}

/// Only an explicit user confirmation may request application exit.
pub fn close_after_app_exit(device: &str, id: &str) -> ActionOutcome {
    close(device, &RealEnv, Some(id))
}

fn close(device: &str, env: &dyn SystemEnv, confirmed: Option<&str>) -> ActionOutcome {
    let result = try_close(device, env, confirmed);
    ActionOutcome {
        action_id: "vault-closeVault".into(),
        success: result.is_ok(),
        message: match result {
            Ok(name) => format!("Bóveda cerrada · {name}"),
            Err(msg) => msg,
        },
    }
}

fn registered_device(device: &str, env: &dyn SystemEnv) -> Result<PlasmaVaultRecord, String> {
    let text = env
        .read_file(&env.home_dir().join(".config/plasmavaultrc"))
        .map_err(|_| "No se pudo leer el registro de bóvedas.")?;
    let mut records = parse_plasmavaultrc(&text)
        .into_iter()
        .filter(|r| r.device == device);
    let record = records.next().ok_or("Bóveda sin registrar.")?;
    if records.next().is_some() {
        return Err("Registro de bóveda duplicado.".into());
    }
    Ok(record)
}

fn try_close(device: &str, env: &dyn SystemEnv, confirmed: Option<&str>) -> Result<String, String> {
    let record = registered_device(device, env)?;
    let id = super::runtime::app_id(&env.home_dir(), &record);
    if let Some(expected) = confirmed {
        if Some(expected) != id {
            return Err("La aplicación asociada ha cambiado.".into());
        }
        // A private launch owns the device lock until the application exits.
        ensure_stopped(env, expected, true)?;
    }
    let _guard = if env.is_live_desktop() && id.is_some() {
        Some(super::session::lock_device(Path::new(device))?)
    } else {
        None
    };
    if let Some(id) = id {
        ensure_stopped(env, id, false)?;
    }
    unmount(&record, env)?;
    if let Some(id) = id {
        ensure_stopped(env, id, false)?;
    }
    Ok(record.name)
}

fn unmount(record: &PlasmaVaultRecord, env: &dyn SystemEnv) -> Result<(), String> {
    let mp = Path::new(&record.mount_point);
    if mounted_in_table(mp, env)? {
        let _ = dbus_vault_cmd_with_env("closeVault", &record.device, env);
        // Plasma can acknowledge a close without unmounting a direct FUSE vault.
        if is_path_mounted_with_env(mp, env) && unmount_fuse_path_with_env(mp, env) {
            notify_kde_vault_daemon(env);
        }
    }
    if mounted_in_table(mp, env)? || is_path_mounted_with_env(mp, env) {
        return Err(format!(
            "No se pudo confirmar el cierre de {}. Comprueba si hay archivos en uso.",
            record.name
        ));
    }
    Ok(())
}

#[test]
fn flatpak_object_path() {
    assert_eq!(quit_path("org.telegram.desktop"), "/org/telegram/desktop");
    assert_eq!(quit_path("org.example.Test-App"), "/org/example/Test_App");
}
