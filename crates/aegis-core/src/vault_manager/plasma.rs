use super::creation::prompt_password_with_env;
use super::filesystem::unmount_fuse_path_with_env;
use super::registration::notify_kde_vault_daemon;
use super::{PlasmaVaultRecord, home_dir};
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::sys::run_cmd;
use crate::wallet;
use std::fs;
use std::path::{Path, PathBuf};

pub fn is_vault_mounted(vault_name: &str) -> bool {
    let mp = home_dir().join("Vaults").join(vault_name);
    run_cmd("mountpoint", &["-q", &mp.to_string_lossy()])
        .map(|o| o.success)
        .unwrap_or(false)
}

pub(crate) fn is_path_mounted_with_env(mount_point: &Path, env: &dyn SystemEnv) -> bool {
    if let Ok(mounts) = env.read_file(Path::new("/proc/mounts")) {
        let target = mount_point.to_string_lossy();
        let target_real = fs::canonicalize(env.resolve_path(mount_point))
            .ok()
            .map(|p| p.to_string_lossy().to_string());
        for line in mounts.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 {
                let mp = parts[1].replace("\\040", " ");
                if mp == target || target_real.as_deref() == Some(mp.as_str()) {
                    return true;
                }
            }
        }
    }
    env.run_cmd("mountpoint", &["-q", &mount_point.to_string_lossy()])
        .map(|o| o.success)
        .unwrap_or(false)
}

pub fn parse_plasmavaultrc(content: &str) -> Vec<PlasmaVaultRecord> {
    let mut records = Vec::new();
    let mut current_sec: Option<String> = None;
    let mut name = String::new();
    let mut mount_point = String::new();
    let mut backend = String::from("gocryptfs");

    let flush = |sec: Option<String>,
                 name: &mut String,
                 mp: &mut String,
                 backend: &mut String,
                 records: &mut Vec<PlasmaVaultRecord>| {
        if let Some(dev) = sec
            && dev != "EncryptedDevices"
            && !mp.is_empty()
        {
            let resolved_name = if name.is_empty() {
                Path::new(mp.as_str())
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| dev.clone())
            } else {
                name.clone()
            };
            records.push(PlasmaVaultRecord {
                device: dev,
                name: resolved_name,
                mount_point: mp.clone(),
                backend: backend.clone(),
            });
        }
        name.clear();
        mp.clear();
        *backend = String::from("gocryptfs");
    };

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            flush(
                current_sec.take(),
                &mut name,
                &mut mount_point,
                &mut backend,
                &mut records,
            );
            current_sec = Some(line[1..line.len() - 1].to_string());
        } else if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "name" => name = v.trim().to_string(),
                "mountPoint" => mount_point = v.trim().to_string(),
                "backend" => backend = v.trim().to_string(),
                _ => {}
            }
        }
    }
    flush(
        current_sec.take(),
        &mut name,
        &mut mount_point,
        &mut backend,
        &mut records,
    );
    records
}

pub fn vault_exists(vault_name: &str) -> bool {
    let enc = home_dir()
        .join(".local/share/plasma-vault")
        .join(format!("{vault_name}.enc"));
    if enc.join("gocryptfs.conf").exists() {
        return true;
    }
    let rc = home_dir().join(".config/plasmavaultrc");
    if let Ok(txt) = fs::read_to_string(rc) {
        return txt
            .lines()
            .any(|l| l.trim() == format!("name={vault_name}"));
    }
    false
}

pub fn open_vault_by_device(device: &str) -> ActionOutcome {
    open_vault_by_device_with_env(device, &RealEnv)
}

pub fn close_vault_by_device(device: &str) -> ActionOutcome {
    close_vault_by_device_with_env(device, &RealEnv)
}

pub fn open_vault_by_device_with_env(device: &str, env: &dyn SystemEnv) -> ActionOutcome {
    open_vault_by_name_or_app_with_env(device, None, env)
}

pub fn close_vault_by_device_with_env(device: &str, env: &dyn SystemEnv) -> ActionOutcome {
    close_checked(device, env, None)
}

/// Called only after GTK confirms the specific application.
pub fn close_after_app_exit(device: &str, id: &str) -> ActionOutcome {
    close_checked(device, &RealEnv, Some(id))
}

fn close_checked(device: &str, env: &dyn SystemEnv, confirmed: Option<&str>) -> ActionOutcome {
    let outcome = |success, message: String| ActionOutcome {
        action_id: "vault-closeVault".into(),
        success,
        message,
    };
    let home = env.home_dir();
    let Some(r) = env
        .read_file(&home.join(".config/plasmavaultrc"))
        .ok()
        .and_then(|txt| {
            parse_plasmavaultrc(&txt)
                .into_iter()
                .find(|r| r.device == device)
        })
    else {
        return outcome(
            false,
            "No se pudo verificar el registro de la bóveda.".into(),
        );
    };
    let id = super::runtime::app_id(&home, &r);
    if confirmed.is_some() && confirmed != id {
        return outcome(false, "La aplicación asociada ha cambiado.".into());
    }
    let mp = Path::new(&r.mount_point);
    if let Some(id) = id
        && let Err(msg) = super::closing::ensure_stopped(env, id, confirmed.is_some())
    {
        return outcome(false, msg);
    }
    let _guard = if env.is_live_desktop() && id.is_some() {
        match super::session::lock_device(Path::new(device)) {
            Ok(guard) => Some(guard),
            Err(msg) => return outcome(false, msg),
        }
    } else {
        None
    };
    if let Some(id) = id
        && let Err(msg) = super::closing::ensure_stopped(env, id, false)
    {
        return outcome(false, msg);
    }
    if is_path_mounted_with_env(mp, env) {
        let _ = dbus_vault_cmd_with_env("closeVault", device, env);
        if is_path_mounted_with_env(mp, env) && unmount_fuse_path_with_env(mp, env) {
            notify_kde_vault_daemon(env);
        }
    }
    if env.read_file(Path::new("/proc/mounts")).is_err() || is_path_mounted_with_env(mp, env) {
        return outcome(
            false,
            format!(
                "No se pudo confirmar el cierre de {}. Comprueba si hay archivos en uso.",
                r.name
            ),
        );
    }
    if let Some(id) = id
        && let Err(msg) = super::closing::ensure_stopped(env, id, false)
    {
        return outcome(false, msg);
    }
    outcome(true, format!("Bóveda cerrada · {}", r.name))
}

/// Resolves a vault name (`Work`), Flatpak app ID (`org.telegram.desktop`),
/// or device path to its encrypted device path in `~/.config/plasmavaultrc`.
pub fn resolve_vault_device_with_env(target: &str, env: &dyn SystemEnv) -> String {
    let home = env.home_dir();
    let rc_path = home.join(".config/plasmavaultrc");
    if let Ok(txt) = env.read_file(&rc_path) {
        let records = parse_plasmavaultrc(&txt);
        let fp_mp = home
            .join(".var/app")
            .join(target)
            .to_string_lossy()
            .to_string();
        let classic_mp = home
            .join("Vaults")
            .join(target)
            .to_string_lossy()
            .to_string();
        for rec in &records {
            if rec.device == target
                || rec.name == target
                || rec.mount_point == target
                || rec.mount_point == fp_mp
                || rec.mount_point == classic_mp
                || rec.device.ends_with(&format!("/flatpak-{target}.enc"))
                || rec.device.ends_with(&format!("/{target}.enc"))
            {
                return rec.device.clone();
            }
        }
    }
    let fp_enc = home
        .join(".local/share/plasma-vault")
        .join(format!("flatpak-{target}.enc"));
    if env.path_exists(&fp_enc) {
        return fp_enc.to_string_lossy().to_string();
    }
    home.join(".local/share/plasma-vault")
        .join(format!("{target}.enc"))
        .to_string_lossy()
        .to_string()
}

fn resolve_vault_target_with_env(target: &str, env: &dyn SystemEnv) -> (String, PathBuf, PathBuf) {
    let home = env.home_dir();
    let rc_path = home.join(".config/plasmavaultrc");
    if let Ok(txt) = env.read_file(&rc_path) {
        let records = parse_plasmavaultrc(&txt);
        let fp_mp = home
            .join(".var/app")
            .join(target)
            .to_string_lossy()
            .to_string();
        let classic_mp = home
            .join("Vaults")
            .join(target)
            .to_string_lossy()
            .to_string();
        for rec in &records {
            if rec.device == target
                || rec.name == target
                || rec.mount_point == target
                || rec.mount_point == fp_mp
                || rec.mount_point == classic_mp
                || rec.device.ends_with(&format!("/flatpak-{target}.enc"))
                || rec.device.ends_with(&format!("/{target}.enc"))
            {
                let vid = extract_vault_id_from_device(&rec.device, &rec.name);
                return (
                    vid,
                    PathBuf::from(&rec.device),
                    PathBuf::from(&rec.mount_point),
                );
            }
        }
    }
    let fp_enc = home
        .join(".local/share/plasma-vault")
        .join(format!("flatpak-{target}.enc"));
    if env.path_exists(&fp_enc) {
        return (
            target.to_string(),
            fp_enc,
            home.join(".var/app").join(target),
        );
    }
    let classic_enc = home
        .join(".local/share/plasma-vault")
        .join(format!("{target}.enc"));
    (
        target.to_string(),
        classic_enc,
        home.join("Vaults").join(target),
    )
}

fn extract_vault_id_from_device(device: &str, fallback_name: &str) -> String {
    let fname = Path::new(device)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    if let Some(rest) = fname
        .strip_prefix("flatpak-")
        .and_then(|s| s.strip_suffix(".enc"))
    {
        return rest.to_string();
    }
    if let Some(rest) = fname.strip_suffix(".enc") {
        return rest.to_string();
    }
    fallback_name.to_string()
}

pub fn open_vault_by_name_or_app(target: &str) -> ActionOutcome {
    open_vault_by_name_or_app_with_env(target, None, &RealEnv)
}

/// Opens a vault using the Aegis `oo7` Master Wallet if enrolled (prompting ONLY for the single
/// Master Password, extracting the vault's unique 256-bit key in RAM, mounting `gocryptfs`, and
/// notifying KDE), or falling back to KDE Plasma Vault D-Bus for legacy/manual vaults.
pub fn open_vault_by_name_or_app_with_env(
    target: &str,
    master_password_override: Option<String>,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let (vault_id, enc_dir, mount_dir) = resolve_vault_target_with_env(target, env);

    let direct_required = || {
        env.is_live_desktop()
            && (super::access::for_mount(&mount_dir) != Ok(super::access::Mode::Monitor)
                || (mount_dir == env.home_dir().join(".var/app").join(&vault_id)
                    && enc_dir
                        == env
                            .home_dir()
                            .join(format!(".local/share/plasma-vault/flatpak-{vault_id}.enc"))
                    && wallet::is_vault_in_wallet_with_env(&vault_id, env)))
    };
    if direct_required() {
        let result = super::session::prepare_with_password(
            mount_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default(),
            master_password_override,
        );
        return ActionOutcome {
            action_id: format!("vault-open-{vault_id}"),
            success: result.is_ok(),
            message: result
                .err()
                .unwrap_or_else(|| "Bóveda protegida abierta.".into()),
        };
    }

    if is_path_mounted_with_env(&mount_dir, env) {
        return ActionOutcome {
            action_id: format!("vault-open-{vault_id}"),
            success: true,
            message: format!(
                "Vault '{vault_id}' is already open at {}.",
                mount_dir.display()
            ),
        };
    }

    let _guard = if env.is_live_desktop() && enc_dir.is_dir() {
        match super::session::lock_device(&enc_dir) {
            Ok(guard) => Some(guard),
            Err(message) => {
                return ActionOutcome {
                    action_id: format!("vault-open-{vault_id}"),
                    success: false,
                    message,
                };
            }
        }
    } else {
        None
    };

    if direct_required() {
        return ActionOutcome {
            action_id: format!("vault-open-{vault_id}"),
            success: false,
            message: "La política ha cambiado. Vuelve a abrir la bóveda.".into(),
        };
    }
    // 1) If managed by Aegis `oo7` Master Wallet -> unlock with ONE Master Password!
    if wallet::is_vault_in_wallet_with_env(&vault_id, env) {
        let automatic = (master_password_override.is_none()
            && crate::vault_monitor::load_autolock_config_with_env(env).mode(&vault_id)
                != crate::vault_monitor::OpenMode::Manual)
            .then(|| wallet::desktop::vault_key(&vault_id, env))
            .flatten();
        let vault_key = if let Some(key) = automatic {
            key
        } else {
            let master_pw = match master_password_override {
                Some(p) if !p.is_empty() => p,
                _ => match prompt_password_with_env(
                    &format!("Unlock Vault: {vault_id}"),
                    &format!("Enter your Aegis Master Password (oo7) to unlock '{vault_id}':"),
                    false,
                    env,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        return ActionOutcome {
                            action_id: format!("vault-open-{vault_id}"),
                            success: false,
                            message: e,
                        };
                    }
                },
            };

            match wallet::get_vault_key_with_env(&vault_id, &master_pw, env) {
                Ok(Some(k)) => k,
                Ok(None) => {
                    return ActionOutcome {
                        action_id: format!("vault-open-{vault_id}"),
                        success: false,
                        message: format!(
                            "No key found for '{vault_id}' inside Aegis oo7 Master Wallet."
                        ),
                    };
                }
                Err(e) => {
                    return ActionOutcome {
                        action_id: format!("vault-open-{vault_id}"),
                        success: false,
                        message: format!("{e}"),
                    };
                }
            }
        };

        let real_mp = env.resolve_path(&mount_dir);
        let _ = fs::create_dir_all(&real_mp);
        let mnt = env.run_cmd_with_stdin(
            "gocryptfs",
            &[
                "-q",
                "-nonempty",
                &enc_dir.to_string_lossy(),
                &mount_dir.to_string_lossy(),
            ],
            &format!("{vault_key}\n"),
        );

        return match mnt {
            Ok(o) if o.success => {
                notify_kde_vault_daemon(env);
                ActionOutcome {
                    action_id: format!("vault-open-{vault_id}"),
                    success: true,
                    message: format!(
                        "Unlocked '{vault_id}' via Aegis oo7 Master Wallet at {}.",
                        mount_dir.display()
                    ),
                }
            }
            Ok(o) => ActionOutcome {
                action_id: format!("vault-open-{vault_id}"),
                success: false,
                message: format!(
                    "gocryptfs mount failed for '{vault_id}': {}",
                    o.stderr.trim()
                ),
            },
            Err(e) => ActionOutcome {
                action_id: format!("vault-open-{vault_id}"),
                success: false,
                message: format!("Failed executing gocryptfs: {e}"),
            },
        };
    }

    // 2) Fallback for non-wallet vaults: KDE Plasma Vault D-Bus
    dbus_vault_cmd_with_env("openVault", &enc_dir.to_string_lossy(), env)
}

pub fn close_vault_by_name_or_app(target: &str) -> ActionOutcome {
    let dev = resolve_vault_device_with_env(target, &RealEnv);
    close_vault_by_device_with_env(&dev, &RealEnv)
}

pub(super) fn dbus_vault_cmd_with_env(
    method: &str,
    device: &str,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    match env.run_cmd(
        "busctl",
        &[
            "--user",
            "call",
            "org.kde.kded6",
            "/modules/plasmavault",
            "org.kde.plasmavault",
            method,
            "s",
            device,
        ],
    ) {
        Ok(o) if o.success => ActionOutcome {
            action_id: format!("vault-{method}"),
            success: true,
            message: format!("Plasma Vault `{method}` sent for {device}."),
        },
        Ok(o) => ActionOutcome {
            action_id: format!("vault-{method}"),
            success: false,
            message: format!("Plasma Vault `{method}` failed: {}", o.stderr.trim()),
        },
        Err(e) => ActionOutcome {
            action_id: format!("vault-{method}"),
            success: false,
            message: format!("D-Bus error: {e}"),
        },
    }
}
