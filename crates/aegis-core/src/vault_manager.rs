use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::sys::{command_exists, run_cmd};
use crate::wallet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

/// Protection state of an installed Flatpak application under Universal Flatpak Vaulting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FlatpakVaultMode {
    /// Plain unencrypted `~/.var/app/<app_id>`.
    Unprotected,
    /// Encrypted `gocryptfs` vault mounted directly onto `~/.var/app/<app_id>` (zero symlinks).
    DirectVault,
}

/// Complete live vaulting status for any installed Flatpak application.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlatpakAppVaultInfo {
    pub app_id: String,
    pub name: String,
    pub version: String,
    pub installation: String,
    pub mode: FlatpakVaultMode,
    pub vault_device: Option<String>,
    pub vault_name: Option<String>,
    pub mount_point: String,
    pub vault_open: bool,
    pub launcher_wrapped: bool,
    pub data_size_bytes: u64,
    pub running: bool,
    /// True if this Flatpak ID is in `AegisConfig::recommended_vault_flatpaks`.
    #[serde(default)]
    pub recommended_to_encrypt: bool,
    /// True if the user explicitly chose "Don't remind me again" for this Flatpak.
    #[serde(default)]
    pub suggestion_dismissed: bool,
    /// True if this vault's unique 256-bit key is stored in the Aegis `oo7` Master Wallet.
    #[serde(default)]
    pub managed_by_wallet: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct VaultSuggestionPrefs {
    dismissed_apps: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct PlasmaVaultRecord {
    pub device: String,
    pub name: String,
    pub mount_point: String,
    pub backend: String,
}

#[derive(Debug, Clone)]
struct VaultSymlinkRef {
    /// Path relative to `~/.var/app/<app_id>` (e.g. `.mozilla/firefox` or `.local/share/Steam`).
    rel_path: PathBuf,
    /// Absolute target inside `~/Vaults/<vault_name>/...`.
    target: PathBuf,
    /// Vault name extracted from `~/Vaults/<vault_name>/...`.
    vault_name: String,
}

fn home_dir() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()))
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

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
        if let Some(dev) = sec {
            if dev != "EncryptedDevices" && !mp.is_empty() {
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
        return txt.lines().any(|l| l.trim() == format!("name={vault_name}"));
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
    let rc_path = env.home_dir().join(".config/plasmavaultrc");
    let rec = env
        .read_file(&rc_path)
        .ok()
        .and_then(|txt| parse_plasmavaultrc(&txt).into_iter().find(|r| r.device == device));

    let out = dbus_vault_cmd_with_env("closeVault", device, env);

    // kded6 may return exit 0 without unmounting vaults mounted directly by gocryptfs (oo7)
    if let Some(ref r) = rec {
        let mp = Path::new(&r.mount_point);
        if !is_path_mounted_with_env(mp, env) {
            return ActionOutcome {
                action_id: "vault-closeVault".into(),
                success: true,
                message: format!("Locked vault '{}' ({}).", r.name, r.mount_point),
            };
        }
        if unmount_fuse_path_with_env(mp, env) {
            notify_kde_vault_daemon(env);
            return ActionOutcome {
                action_id: "vault-closeVault".into(),
                success: true,
                message: format!("Locked & unmounted vault '{}' ({}).", r.name, r.mount_point),
            };
        }
    }
    out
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

fn resolve_vault_target_with_env(
    target: &str,
    env: &dyn SystemEnv,
) -> (String, PathBuf, PathBuf) {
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
                return (vid, PathBuf::from(&rec.device), PathBuf::from(&rec.mount_point));
            }
        }
    }
    let fp_enc = home
        .join(".local/share/plasma-vault")
        .join(format!("flatpak-{target}.enc"));
    if env.path_exists(&fp_enc) {
        return (target.to_string(), fp_enc, home.join(".var/app").join(target));
    }
    let classic_enc = home
        .join(".local/share/plasma-vault")
        .join(format!("{target}.enc"));
    (target.to_string(), classic_enc, home.join("Vaults").join(target))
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

    if is_path_mounted_with_env(&mount_dir, env) {
        return ActionOutcome {
            action_id: format!("vault-open-{vault_id}"),
            success: true,
            message: format!("Vault '{vault_id}' is already open at {}.", mount_dir.display()),
        };
    }

    // 1) If managed by Aegis `oo7` Master Wallet -> unlock with ONE Master Password!
    if wallet::is_vault_in_wallet_with_env(&vault_id, env) {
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

        let vault_key = match wallet::get_vault_key_with_env(&vault_id, &master_pw, env) {
            Ok(Some(k)) => k,
            Ok(None) => {
                return ActionOutcome {
                    action_id: format!("vault-open-{vault_id}"),
                    success: false,
                    message: format!("No key found for '{vault_id}' inside Aegis oo7 Master Wallet."),
                };
            }
            Err(e) => {
                return ActionOutcome {
                    action_id: format!("vault-open-{vault_id}"),
                    success: false,
                    message: format!("{e}"),
                };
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
                message: format!("gocryptfs mount failed for '{vault_id}': {}", o.stderr.trim()),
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

fn dbus_vault_cmd_with_env(method: &str, device: &str, env: &dyn SystemEnv) -> ActionOutcome {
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

fn validate_vault_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 32 {
        return Err("Vault name must be 1–32 characters.".into());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("Vault name may only contain letters, numbers, '-' or '_'.".into());
    }
    Ok(())
}

pub fn validate_flatpak_id(app_id: &str) -> Result<(), String> {
    if app_id.len() < 3 || app_id.len() > 128 {
        return Err("Flatpak App ID must be 3–128 characters.".into());
    }
    if !app_id.contains('.')
        || app_id.starts_with('.')
        || app_id.ends_with('.')
        || app_id.contains("..")
    {
        return Err(format!(
            "Invalid Flatpak App ID '{app_id}' (expected reverse-DNS format like org.telegram.desktop)."
        ));
    }
    if !app_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        return Err(format!(
            "Flatpak App ID '{app_id}' contains unsupported characters."
        ));
    }
    Ok(())
}

fn prompt_password_with_env(
    title: &str,
    prompt: &str,
    new_password: bool,
    env: &dyn SystemEnv,
) -> Result<String, String> {
    if env.command_exists("kdialog") {
        let mode = if new_password {
            "--newpassword"
        } else {
            "--password"
        };
        let out = env
            .run_cmd("kdialog", &["--title", title, mode, prompt])
            .map_err(|e| format!("kdialog failed: {e}"))?;
        if !out.success {
            return Err("Operation cancelled by user.".into());
        }
        let pw = out.stdout.trim_end_matches(&['\r', '\n'][..]).to_string();
        if pw.is_empty() {
            return Err("Password cannot be empty.".into());
        }
        return Ok(pw);
    }

    if env.command_exists("zenity") {
        let out = env
            .run_cmd("zenity", &["--password", "--title", title])
            .map_err(|e| format!("zenity failed: {e}"))?;
        if !out.success {
            return Err("Operation cancelled by user.".into());
        }
        let pw = out.stdout.trim_end_matches(&['\r', '\n'][..]).to_string();
        if pw.is_empty() {
            return Err("Password cannot be empty.".into());
        }
        return Ok(pw);
    }

    Err("No GUI password dialog (kdialog/zenity) found; use `aegisctl vault encrypt <app_id> --password-stdin`.".into())
}

/// Creates a new standalone `gocryptfs` vault in `~/Vaults/<name>` and registers it in KDE Plasma Vaults.
pub fn create_vault(vault_name: &str, password_override: Option<String>) -> ActionOutcome {
    if let Err(msg) = validate_vault_name(vault_name) {
        return ActionOutcome {
            action_id: format!("vault-create-{vault_name}"),
            success: false,
            message: msg,
        };
    }

    if !command_exists("gocryptfs") {
        return ActionOutcome {
            action_id: format!("vault-create-{vault_name}"),
            success: false,
            message: "gocryptfs is not installed.".into(),
        };
    }

    let home = home_dir();
    let enc_dir = home
        .join(".local/share/plasma-vault")
        .join(format!("{vault_name}.enc"));
    let mount_dir = home.join("Vaults").join(vault_name);

    if enc_dir.join("gocryptfs.conf").exists() {
        return ActionOutcome {
            action_id: format!("vault-create-{vault_name}"),
            success: true,
            message: format!("Vault '{vault_name}' already exists at {}.", enc_dir.display()),
        };
    }

    let wallet_exists = wallet::wallet_exists_with_env(&RealEnv);
    let master_pw = match password_override {
        Some(p) if !p.is_empty() => p,
        _ => {
            let title = if wallet_exists {
                format!("Unlock Aegis Master Wallet for '{vault_name}'")
            } else {
                "Create Aegis Master Wallet (oo7)".into()
            };
            let prompt = if wallet_exists {
                format!("Enter your Aegis Master Password (oo7) to generate & store a unique 256-bit key for '{vault_name}':")
            } else {
                format!("Choose ONE Master Password for your Aegis oo7 Wallet (it will protect '{vault_name}' and all future vaults):")
            };
            match prompt_password_with_env(&title, &prompt, !wallet_exists, &RealEnv) {
                Ok(p) => p,
                Err(e) => {
                    return ActionOutcome {
                        action_id: format!("vault-create-{vault_name}"),
                        success: false,
                        message: e,
                    };
                }
            }
        }
    };

    if wallet_exists {
        if let Err(e) = wallet::verify_master_password_with_env(&master_pw, &RealEnv) {
            return ActionOutcome {
                action_id: format!("vault-create-{vault_name}"),
                success: false,
                message: format!("{e}"),
            };
        }
    }

    let password = match wallet::generate_vault_key() {
        Ok(k) => k,
        Err(e) => {
            return ActionOutcome {
                action_id: format!("vault-create-{vault_name}"),
                success: false,
                message: format!("Failed generating 256-bit vault key: {e}"),
            };
        }
    };

    if let Err(e) = fs::create_dir_all(&enc_dir).and_then(|_| fs::create_dir_all(&mount_dir)) {
        return ActionOutcome {
            action_id: format!("vault-create-{vault_name}"),
            success: false,
            message: format!("Failed to create vault directories: {e}"),
        };
    }

    // Initialize gocryptfs passing password via stdin (never in process args!)
    let init_res = Command::new("gocryptfs")
        .args(["-init", "-q", &enc_dir.to_string_lossy()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = writeln!(stdin, "{password}");
                let _ = writeln!(stdin, "{password}");
            }
            child.wait_with_output()
        });

    match init_res {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let _ = fs::remove_dir_all(&enc_dir);
            return ActionOutcome {
                action_id: format!("vault-create-{vault_name}"),
                success: false,
                message: format!(
                    "gocryptfs -init failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            };
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&enc_dir);
            return ActionOutcome {
                action_id: format!("vault-create-{vault_name}"),
                success: false,
                message: format!("Failed to execute gocryptfs: {e}"),
            };
        }
    }

    if let Err(e) = wallet::store_vault_key_with_env(
        vault_name,
        &format!("Aegis Vault: {vault_name}"),
        &password,
        &master_pw,
        &RealEnv,
    ) {
        let _ = fs::remove_dir_all(&enc_dir);
        return ActionOutcome {
            action_id: format!("vault-create-{vault_name}"),
            success: false,
            message: format!("Failed saving vault key to Aegis oo7 Master Wallet: {e}"),
        };
    }

    if let Err(e) = register_in_plasmavaultrc_with_env(&RealEnv, vault_name, &enc_dir, &mount_dir) {
        return ActionOutcome {
            action_id: format!("vault-create-{vault_name}"),
            success: false,
            message: format!("Vault initialized, but failed to update plasmavaultrc: {e}"),
        };
    }

    notify_kde_vault_daemon(&RealEnv);

    ActionOutcome {
        action_id: format!("vault-create-{vault_name}"),
        success: true,
        message: format!(
            "Vault '{vault_name}' created with unique 256-bit key stored in Aegis oo7 Master Wallet."
        ),
    }
}

pub fn create_custom_vault_interactive() -> ActionOutcome {
    if !command_exists("kdialog") {
        return ActionOutcome {
            action_id: "vault-create-custom".into(),
            success: false,
            message: "kdialog not available; use `aegisctl vault create <Name>`.".into(),
        };
    }
    let out = match run_cmd(
        "kdialog",
        &[
            "--title",
            "New Encrypted Vault",
            "--inputbox",
            "Enter a name for the new folder vault in ~/Vaults (e.g. Documents, Work, Taxes):",
        ],
    ) {
        Ok(o) if o.success => o.stdout.trim().to_string(),
        _ => {
            return ActionOutcome {
                action_id: "vault-create-custom".into(),
                success: false,
                message: "Cancelled.".into(),
            };
        }
    };
    create_vault(&out, None)
}

fn notify_kde_vault_daemon(env: &dyn SystemEnv) {
    let _ = env.run_cmd(
        "busctl",
        &[
            "--user",
            "call",
            "org.kde.kded6",
            "/modules/plasmavault",
            "org.kde.plasmavault",
            "updateStatus",
        ],
    );
}

fn register_in_plasmavaultrc_with_env(
    env: &dyn SystemEnv,
    name: &str,
    enc_dir: &Path,
    mount_dir: &Path,
) -> Result<(), String> {
    let rc_path = env.home_dir().join(".config/plasmavaultrc");
    let enc_str = enc_dir.to_string_lossy();
    let mount_str = mount_dir.to_string_lossy();

    let existing = env.read_file(&rc_path).unwrap_or_default();
    if existing.contains(&format!("[{enc_str}]")) {
        return Ok(());
    }

    let section_block = format!(
        "[{enc_str}]\nactivities=\nbackend=gocryptfs\nmountPoint={mount_str}\nname={name}\nofflineOnly=false\n\n"
    );

    let updated = if existing.contains("[EncryptedDevices]") {
        let mut out = String::new();
        let mut inserted_device = false;
        out.push_str(&section_block);
        for line in existing.lines() {
            out.push_str(line);
            out.push('\n');
            if line.trim() == "[EncryptedDevices]" && !inserted_device {
                out.push_str(&format!("{enc_str}=true\n"));
                inserted_device = true;
            }
        }
        out
    } else if existing.trim().is_empty() {
        format!("{section_block}[EncryptedDevices]\n{enc_str}=true\n")
    } else {
        format!("{existing}\n{section_block}[EncryptedDevices]\n{enc_str}=true\n")
    };

    env.write_file(&rc_path, &updated, 0o600)
        .map_err(|e| e.to_string())
}

fn unregister_from_plasmavaultrc_with_env(
    env: &dyn SystemEnv,
    enc_dir: &Path,
) -> Result<(), String> {
    let rc_path = env.home_dir().join(".config/plasmavaultrc");
    let Ok(existing) = env.read_file(&rc_path) else {
        return Ok(());
    };
    let enc_str = enc_dir.to_string_lossy().to_string();
    let target_header = format!("[{enc_str}]");
    let target_entry = format!("{enc_str}=");

    let mut out = String::new();
    let mut skip_section = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            skip_section = trimmed == target_header;
            if skip_section {
                continue;
            }
        }
        if skip_section {
            continue;
        }
        if trimmed.starts_with(&target_entry) {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }

    env.write_file(&rc_path, &out, 0o600)
        .map_err(|e| e.to_string())
}

fn unmount_fuse_path_with_env(mount_point: &Path, env: &dyn SystemEnv) -> bool {
    let mp_s = mount_point.to_string_lossy().to_string();
    for cmd in ["fusermount3", "fusermount"] {
        if env.command_exists(cmd) {
            if env
                .run_cmd(cmd, &["-u", &mp_s])
                .map(|o| o.success)
                .unwrap_or(false)
            {
                return true;
            }
        }
    }
    if env.command_exists("umount") {
        if env
            .run_cmd("umount", &[&mp_s])
            .map(|o| o.success)
            .unwrap_or(false)
        {
            return true;
        }
    }
    !is_path_mounted_with_env(mount_point, env)
}

fn dir_is_non_empty(path: &Path) -> bool {
    fs::read_dir(path)
        .ok()
        .and_then(|mut it| it.next())
        .is_some()
}

fn dir_size_bounded(path: &Path, max_entries: usize) -> u64 {
    let mut total = 0u64;
    let mut visited = 0usize;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if visited >= max_entries {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited >= max_entries {
                break;
            }
            let Ok(meta) = entry.path().symlink_metadata() else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Finds symlinks inside `app_dir` (up to depth 4) whose target lives inside `~/Vaults/<VaultName>/...`.
/// Used during `encrypt_flatpak_app` to transparently dereference and import external vault symlinks
/// directly into the new self-contained encrypted `~/.var/app/<app_id>` mount.
fn find_external_vault_symlinks(app_dir: &Path, vaults_root: &Path) -> Vec<VaultSymlinkRef> {
    let mut found = Vec::new();
    let mut stack = vec![(app_dir.to_path_buf(), PathBuf::new(), 0usize)];
    while let Some((cur_abs, cur_rel, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur_abs) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let rel = cur_rel.join(entry.file_name());
            let Ok(meta) = p.symlink_metadata() else {
                continue;
            };
            if meta.file_type().is_symlink() {
                if let Ok(target) = fs::read_link(&p) {
                    if let Some(vault_name) = extract_vault_name_from_target(&target, vaults_root) {
                        found.push(VaultSymlinkRef {
                            rel_path: rel,
                            target,
                            vault_name,
                        });
                    }
                }
            } else if meta.is_dir() && depth < 4 {
                stack.push((p, rel, depth + 1));
            }
        }
    }
    found
}

fn extract_vault_name_from_target(target: &Path, vaults_root: &Path) -> Option<String> {
    if let Ok(rel) = target.strip_prefix(vaults_root) {
        if let Some(first) = rel.components().next() {
            let v = first.as_os_str().to_string_lossy().to_string();
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    let t_str = target.to_string_lossy();
    if let Some(idx) = t_str.find("/Vaults/") {
        let rest = &t_str[idx + "/Vaults/".len()..];
        if let Some(vname) = rest.split('/').next() {
            if !vname.is_empty() {
                return Some(vname.to_string());
            }
        }
    }
    None
}

/// Computes a clean relative path from `from_dir` to `to_path` (both relative to the same root).
fn make_relative_path(from_dir: &Path, to_path: &Path) -> PathBuf {
    let from_comps: Vec<Component<'_>> = from_dir.components().collect();
    let to_comps: Vec<Component<'_>> = to_path.components().collect();

    let mut common = 0usize;
    while common < from_comps.len()
        && common < to_comps.len()
        && from_comps[common] == to_comps[common]
    {
        common += 1;
    }

    let mut rel = PathBuf::new();
    for _ in common..from_comps.len() {
        rel.push("..");
    }
    for comp in &to_comps[common..] {
        rel.push(comp.as_os_str());
    }
    if rel.as_os_str().is_empty() {
        rel.push(".");
    }
    rel
}

/// Rewrites any internal symlinks inside `staging_root` that still point to a migrated
/// external `~/Vaults/...` path so they become portable relative symlinks inside `~/.var/app/<app_id>`
/// (valid both on the host and inside Flatpak's sandbox!).
fn rewrite_internal_vault_symlinks(staging_root: &Path, migrated: &[VaultSymlinkRef]) {
    if migrated.is_empty() {
        return;
    }
    let mut stack = vec![(staging_root.to_path_buf(), PathBuf::new(), 0usize)];
    while let Some((cur_abs, cur_rel, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur_abs) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let rel = cur_rel.join(entry.file_name());
            let Ok(meta) = p.symlink_metadata() else {
                continue;
            };
            if meta.file_type().is_symlink() {
                if let Ok(raw_target) = fs::read_link(&p) {
                    // Normalize trailing slash before matching migrated prefix
                    let target_clean = PathBuf::from(
                        raw_target
                            .to_string_lossy()
                            .trim_end_matches('/'),
                    );
                    for m in migrated {
                        let m_clean = PathBuf::from(
                            m.target.to_string_lossy().trim_end_matches('/'),
                        );
                        if let Ok(suffix) = target_clean.strip_prefix(&m_clean) {
                            let new_dest_rel = if suffix.as_os_str().is_empty() {
                                m.rel_path.clone()
                            } else {
                                m.rel_path.join(suffix)
                            };
                            let parent_rel = rel.parent().unwrap_or(Path::new(""));
                            let rel_link = make_relative_path(parent_rel, &new_dest_rel);
                            let _ = fs::remove_file(&p);
                            let _ = std::os::unix::fs::symlink(&rel_link, &p);
                            break;
                        }
                    }
                }
            } else if meta.is_dir() && depth < 4 {
                stack.push((p, rel, depth + 1));
            }
        }
    }
}

/// Strips obsolete `~/Vaults/...` entries from `~/.local/share/flatpak/overrides/<app_id>`
/// while preserving every other override (`!home`, `!host`, `!x11`, `dri`, `xdg-download`,
/// `~/Juegos/SteamLibrary`, NVIDIA environment variables, etc.).
fn strip_vault_entries_from_flatpak_override(app_id: &str, env: &dyn SystemEnv) {
    let override_path = env
        .home_dir()
        .join(".local/share/flatpak/overrides")
        .join(app_id);
    let Ok(content) = env.read_file(&override_path) else {
        return;
    };
    if !content.contains("/Vaults/") {
        return;
    }

    let mut out = String::new();
    let mut changed = false;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("filesystems=") {
            let kept: Vec<&str> = rest
                .split(';')
                .filter(|item| !item.is_empty())
                .filter(|item| {
                    if item.contains("/Vaults/") {
                        changed = true;
                        false
                    } else {
                        true
                    }
                })
                .collect();
            if !kept.is_empty() {
                out.push_str("filesystems=");
                out.push_str(&kept.join(";"));
                out.push_str(";\n");
            }
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }

    if changed {
        let _ = env.write_file(&override_path, &out, 0o644);
    }
}

fn running_flatpak_ids_with_env(env: &dyn SystemEnv) -> HashSet<String> {
    let mut running = HashSet::new();
    if let Ok(out) = env.run_cmd("flatpak", &["ps", "--columns=application"]) {
        if out.success {
            for line in out.stdout.lines() {
                let id = line.trim();
                if validate_flatpak_id(id).is_ok() {
                    running.insert(id.to_string());
                }
            }
        }
    }
    running
}

fn is_launcher_wrapped_with_env(app_id: &str, env: &dyn SystemEnv) -> bool {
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

fn unwrap_flatpak_launcher_with_env(app_id: &str, env: &dyn SystemEnv) -> bool {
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

fn suggestion_prefs_path_with_env(env: &dyn SystemEnv) -> PathBuf {
    env.home_dir().join(".config/aegis/vault-suggestions.json")
}

/// Loads the set of Flatpak App IDs for which the user chose "Don't remind me again".
pub fn load_dismissed_vault_suggestions() -> BTreeSet<String> {
    load_dismissed_vault_suggestions_with_env(&RealEnv)
}

pub fn load_dismissed_vault_suggestions_with_env(env: &dyn SystemEnv) -> BTreeSet<String> {
    let path = suggestion_prefs_path_with_env(env);
    env.read_file(&path)
        .ok()
        .and_then(|txt| serde_json::from_str::<VaultSuggestionPrefs>(&txt).ok())
        .map(|p| p.dismissed_apps)
        .unwrap_or_default()
}

fn save_dismissed_vault_suggestions_with_env(
    dismissed: &BTreeSet<String>,
    env: &dyn SystemEnv,
) -> Result<(), String> {
    let path = suggestion_prefs_path_with_env(env);
    let prefs = VaultSuggestionPrefs {
        dismissed_apps: dismissed.clone(),
    };
    let json = serde_json::to_string_pretty(&prefs).map_err(|e| e.to_string())?;
    env.write_file(&path, &format!("{json}\n"), 0o600)
        .map_err(|e| e.to_string())
}

/// Permanently suppresses vault encryption reminders for a specific Flatpak App ID.
pub fn dismiss_flatpak_suggestion(app_id: &str) -> ActionOutcome {
    dismiss_flatpak_suggestion_with_env(app_id, &RealEnv)
}

pub fn dismiss_flatpak_suggestion_with_env(app_id: &str, env: &dyn SystemEnv) -> ActionOutcome {
    let action_id = format!("vault-dismiss-{app_id}");
    if let Err(msg) = validate_flatpak_id(app_id) {
        return ActionOutcome {
            action_id,
            success: false,
            message: msg,
        };
    }

    let mut dismissed = load_dismissed_vault_suggestions_with_env(env);
    dismissed.insert(app_id.to_string());
    match save_dismissed_vault_suggestions_with_env(&dismissed, env) {
        Ok(()) => ActionOutcome {
            action_id,
            success: true,
            message: format!("Encryption reminders dismissed permanently for '{app_id}'."),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Failed saving dismissal preference: {e}"),
        },
    }
}

/// Re-enables vault encryption reminders for one Flatpak App ID, or all of them if `app_id` is `None`.
pub fn reset_flatpak_suggestion(app_id: Option<&str>) -> ActionOutcome {
    reset_flatpak_suggestion_with_env(app_id, &RealEnv)
}

pub fn reset_flatpak_suggestion_with_env(
    app_id: Option<&str>,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let mut dismissed = load_dismissed_vault_suggestions_with_env(env);
    let msg = match app_id {
        Some(id) => {
            if let Err(err) = validate_flatpak_id(id) {
                return ActionOutcome {
                    action_id: format!("vault-undismiss-{id}"),
                    success: false,
                    message: err,
                };
            }
            dismissed.remove(id);
            format!("Encryption reminders re-enabled for '{id}'.")
        }
        None => {
            dismissed.clear();
            "All dismissed encryption reminders have been reset.".into()
        }
    };
    match save_dismissed_vault_suggestions_with_env(&dismissed, env) {
        Ok(()) => ActionOutcome {
            action_id: "vault-undismiss".into(),
            success: true,
            message: msg,
        },
        Err(e) => ActionOutcome {
            action_id: "vault-undismiss".into(),
            success: false,
            message: format!("Failed updating dismissal preferences: {e}"),
        },
    }
}

/// Discovers all installed Flatpak applications and inspects their Universal Flatpak Vaulting state.
pub fn list_flatpak_apps() -> Vec<FlatpakAppVaultInfo> {
    let cfg = AegisConfig::load();
    list_flatpak_apps_for_config_with_env(&cfg, &RealEnv)
}

pub fn list_flatpak_apps_with_env(env: &dyn SystemEnv) -> Vec<FlatpakAppVaultInfo> {
    let cfg = AegisConfig::load_with_env(env);
    list_flatpak_apps_for_config_with_env(&cfg, env)
}

pub fn list_flatpak_apps_for_config(cfg: &AegisConfig) -> Vec<FlatpakAppVaultInfo> {
    list_flatpak_apps_for_config_with_env(cfg, &RealEnv)
}

pub fn list_flatpak_apps_for_config_with_env(
    cfg: &AegisConfig,
    env: &dyn SystemEnv,
) -> Vec<FlatpakAppVaultInfo> {
    let Ok(out) = env.run_cmd(
        "flatpak",
        &[
            "list",
            "--app",
            "--columns=application,name,version,installation",
        ],
    ) else {
        return Vec::new();
    };
    if !out.success {
        return Vec::new();
    }

    let home = env.home_dir();
    let rc_content = env
        .read_file(&home.join(".config/plasmavaultrc"))
        .unwrap_or_default();
    let vault_records = parse_plasmavaultrc(&rc_content);
    let running_apps = running_flatpak_ids_with_env(env);
    let recommended_set: HashSet<&str> = cfg
        .recommended_vault_flatpaks
        .iter()
        .map(|s| s.as_str())
        .collect();
    let dismissed_set = load_dismissed_vault_suggestions_with_env(env);

    let mut apps = Vec::new();

    for raw in out.stdout.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = if line.contains('\t') {
            line.split('\t').map(|s| s.trim()).collect()
        } else {
            line.split_whitespace().collect()
        };
        let Some(app_id) = cols.first().copied() else {
            continue;
        };
        if validate_flatpak_id(app_id).is_err() {
            continue;
        }

        let name = cols
            .get(1)
            .copied()
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| app_id.rsplit('.').next().unwrap_or(app_id).to_string());
        let version = cols.get(2).copied().unwrap_or("").to_string();
        let installation = cols.get(3).copied().unwrap_or("system").to_string();

        let mount_dir = home.join(".var/app").join(app_id);
        let mount_dir_str = mount_dir.to_string_lossy().to_string();
        let default_enc = home
            .join(".local/share/plasma-vault")
            .join(format!("flatpak-{app_id}.enc"));

        let direct_rec = vault_records.iter().find(|r| {
            r.mount_point == mount_dir_str || r.device == default_enc.to_string_lossy()
        });

        let (mode, vault_device, vault_name, vault_open, data_size_bytes) =
            if let Some(rec) = direct_rec {
                let open = is_path_mounted_with_env(&mount_dir, env);
                let size_path = if open {
                    env.resolve_path(&mount_dir)
                } else {
                    env.resolve_path(Path::new(&rec.device))
                };
                (
                    FlatpakVaultMode::DirectVault,
                    Some(rec.device.clone()),
                    Some(rec.name.clone()),
                    open,
                    dir_size_bounded(&size_path, 4000),
                )
            } else if env.path_exists(&default_enc.join("gocryptfs.conf")) {
                let open = is_path_mounted_with_env(&mount_dir, env);
                let size_path = if open {
                    env.resolve_path(&mount_dir)
                } else {
                    env.resolve_path(&default_enc)
                };
                (
                    FlatpakVaultMode::DirectVault,
                    Some(default_enc.to_string_lossy().to_string()),
                    Some(format!("Flatpak: {name}")),
                    open,
                    dir_size_bounded(&size_path, 4000),
                )
            } else {
                let size_path = env.resolve_path(&mount_dir);
                (
                    FlatpakVaultMode::Unprotected,
                    None,
                    None,
                    false,
                    dir_size_bounded(&size_path, 4000),
                )
            };

        let launcher_wrapped = is_launcher_wrapped_with_env(app_id, env);
        let running = running_apps.contains(app_id);
        let recommended_to_encrypt = recommended_set.contains(app_id);
        let suggestion_dismissed = dismissed_set.contains(app_id);
        let managed_by_wallet = wallet::is_vault_in_wallet_with_env(app_id, env);

        apps.push(FlatpakAppVaultInfo {
            app_id: app_id.to_string(),
            name,
            version,
            installation,
            mode,
            vault_device,
            vault_name,
            mount_point: mount_dir_str,
            vault_open,
            launcher_wrapped,
            data_size_bytes,
            running,
            recommended_to_encrypt,
            suggestion_dismissed,
            managed_by_wallet,
        });
    }

    // Sort: DirectVault first, then Recommended Unprotected, then other Unprotected
    apps.sort_by(|a, b| {
        let rank = |app: &FlatpakAppVaultInfo| match app.mode {
            FlatpakVaultMode::DirectVault => 0u8,
            FlatpakVaultMode::Unprotected if app.recommended_to_encrypt && !app.suggestion_dismissed => 1u8,
            FlatpakVaultMode::Unprotected => 2u8,
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    apps
}

/// Returns installed Flatpaks that are recommended to encrypt, currently unprotected,
/// and have NOT been dismissed by the user ("Don't remind me again").
pub fn pending_vault_suggestions(cfg: &AegisConfig) -> Vec<FlatpakAppVaultInfo> {
    pending_vault_suggestions_with_env(cfg, &RealEnv)
}

pub fn pending_vault_suggestions_with_env(
    cfg: &AegisConfig,
    env: &dyn SystemEnv,
) -> Vec<FlatpakAppVaultInfo> {
    list_flatpak_apps_for_config_with_env(cfg, env)
        .into_iter()
        .filter(|app| {
            matches!(app.mode, FlatpakVaultMode::Unprotected)
                && app.recommended_to_encrypt
                && !app.suggestion_dismissed
        })
        .collect()
}

/// Universal Flatpak Vaulting: creates a dedicated `gocryptfs` vault mounted directly on
/// `~/.var/app/<app_id>`, safely migrates existing app data (automatically dereferencing
/// any external `~/Vaults/...` symlinks directly into encrypted storage and cleaning obsolete
/// Flatpak overrides), registers the vault in KDE Plasma Vaults, and wraps the `.desktop` launcher.
pub fn encrypt_flatpak_app(app_id: &str, password_override: Option<String>) -> ActionOutcome {
    encrypt_flatpak_app_with_env(app_id, password_override, &RealEnv)
}

pub fn encrypt_flatpak_app_with_env(
    app_id: &str,
    password_override: Option<String>,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let action_id = format!("vault-encrypt-{app_id}");

    if let Err(msg) = validate_flatpak_id(app_id) {
        return ActionOutcome {
            action_id,
            success: false,
            message: msg,
        };
    }

    // 1. Verify Flatpak app is installed
    let installed = env
        .run_cmd("flatpak", &["info", app_id])
        .map(|o| o.success)
        .unwrap_or(false);
    if !installed {
        return ActionOutcome {
            action_id,
            success: false,
            message: format!("Flatpak app '{app_id}' is not installed."),
        };
    }

    let friendly_name = list_flatpak_apps_with_env(env)
        .into_iter()
        .find(|a| a.app_id == app_id)
        .map(|a| a.name)
        .unwrap_or_else(|| app_id.rsplit('.').next().unwrap_or(app_id).to_string());

    // 2. Refuse if the Flatpak is currently running
    if running_flatpak_ids_with_env(env).contains(app_id) {
        return ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Close {friendly_name} ({app_id}) before encrypting its Flatpak vault."
            ),
        };
    }

    let home = env.home_dir();
    let app_dir = home.join(".var/app").join(app_id);
    let real_app_dir = env.resolve_path(&app_dir);
    let vaults_root = home.join("Vaults");
    let enc_dir = home
        .join(".local/share/plasma-vault")
        .join(format!("flatpak-{app_id}.enc"));
    let real_enc_dir = env.resolve_path(&enc_dir);
    let vault_display_name = format!("Flatpak: {friendly_name}");

    // 3. Idempotent path: direct vault already initialized -> ensure registration + launcher wrap
    if env.path_exists(&enc_dir.join("gocryptfs.conf")) {
        if let Err(e) =
            register_in_plasmavaultrc_with_env(env, &vault_display_name, &enc_dir, &app_dir)
        {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Vault exists, but failed updating plasmavaultrc: {e}"),
            };
        }
        notify_kde_vault_daemon(env);
        let wrapped = wrap_flatpak_launcher_with_env(app_id, &enc_dir, &app_dir, env);
        return ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "{friendly_name} ({app_id}) is already encrypted in '{vault_display_name}'. {}",
                if wrapped {
                    "Desktop launcher verified & wrapped."
                } else {
                    "Vault registration verified."
                }
            ),
        };
    }

    // 4. Detect any external ~/Vaults/<Name>/... symlinks to migrate seamlessly
    let external_vault_links = if real_app_dir.is_dir() {
        find_external_vault_symlinks(&real_app_dir, &env.resolve_path(&vaults_root))
    } else {
        Vec::new()
    };

    for link in &external_vault_links {
        let src_vault_mp = vaults_root.join(&link.vault_name);
        if !is_path_mounted_with_env(&src_vault_mp, env) {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!(
                    "Unlock vault '{}' first so Aegis can migrate {}'s existing data directly into its encrypted Flatpak vault.",
                    link.vault_name, friendly_name
                ),
            };
        }
        let real_target = env.resolve_path(&link.target);
        if !real_target.exists() {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!(
                    "Symlink target {} does not exist (is vault '{}' mounted properly?).",
                    link.target.display(),
                    link.vault_name
                ),
            };
        }
    }

    if !env.command_exists("gocryptfs") {
        return ActionOutcome {
            action_id,
            success: false,
            message: "gocryptfs is not installed. Install `gocryptfs` first.".into(),
        };
    }

    // 5. Obtain Aegis Master Password (oo7) and generate a unique 256-bit key for this app's vault
    let wallet_exists = wallet::wallet_exists_with_env(env);
    let master_password = match password_override {
        Some(p) if !p.is_empty() => p,
        _ => {
            let title = if wallet_exists {
                format!("Unlock Aegis Master Wallet — Encrypt {friendly_name}")
            } else {
                "Create Aegis Master Wallet (oo7)".into()
            };
            let prompt = if wallet_exists {
                format!(
                    "Enter your Aegis Master Password (oo7) to encrypt '{friendly_name}' ({app_id}) with a unique 256-bit key:"
                )
            } else {
                format!(
                    "Choose ONE strong Master Password for your Aegis oo7 Wallet.\nEvery encrypted Flatpak (starting with '{friendly_name}') will get its own unique 256-bit key:"
                )
            };
            match prompt_password_with_env(&title, &prompt, !wallet_exists, env) {
                Ok(p) => p,
                Err(e) => {
                    return ActionOutcome {
                        action_id,
                        success: false,
                        message: e,
                    };
                }
            }
        }
    };

    // Verify Master Password BEFORE touching any app files
    if wallet_exists {
        if let Err(e) = wallet::verify_master_password_with_env(&master_password, env) {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("{e}"),
            };
        }
    }

    let password = match wallet::generate_vault_key() {
        Ok(k) => k,
        Err(e) => {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed generating 256-bit vault key: {e}"),
            };
        }
    };

    // 6. Initialize encrypted backing directory (`0700`)
    if let Err(e) = fs::create_dir_all(&real_enc_dir)
        .and_then(|_| fs::set_permissions(&real_enc_dir, fs::Permissions::from_mode(0o700)))
    {
        return ActionOutcome {
            action_id,
            success: false,
            message: format!("Failed creating {}: {e}", enc_dir.display()),
        };
    }

    let init_stdin = format!("{password}\n{password}\n");
    let init_out = env.run_cmd_with_stdin(
        "gocryptfs",
        &["-init", "-q", &enc_dir.to_string_lossy()],
        &init_stdin,
    );
    match init_out {
        Ok(o) if o.success => {}
        Ok(o) => {
            let _ = fs::remove_dir_all(&real_enc_dir);
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("gocryptfs -init failed: {}", o.stderr.trim()),
            };
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&real_enc_dir);
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed to run gocryptfs -init: {e}"),
            };
        }
    }

    // 7. Special Steam optimization: if Steam has a local `steamapps/common` game library inside
    //    `~/.var/app/com.valvesoftware.Steam` (and no external SteamLibrary override already configured),
    //    keep large games outside FUSE at `~/SteamLibrary` for native NVMe speed.
    let mut steam_note = String::new();
    if app_id == "com.valvesoftware.Steam" {
        let existing_override = env
            .read_file(&home.join(".local/share/flatpak/overrides/com.valvesoftware.Steam"))
            .unwrap_or_default();
        let has_external_lib = existing_override.contains("SteamLibrary");
        if !has_external_lib {
            let games_dir = home.join("SteamLibrary");
            let real_games_dir = env.resolve_path(&games_dir);
            let steamapps_path = real_app_dir.join("data/Steam/steamapps");
            let has_local_games = steamapps_path.is_dir()
                && !steamapps_path.is_symlink()
                && dir_is_non_empty(&steamapps_path.join("common"));
            if has_local_games {
                let _ = fs::create_dir_all(&real_games_dir);
                let cp = env.run_cmd(
                    "cp",
                    &[
                        "-a",
                        &format!("{}/.", steamapps_path.to_string_lossy()),
                        &real_games_dir.to_string_lossy(),
                    ],
                );
                if cp.map(|o| o.success).unwrap_or(false) {
                    let _ = fs::remove_dir_all(&steamapps_path);
                    let _ = std::os::unix::fs::symlink(&games_dir, &steamapps_path);
                }
                let fs_arg = format!("--filesystem={}", games_dir.display());
                let _ = env.run_cmd("flatpak", &["override", "--user", &fs_arg, app_id]);
                steam_note = " (~/SteamLibrary kept outside FUSE for native game speed)".into();
            }
        }
    }

    // 8. Safe migration into the encrypted vault using a private staging mount
    let pid = std::process::id();
    let staging_dir = home
        .join(".local/share/plasma-vault")
        .join(format!(".staging-{app_id}-{pid}"));
    let real_staging_dir = env.resolve_path(&staging_dir);

    let has_existing_data = real_app_dir.is_dir() && dir_is_non_empty(&real_app_dir);

    if has_existing_data {
        if let Err(e) = fs::create_dir_all(&real_staging_dir)
            .and_then(|_| fs::set_permissions(&real_staging_dir, fs::Permissions::from_mode(0o700)))
        {
            let _ = fs::remove_dir_all(&real_enc_dir);
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed creating staging dir: {e}"),
            };
        }

        let mount_stdin = format!("{password}\n");
        let mnt = env.run_cmd_with_stdin(
            "gocryptfs",
            &[
                "-q",
                &enc_dir.to_string_lossy(),
                &staging_dir.to_string_lossy(),
            ],
            &mount_stdin,
        );
        if !mnt.as_ref().map(|o| o.success).unwrap_or(false) {
            let err = match mnt {
                Ok(o) => o.stderr.trim().to_string(),
                Err(e) => e.to_string(),
            };
            let _ = fs::remove_dir_all(&real_staging_dir);
            let _ = fs::remove_dir_all(&real_enc_dir);
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed mounting new vault for migration: {err}"),
            };
        }

        let cp = env.run_cmd(
            "cp",
            &[
                "-a",
                &format!("{}/.", app_dir.to_string_lossy()),
                &staging_dir.to_string_lossy(),
            ],
        );

        // Materialize any external ~/Vaults/<V>/... symlinks directly inside the encrypted staging mount
        let mut deref_err: Option<String> = None;
        if cp.as_ref().map(|o| o.success).unwrap_or(false) && !external_vault_links.is_empty() {
            for link in &external_vault_links {
                let dst_logical = staging_dir.join(&link.rel_path);
                let dst_real = real_staging_dir.join(&link.rel_path);
                let src_real = env.resolve_path(&link.target);

                // Remove the copied symlink in staging before replacing with actual data
                let _ = fs::remove_file(&dst_real);

                if src_real.is_dir() {
                    if let Err(e) = fs::create_dir_all(&dst_real) {
                        deref_err = Some(format!("mkdir {}: {e}", dst_logical.display()));
                        break;
                    }
                    if dir_is_non_empty(&src_real) {
                        let res = env.run_cmd(
                            "cp",
                            &[
                                "-a",
                                &format!("{}/.", link.target.to_string_lossy()),
                                &dst_logical.to_string_lossy(),
                            ],
                        );
                        if !res.as_ref().map(|o| o.success).unwrap_or(false) {
                            deref_err = Some(match res {
                                Ok(o) => format!("cp {}: {}", link.target.display(), o.stderr.trim()),
                                Err(e) => format!("cp {}: {e}", link.target.display()),
                            });
                            break;
                        }
                    }
                } else {
                    let res = env.run_cmd(
                        "cp",
                        &[
                            "-a",
                            &link.target.to_string_lossy(),
                            &dst_logical.to_string_lossy(),
                        ],
                    );
                    if !res.as_ref().map(|o| o.success).unwrap_or(false) {
                        deref_err = Some(match res {
                            Ok(o) => format!("cp {}: {}", link.target.display(), o.stderr.trim()),
                            Err(e) => format!("cp {}: {e}", link.target.display()),
                        });
                        break;
                    }
                }
            }

            if deref_err.is_none() {
                rewrite_internal_vault_symlinks(&real_staging_dir, &external_vault_links);
            }
        }

        let unmounted = unmount_fuse_path_with_env(&staging_dir, env);
        let _ = fs::remove_dir(&real_staging_dir);

        if !cp.as_ref().map(|o| o.success).unwrap_or(false) || deref_err.is_some() || !unmounted {
            let err = if let Some(de) = deref_err {
                de
            } else {
                match cp {
                    Ok(o) if !o.success => format!("cp failed: {}", o.stderr.trim()),
                    Err(e) => format!("cp error: {e}"),
                    _ => "failed to cleanly unmount staging vault".into(),
                }
            };
            let _ = fs::remove_dir_all(&real_enc_dir);
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Migration aborted safely (original data untouched): {err}"),
            };
        }
    }

    // 9. Swap original ~/.var/app/<app_id> with an empty mountpoint, verify mount, then wipe plaintext backup
    let backup_dir = home
        .join(".var/app")
        .join(format!("{app_id}.aegis-backup-{pid}"));
    let real_backup_dir = env.resolve_path(&backup_dir);
    let mut moved_to_backup = false;

    if let Some(parent) = real_app_dir.parent() {
        let _ = fs::create_dir_all(parent);
    }

    if real_app_dir.exists() {
        if let Err(e) = fs::rename(&real_app_dir, &real_backup_dir) {
            let _ = fs::remove_dir_all(&real_enc_dir);
            return ActionOutcome {
                action_id,
                success: false,
                message: format!(
                    "Failed preparing mountpoint {} (original data untouched): {e}",
                    app_dir.display()
                ),
            };
        }
        moved_to_backup = true;
    }

    if let Err(e) = fs::create_dir_all(&real_app_dir)
        .and_then(|_| fs::set_permissions(&real_app_dir, fs::Permissions::from_mode(0o700)))
    {
        if moved_to_backup {
            let _ = fs::rename(&real_backup_dir, &real_app_dir);
        }
        let _ = fs::remove_dir_all(&real_enc_dir);
        return ActionOutcome {
            action_id,
            success: false,
            message: format!("Failed creating empty mountpoint: {e}"),
        };
    }

    // Verify end-to-end mount directly on ~/.var/app/<app_id>, then unmount cleanly so vault starts LOCKED
    let verify_mnt = env.run_cmd_with_stdin(
        "gocryptfs",
        &[
            "-q",
            &enc_dir.to_string_lossy(),
            &app_dir.to_string_lossy(),
        ],
        &format!("{password}\n"),
    );
    let verified = verify_mnt.as_ref().map(|o| o.success).unwrap_or(false)
        && unmount_fuse_path_with_env(&app_dir, env);

    if !verified {
        let _ = unmount_fuse_path_with_env(&app_dir, env);
        let _ = fs::remove_dir_all(&real_app_dir);
        if moved_to_backup {
            let _ = fs::rename(&real_backup_dir, &real_app_dir);
        }
        let _ = fs::remove_dir_all(&real_enc_dir);
        let err = match verify_mnt {
            Ok(o) if !o.success => o.stderr.trim().to_string(),
            Err(e) => e.to_string(),
            _ => "unmount check failed".into(),
        };
        return ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Mount verification on {} failed (rolled back cleanly): {err}",
                app_dir.display()
            ),
        };
    }

    // Store the unique 256-bit vault key in Aegis `oo7` Master Wallet BEFORE wiping backup!
    if let Err(e) = wallet::store_vault_key_with_env(
        app_id,
        &vault_display_name,
        &password,
        &master_password,
        env,
    ) {
        let _ = fs::remove_dir_all(&real_app_dir);
        if moved_to_backup {
            let _ = fs::rename(&real_backup_dir, &real_app_dir);
        }
        let _ = fs::remove_dir_all(&real_enc_dir);
        return ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Failed storing key in Aegis oo7 Master Wallet (rolled back cleanly): {e}"
            ),
        };
    }

    // Plaintext backup can now be safely removed so no unencrypted copy remains on disk
    if moved_to_backup {
        let _ = fs::remove_dir_all(&real_backup_dir);
    }

    // Clean obsolete ~/Vaults/... entries from Flatpak overrides when migrating from external vault symlinks
    let mut migrated_note = String::new();
    if !external_vault_links.is_empty() {
        strip_vault_entries_from_flatpak_override(app_id, env);
        migrated_note = format!(
            " (imported {} symlink(s) from external vault & cleaned Flatpak overrides)",
            external_vault_links.len()
        );
    }

    // 10. Register in KDE Plasma Vaults and wrap .desktop launcher
    if let Err(e) =
        register_in_plasmavaultrc_with_env(env, &vault_display_name, &enc_dir, &app_dir)
    {
        return ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "App encrypted at {}, but failed updating plasmavaultrc: {e}",
                enc_dir.display()
            ),
        };
    }

    notify_kde_vault_daemon(env);
    let launcher_wrapped = wrap_flatpak_launcher_with_env(app_id, &enc_dir, &app_dir, env);
    let launcher_note = if launcher_wrapped {
        " Desktop launcher wrapped for auto-unlock & auto-lock."
    } else {
        " Note: launcher `.desktop` not wrapped (install `~/.local/bin/lanzar-con-boveda`)."
    };

    ActionOutcome {
        action_id,
        success: true,
        message: format!(
            "Encrypted {friendly_name} ({app_id}) in direct vault '{vault_display_name}' ({}) with unique 256-bit key in oo7 Master Wallet{migrated_note}{steam_note}.{launcher_note}",
            app_dir.display()
        ),
    }
}

/// Safely decrypts and removes a direct-mount Flatpak vault, restoring all decrypted files
/// back to a normal `~/.var/app/<app_id>` directory and unwrapping its `.desktop` launcher.
pub fn decrypt_flatpak_app(app_id: &str, password_override: Option<String>) -> ActionOutcome {
    decrypt_flatpak_app_with_env(app_id, password_override, &RealEnv)
}

pub fn decrypt_flatpak_app_with_env(
    app_id: &str,
    password_override: Option<String>,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let action_id = format!("vault-decrypt-{app_id}");

    if let Err(msg) = validate_flatpak_id(app_id) {
        return ActionOutcome {
            action_id,
            success: false,
            message: msg,
        };
    }

    if running_flatpak_ids_with_env(env).contains(app_id) {
        return ActionOutcome {
            action_id,
            success: false,
            message: format!("Close {app_id} before decrypting and removing its vault."),
        };
    }

    let home = env.home_dir();
    let app_dir = home.join(".var/app").join(app_id);
    let real_app_dir = env.resolve_path(&app_dir);

    let rc_content = env
        .read_file(&home.join(".config/plasmavaultrc"))
        .unwrap_or_default();
    let records = parse_plasmavaultrc(&rc_content);

    let default_enc = home
        .join(".local/share/plasma-vault")
        .join(format!("flatpak-{app_id}.enc"));

    let enc_dir = records
        .iter()
        .find(|r| r.mount_point == app_dir.to_string_lossy())
        .map(|r| PathBuf::from(&r.device))
        .unwrap_or(default_enc);
    let real_enc_dir = env.resolve_path(&enc_dir);

    if !env.path_exists(&enc_dir.join("gocryptfs.conf")) {
        return ActionOutcome {
            action_id,
            success: false,
            message: format!("No direct Flatpak vault found for '{app_id}'."),
        };
    }

    // 1. Ensure vault is mounted so we can copy decrypted files out
    let in_wallet = wallet::is_vault_in_wallet_with_env(app_id, env);
    let mut master_pw_for_cleanup: Option<String> = None;
    let was_already_open = is_path_mounted_with_env(&app_dir, env);

    if in_wallet {
        let mpw = match password_override {
            Some(p) if !p.is_empty() => p,
            _ => match prompt_password_with_env(
                &format!("Decrypt Flatpak Vault: {app_id}"),
                &format!("Enter your Aegis Master Password (oo7) to decrypt and restore '{app_id}':"),
                false,
                env,
            ) {
                Ok(p) => p,
                Err(e) => {
                    return ActionOutcome {
                        action_id,
                        success: false,
                        message: e,
                    };
                }
            },
        };
        let vault_key = match wallet::get_vault_key_with_env(app_id, &mpw, env) {
            Ok(Some(k)) => k,
            Ok(None) => {
                return ActionOutcome {
                    action_id,
                    success: false,
                    message: format!("Key for '{app_id}' not found in oo7 Master Wallet."),
                };
            }
            Err(e) => {
                return ActionOutcome {
                    action_id,
                    success: false,
                    message: format!("{e}"),
                };
            }
        };
        master_pw_for_cleanup = Some(mpw);

        if !was_already_open {
            let _ = fs::create_dir_all(&real_app_dir);
            let mnt = env.run_cmd_with_stdin(
                "gocryptfs",
                &[
                    "-q",
                    "-nonempty",
                    &enc_dir.to_string_lossy(),
                    &app_dir.to_string_lossy(),
                ],
                &format!("{vault_key}\n"),
            );
            if !mnt.as_ref().map(|o| o.success).unwrap_or(false) {
                let err = match mnt {
                    Ok(o) => o.stderr.trim().to_string(),
                    Err(e) => e.to_string(),
                };
                return ActionOutcome {
                    action_id,
                    success: false,
                    message: format!("Failed unlocking vault for decryption: {err}"),
                };
            }
        }
    } else if !was_already_open {
        let password = match password_override {
            Some(p) if !p.is_empty() => p,
            _ => match prompt_password_with_env(
                &format!("Decrypt Flatpak Vault: {app_id}"),
                &format!("Enter the vault password to decrypt and restore '{app_id}':"),
                false,
                env,
            ) {
                Ok(p) => p,
                Err(e) => {
                    return ActionOutcome {
                        action_id,
                        success: false,
                        message: e,
                    };
                }
            },
        };

        let _ = fs::create_dir_all(&real_app_dir);
        let mnt = env.run_cmd_with_stdin(
            "gocryptfs",
            &[
                "-q",
                "-nonempty",
                &enc_dir.to_string_lossy(),
                &app_dir.to_string_lossy(),
            ],
            &format!("{password}\n"),
        );
        if !mnt.as_ref().map(|o| o.success).unwrap_or(false) {
            let err = match mnt {
                Ok(o) => o.stderr.trim().to_string(),
                Err(e) => e.to_string(),
            };
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed unlocking vault for decryption: {err}"),
            };
        }
    }

    // 2. Copy decrypted files to a temporary restore directory
    let pid = std::process::id();
    let restore_dir = home
        .join(".var/app")
        .join(format!("{app_id}.aegis-restore-{pid}"));
    let real_restore_dir = env.resolve_path(&restore_dir);

    if let Err(e) = fs::create_dir_all(&real_restore_dir) {
        if !was_already_open {
            let _ = unmount_fuse_path_with_env(&app_dir, env);
        }
        return ActionOutcome {
            action_id,
            success: false,
            message: format!("Failed creating restore directory: {e}"),
        };
    }

    if dir_is_non_empty(&real_app_dir) {
        let cp = env.run_cmd(
            "cp",
            &[
                "-a",
                &format!("{}/.", app_dir.to_string_lossy()),
                &restore_dir.to_string_lossy(),
            ],
        );
        if !cp.as_ref().map(|o| o.success).unwrap_or(false) {
            let err = match cp {
                Ok(o) => o.stderr.trim().to_string(),
                Err(e) => e.to_string(),
            };
            let _ = fs::remove_dir_all(&real_restore_dir);
            if !was_already_open {
                let _ = unmount_fuse_path_with_env(&app_dir, env);
            }
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed copying decrypted files (vault untouched): {err}"),
            };
        }
    }

    // 3. Unmount the vault cleanly before swapping restore_dir into app_dir
    if was_already_open {
        let _ = dbus_vault_cmd_with_env("closeVault", &enc_dir.to_string_lossy(), env);
    }
    let unmounted = if is_path_mounted_with_env(&app_dir, env) {
        unmount_fuse_path_with_env(&app_dir, env)
    } else {
        true
    };

    if !unmounted {
        let _ = fs::remove_dir_all(&real_restore_dir);
        return ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Could not unmount {} (close any app using it and retry; vault untouched).",
                app_dir.display()
            ),
        };
    }

    // 4. Replace empty mountpoint with decrypted restore directory
    if let Err(e) =
        fs::remove_dir(&real_app_dir).and_then(|_| fs::rename(&real_restore_dir, &real_app_dir))
    {
        return ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Failed finalizing restored directory (decrypted backup kept at {}): {e}",
                restore_dir.display()
            ),
        };
    }

    // 5. Unregister from plasmavaultrc, remove oo7 wallet key, unwrap .desktop launcher, and remove encrypted backing store
    let _ = unregister_from_plasmavaultrc_with_env(env, &enc_dir);
    if let Some(ref mpw) = master_pw_for_cleanup {
        let _ = wallet::remove_vault_key_with_env(app_id, mpw, env);
    }
    notify_kde_vault_daemon(env);
    let _ = unwrap_flatpak_launcher_with_env(app_id, env);
    let _ = fs::remove_dir_all(&real_enc_dir);

    ActionOutcome {
        action_id,
        success: true,
        message: format!(
            "Decrypted and restored '{app_id}' to normal directory {}. Vault removed and launcher restored.",
            app_dir.display()
        ),
    }
}
