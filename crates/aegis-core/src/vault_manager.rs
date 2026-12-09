use crate::model::ActionOutcome;
use crate::sys::{command_exists, run_cmd};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultPreset {
    pub id: String,
    pub vault_name: String,
    pub app_name: String,
    pub description: String,
    pub flatpak_id: Option<String>,
    pub profile_rel_path: String,
    pub desktop_file: String,
    pub proc_pattern: String,
    pub keep_steamapps_external: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultPresetStatus {
    pub preset: VaultPreset,
    pub vault_exists: bool,
    pub vault_open: bool,
    pub app_installed: bool,
    pub profile_bound: bool,
}

pub fn default_presets() -> Vec<VaultPreset> {
    vec![
        VaultPreset {
            id: "telegram".into(),
            vault_name: "Telegram".into(),
            app_name: "Telegram Desktop".into(),
            description: "Dedicated encrypted vault for Telegram chats, media cache & session".into(),
            flatpak_id: Some("org.telegram.desktop".into()),
            profile_rel_path: ".var/app/org.telegram.desktop/data/TelegramDesktop".into(),
            desktop_file: "org.telegram.desktop.desktop".into(),
            proc_pattern: "telegram-desktop".into(),
            keep_steamapps_external: false,
        },
        VaultPreset {
            id: "whatsapp".into(),
            vault_name: "WhatsApp".into(),
            app_name: "WhatsApp (ZapZap)".into(),
            description: "Dedicated encrypted vault for WhatsApp Web / ZapZap session & cache".into(),
            flatpak_id: Some("com.rtosta.zapzap".into()),
            profile_rel_path: ".var/app/com.rtosta.zapzap/data/ZapZap".into(),
            desktop_file: "com.rtosta.zapzap.desktop".into(),
            proc_pattern: "zapzap".into(),
            keep_steamapps_external: false,
        },
        VaultPreset {
            id: "steam".into(),
            vault_name: "Steam".into(),
            app_name: "Steam".into(),
            description: "Encrypts Steam login, userdata & config while keeping ~/SteamLibrary (games) outside FUSE for 100% NVMe speed".into(),
            flatpak_id: Some("com.valvesoftware.Steam".into()),
            profile_rel_path: ".var/app/com.valvesoftware.Steam/data/Steam".into(),
            desktop_file: "com.valvesoftware.Steam.desktop".into(),
            proc_pattern: "steam".into(),
            keep_steamapps_external: true,
        },
    ]
}

fn home_dir() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()))
}

pub fn is_vault_mounted(vault_name: &str) -> bool {
    let mp = home_dir().join("Vaults").join(vault_name);
    run_cmd("mountpoint", &["-q", &mp.to_string_lossy()])
        .map(|o| o.success)
        .unwrap_or(false)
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

pub fn preset_statuses() -> Vec<VaultPresetStatus> {
    let home = home_dir();
    default_presets()
        .into_iter()
        .map(|preset| {
            let v_exists = vault_exists(&preset.vault_name);
            let v_open = is_vault_mounted(&preset.vault_name);
            let app_installed = preset
                .flatpak_id
                .as_deref()
                .map(|id| {
                    run_cmd("flatpak", &["info", id])
                        .map(|o| o.success)
                        .unwrap_or(false)
                })
                .unwrap_or(false);
            let profile_path = home.join(&preset.profile_rel_path);
            let expected_target = home
                .join("Vaults")
                .join(&preset.vault_name)
                .join("perfiles")
                .join(&preset.id);
            let profile_bound = fs::read_link(&profile_path)
                .map(|t| t == expected_target)
                .unwrap_or(false);

            VaultPresetStatus {
                preset,
                vault_exists: v_exists,
                vault_open: v_open,
                app_installed,
                profile_bound,
            }
        })
        .collect()
}

pub fn open_vault_by_device(device: &str) -> ActionOutcome {
    dbus_vault_cmd("openVault", device)
}

pub fn close_vault_by_device(device: &str) -> ActionOutcome {
    dbus_vault_cmd("closeVault", device)
}

fn dbus_vault_cmd(method: &str, device: &str) -> ActionOutcome {
    match run_cmd(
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

fn prompt_password_kdialog(vault_name: &str) -> Result<String, String> {
    if !command_exists("kdialog") {
        return Err("kdialog not found; run `aegisctl vault create <Name>` with password prompt or use KDE Plasma Vault wizard.".into());
    }
    let out = run_cmd(
        "kdialog",
        &[
            "--title",
            &format!("Create Encrypted Vault: {vault_name}"),
            "--newpassword",
            &format!("Choose a strong password for the '{vault_name}' gocryptfs vault:"),
        ],
    )
    .map_err(|e| format!("kdialog failed: {e}"))?;

    if !out.success {
        return Err("Vault creation cancelled by user.".into());
    }
    let pw = out.stdout.trim_end_matches(&['\r', '\n'][..]).to_string();
    if pw.is_empty() {
        return Err("Password cannot be empty.".into());
    }
    Ok(pw)
}

/// Creates a new `gocryptfs` vault and registers it natively in KDE Plasma Vaults (`~/.config/plasmavaultrc`).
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

    let password = match password_override {
        Some(p) if !p.is_empty() => p,
        _ => match prompt_password_kdialog(vault_name) {
            Ok(p) => p,
            Err(e) => {
                return ActionOutcome {
                    action_id: format!("vault-create-{vault_name}"),
                    success: false,
                    message: e,
                };
            }
        },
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

    if let Err(e) = register_in_plasmavaultrc(vault_name, &enc_dir, &mount_dir) {
        return ActionOutcome {
            action_id: format!("vault-create-{vault_name}"),
            success: false,
            message: format!("Vault initialized, but failed to update plasmavaultrc: {e}"),
        };
    }

    // Notify KDE Plasma Vault daemon so the new vault appears immediately in KDE & Monitor de Bóvedas
    let _ = run_cmd(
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

    ActionOutcome {
        action_id: format!("vault-create-{vault_name}"),
        success: true,
        message: format!(
            "Vault '{vault_name}' created (gocryptfs) and registered in KDE Plasma Vaults."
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
            "Enter a name for the new Plasma Vault (e.g. Telegram, WhatsApp, Steam, Work):",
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

fn register_in_plasmavaultrc(name: &str, enc_dir: &Path, mount_dir: &Path) -> Result<(), String> {
    let rc_path = home_dir().join(".config/plasmavaultrc");
    let enc_str = enc_dir.to_string_lossy();
    let mount_str = mount_dir.to_string_lossy();

    let existing = fs::read_to_string(&rc_path).unwrap_or_default();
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
    } else {
        format!("{existing}\n{section_block}[EncryptedDevices]\n{enc_str}=true\n")
    };

    if let Some(parent) = rc_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&rc_path, updated).map_err(|e| e.to_string())
}

/// Binds an app preset (Telegram, WhatsApp, Steam) to its dedicated vault:
/// - Ensures vault exists and is mounted
/// - Migrates existing profile into `~/Vaults/<Vault>/perfiles/<id>` (leaving Steam games outside FUSE!)
/// - Applies hardened Flatpak overrides (`!home`, `!host`, access only to its own vault subfolder)
/// - Installs KDE launcher wrapped with `VAULT_NAME=<Vault> ~/.local/bin/lanzar-con-boveda`
pub fn bind_preset(preset_id: &str) -> ActionOutcome {
    let Some(preset) = default_presets().into_iter().find(|p| p.id == preset_id) else {
        return ActionOutcome {
            action_id: format!("vault-bind-{preset_id}"),
            success: false,
            message: format!("Unknown preset `{preset_id}` (valid: telegram, whatsapp, steam)."),
        };
    };

    if !vault_exists(&preset.vault_name) {
        let created = create_vault(&preset.vault_name, None);
        if !created.success {
            return created;
        }
    }

    let home = home_dir();
    let enc_device = home
        .join(".local/share/plasma-vault")
        .join(format!("{}.enc", preset.vault_name));

    if !is_vault_mounted(&preset.vault_name) {
        let _ = open_vault_by_device(&enc_device.to_string_lossy());
        return ActionOutcome {
            action_id: format!("vault-bind-{preset_id}"),
            success: false,
            message: format!(
                "Vault '{}' is locked. Unlock it in the KDE dialog and click Bind again.",
                preset.vault_name
            ),
        };
    }

    // Check app is not running
    if run_cmd("pgrep", &["-x", &preset.proc_pattern])
        .map(|o| o.success)
        .unwrap_or(false)
    {
        return ActionOutcome {
            action_id: format!("vault-bind-{preset_id}"),
            success: false,
            message: format!("Close {} before binding its profile to the vault.", preset.app_name),
        };
    }

    let dest_dir = home
        .join("Vaults")
        .join(&preset.vault_name)
        .join("perfiles")
        .join(&preset.id);
    if let Err(e) = fs::create_dir_all(&dest_dir) {
        return ActionOutcome {
            action_id: format!("vault-bind-{preset_id}"),
            success: false,
            message: format!("Failed to create {}: {e}", dest_dir.display()),
        };
    }

    // Migrate profile directory if it exists and is not yet symlinked
    let orig_path = home.join(&preset.profile_rel_path);
    if let Some(parent) = orig_path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    if orig_path.is_symlink() {
        let _ = fs::remove_file(&orig_path);
    } else if orig_path.is_dir() {
        // Copy existing data into vault safely
        let cp = run_cmd(
            "cp",
            &[
                "-a",
                &format!("{}/.", orig_path.to_string_lossy()),
                &dest_dir.to_string_lossy(),
            ],
        );
        match cp {
            Ok(o) if o.success => {
                let _ = fs::remove_dir_all(&orig_path);
            }
            Ok(o) => {
                return ActionOutcome {
                    action_id: format!("vault-bind-{preset_id}"),
                    success: false,
                    message: format!("Failed copying existing profile: {}", o.stderr.trim()),
                };
            }
            Err(e) => {
                return ActionOutcome {
                    action_id: format!("vault-bind-{preset_id}"),
                    success: false,
                    message: format!("cp failed: {e}"),
                };
            }
        }
    }

    if let Err(e) = std::os::unix::fs::symlink(&dest_dir, &orig_path) {
        return ActionOutcome {
            action_id: format!("vault-bind-{preset_id}"),
            success: false,
            message: format!("Failed creating symlink {}: {e}", orig_path.display()),
        };
    }

    // Steam special optimization: keep large game library (`steamapps`) on native NVMe outside FUSE
    let mut extra_fs: Vec<String> = Vec::new();
    if preset.keep_steamapps_external {
        let games_dir = home.join("SteamLibrary");
        let _ = fs::create_dir_all(&games_dir);
        let steamapps_link = dest_dir.join("steamapps");
        if !steamapps_link.exists() && !steamapps_link.is_symlink() {
            let _ = std::os::unix::fs::symlink(&games_dir, &steamapps_link);
        }
        extra_fs.push(games_dir.to_string_lossy().to_string());
    }

    // Apply hardened Flatpak overrides (only its own vault subfolder + optional SteamLibrary)
    if let Some(ref fp_id) = preset.flatpak_id {
        let dest_fs = format!("--filesystem={}", dest_dir.display());
        let mut args = vec![
            "override".to_string(),
            "--user".to_string(),
            "--nofilesystem=home".to_string(),
            "--nofilesystem=host".to_string(),
            dest_fs,
        ];
        if preset.id != "steam" {
            args.push("--filesystem=xdg-download".into());
        }
        for efs in &extra_fs {
            args.push(format!("--filesystem={efs}"));
        }
        args.push(fp_id.clone());
        let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let _ = run_cmd("flatpak", &arg_refs);
    }

    // Wrap KDE .desktop launcher with lanzar-con-boveda if installed
    let launcher_wrapped = install_vault_launcher(&preset.vault_name, &preset.desktop_file);

    let note = if preset.keep_steamapps_external {
        " (steamapps linked to ~/SteamLibrary outside FUSE for full game speed)"
    } else {
        ""
    };
    let launcher_note = if launcher_wrapped {
        " KDE launcher configured for auto-unlock."
    } else {
        " Install the Flatpak app and click Bind again to wrap its KDE launcher."
    };

    ActionOutcome {
        action_id: format!("vault-bind-{preset_id}"),
        success: true,
        message: format!(
            "{} bound to vault '{}'{}!{}",
            preset.app_name, preset.vault_name, note, launcher_note
        ),
    }
}

fn install_vault_launcher(vault_name: &str, desktop_name: &str) -> bool {
    let home = home_dir();
    let wrapper = home.join(".local/bin/lanzar-con-boveda");
    if !wrapper.exists() {
        return false;
    }

    let candidates = [
        PathBuf::from("/var/lib/flatpak/exports/share/applications").join(desktop_name),
        home.join(".local/share/flatpak/exports/share/applications")
            .join(desktop_name),
        PathBuf::from("/usr/share/applications").join(desktop_name),
    ];

    let Some(src) = candidates.into_iter().find(|p| p.is_file()) else {
        return false;
    };

    let Ok(content) = fs::read_to_string(&src) else {
        return false;
    };

    let user_apps = home.join(".local/share/applications");
    let _ = fs::create_dir_all(&user_apps);
    let dst = user_apps.join(desktop_name);

    let mut out = String::new();
    for line in content.lines() {
        if line.trim() == "DBusActivatable=true" {
            out.push_str("DBusActivatable=false\n");
        } else if let Some(cmd) = line.strip_prefix("Exec=") {
            out.push_str(&format!(
                "Exec=env VAULT_NAME={vault_name} {} {cmd}\n",
                wrapper.display()
            ));
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }

    if fs::write(&dst, out).is_err() {
        return false;
    }
    let _ = run_cmd("update-desktop-database", &[&user_apps.to_string_lossy()]);
    let _ = run_cmd("kbuildsycoca6", &["--noincremental"]);
    true
}
