//! KDE Plasma / Dolphin KIO6 ServiceMenus for zero-friction Aegis security actions.
//!
//! Installs declarative `.desktop` menus under `~/.local/share/kio/servicemenus/`:
//! - Executables / scripts / AppImages: run isolated via `aegis-run` (strict offline or HTTPS 443).
//! - Documents / images / videos: open in an isolated viewer without network or `$HOME` access.
//! - Directories: manage / protect inside an encrypted Aegis Vault.
//! - `.desktop` launchers: quick access to VPN split-tunnel and vaulting.

use crate::env::{RealEnv, SystemEnv};
use crate::icons;
use crate::l10n::{desktop_key, mark};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const MENU_FILES: &[&str] = &[
    "aegis-run-sandbox.desktop",
    "aegis-open-isolated.desktop",
    "aegis-vault-folder.desktop",
    "aegis-desktop-app.desktop",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DolphinMenuEntry {
    pub filename: String,
    pub path: String,
    pub installed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DolphinMenusStatus {
    pub directory: String,
    pub all_installed: bool,
    pub entries: Vec<DolphinMenuEntry>,
}

/// Where the system package installs the same menus, for every account.
pub const SYSTEM_SERVICEMENUS_DIR: &str = "/usr/share/kio/servicemenus";

pub fn servicemenus_dir(home: &Path) -> PathBuf {
    home.join(".local/share/kio/servicemenus")
}

fn resolve_aegis_bin(bin: &str, env: &dyn SystemEnv) -> String {
    let sys_path = PathBuf::from(format!("/usr/bin/{bin}"));
    if env.path_exists(&sys_path) {
        return sys_path.to_string_lossy().to_string();
    }
    let local_path = env.home_dir().join(".local/bin").join(bin);
    if env.path_exists(&local_path) {
        return local_path.to_string_lossy().to_string();
    }
    bin.to_string()
}

pub fn render_dolphin_menus(env: &dyn SystemEnv) -> Vec<(&'static str, String)> {
    let aegis_run = resolve_aegis_bin("aegis-run", env);
    let aegisctl = resolve_aegis_bin("aegisctl", env);
    let aegis_gtk = resolve_aegis_bin("aegis-gtk", env);

    let icon = icons::OK;
    let submenu = desktop_key("X-KDE-Submenu", mark("Security"));
    let strict_terminal = desktop_key(
        "Name",
        mark("Run isolated in a terminal (no TCP or UDP, temporary space)"),
    );
    let strict_gui = desktop_key(
        "Name",
        mark("Run the application in a temporary space (no TCP or UDP)"),
    );
    let https_terminal = desktop_key("Name", mark("Run isolated in a terminal (only TCP 443)"));
    let run_sandbox = format!(
        r#"[Desktop Entry]
Type=Service
MimeType=application/x-executable;application/x-sharedlib;application/x-shellscript;application/vnd.appimage;application/x-pie-executable;
Actions=RunStrictTerminal;RunStrictGui;RunHttpsTerminal;
{submenu}
Icon={icon}

[Desktop Action RunStrictTerminal]
{strict_terminal}
Icon={icon}
Exec=konsole --hold -e {aegis_run} --profile strict --desktop --audit -- %f

[Desktop Action RunStrictGui]
{strict_gui}
Icon={icon}
Exec={aegis_run} --profile media --desktop -- %f

[Desktop Action RunHttpsTerminal]
{https_terminal}
Icon=network-wired
Exec=konsole --hold -e {aegis_run} --profile strict --desktop --allow-tcp 443 --audit -- %f
"#
    );

    let isolated = desktop_key("Name", mark("Open in an isolated viewer (read only)"));
    let open_isolated = format!(
        r#"[Desktop Entry]
Type=Service
MimeType=application/pdf;image/png;image/jpeg;image/webp;image/gif;image/svg+xml;video/mp4;video/x-matroska;video/webm;text/plain;
Actions=OpenIsolated;
{submenu}
Icon={icon}

[Desktop Action OpenIsolated]
{isolated}
Icon=view-preview
Exec={aegisctl} open-isolated %f
"#
    );

    let vaults = desktop_key("Name", mark("Protect or manage in encrypted vaults"));
    let vault_folder = format!(
        r#"[Desktop Entry]
Type=Service
MimeType=inode/directory;
Actions=OpenVaults;
{submenu}
Icon=folder-locked

[Desktop Action OpenVaults]
{vaults}
Icon=folder-locked
Exec={aegis_gtk} --page vaults
"#
    );

    let vpn_split = desktop_key("Name", mark("Set up a VPN exception in Security"));
    let app_vaults = desktop_key("Name", mark("Encrypt application data in Security"));
    let desktop_app = format!(
        r#"[Desktop Entry]
Type=Service
MimeType=application/x-desktop;
Actions=OpenVpnSplit;OpenVaults;
{submenu}
Icon={icon}

[Desktop Action OpenVpnSplit]
{vpn_split}
Icon=network-vpn
Exec={aegis_gtk} --page vpn

[Desktop Action OpenVaults]
{app_vaults}
Icon=folder-locked
Exec={aegis_gtk} --page vaults
"#
    );

    vec![
        ("aegis-run-sandbox.desktop", run_sandbox),
        ("aegis-open-isolated.desktop", open_isolated),
        ("aegis-vault-folder.desktop", vault_folder),
        ("aegis-desktop-app.desktop", desktop_app),
    ]
}

pub fn dolphin_menus_status() -> DolphinMenusStatus {
    dolphin_menus_status_with_env(&RealEnv)
}

pub fn dolphin_menus_status_with_env(env: &dyn SystemEnv) -> DolphinMenusStatus {
    let user_dir = servicemenus_dir(&env.home_dir());
    let system_dir = PathBuf::from(SYSTEM_SERVICEMENUS_DIR);
    let complete = |dir: &Path| MENU_FILES.iter().all(|f| env.path_exists(&dir.join(f)));
    // The ones of the account win, as they do for KDE.
    let dir = if !complete(&user_dir) && complete(&system_dir) {
        system_dir
    } else {
        user_dir
    };
    let mut entries = Vec::with_capacity(MENU_FILES.len());
    for &name in MENU_FILES {
        let p = dir.join(name);
        let installed = env.path_exists(&p);
        entries.push(DolphinMenuEntry {
            filename: name.to_string(),
            path: p.to_string_lossy().to_string(),
            installed,
        });
    }
    let all_installed = entries.iter().all(|e| e.installed);
    DolphinMenusStatus {
        directory: dir.to_string_lossy().to_string(),
        all_installed,
        entries,
    }
}

pub fn install_dolphin_menus() -> Result<DolphinMenusStatus> {
    install_dolphin_menus_with_env(&RealEnv)
}

pub fn install_dolphin_menus_with_env(env: &dyn SystemEnv) -> Result<DolphinMenusStatus> {
    let dir = servicemenus_dir(&env.home_dir());
    for (filename, content) in render_dolphin_menus(env) {
        let target = dir.join(filename);
        env.write_file(&target, &content, 0o755)?;
    }
    // Refresh KDE sycoca cache if available (best-effort)
    if !env.is_container_mode() && env.command_exists("kbuildsycoca6") {
        let _ = env.run_cmd("kbuildsycoca6", &["--noincremental"]);
    }
    Ok(dolphin_menus_status_with_env(env))
}

pub fn uninstall_dolphin_menus() -> Result<usize> {
    uninstall_dolphin_menus_with_env(&RealEnv)
}

pub fn uninstall_dolphin_menus_with_env(env: &dyn SystemEnv) -> Result<usize> {
    let dir = servicemenus_dir(&env.home_dir());
    let mut removed = 0usize;
    for &name in MENU_FILES {
        let p = dir.join(name);
        if env.path_exists(&p) {
            env.remove_path(&p)?;
            removed += 1;
        }
    }
    if !env.is_container_mode() && env.command_exists("kbuildsycoca6") {
        let _ = env.run_cmd("kbuildsycoca6", &["--noincremental"]);
    }
    Ok(removed)
}
