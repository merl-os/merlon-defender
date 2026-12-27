//! Declarative, idempotent Aegis installer & uninstaller for end-user Linux distributions.
//!
//! Supports three installation profiles:
//! - `user`: zero-root install (binaries, desktop launchers, `aegis-watchd` user unit,
//!   KDE Dolphin ServiceMenus, and privacy defaults).
//! - `recommended`: `user` + managed kernel `sysctl` hardening + NetworkManager Wi-Fi MAC randomization
//!   (batched into a single `sudo`/`pkexec` prompt).
//! - `full`: `recommended` + full multi-distro `AegisProvisioner::bootstrap` (Blocky DoH/DoT,
//!   Chrony NTS, Cloudflare WARP split-tunnel, inbound firewall, OpenSnitch, auto-updates, browser/Flatpak isolation).

mod binaries;
mod desktop;
mod install;
mod privacy_defaults;
mod system;
mod uninstall;
mod watchd;

use crate::icons;
use crate::l10n::{mark, tr};
pub use install::{install_aegis, install_aegis_with_env, install_aegis_with_progress};
pub use uninstall::{uninstall_aegis, uninstall_aegis_with_env, uninstall_aegis_with_progress};

use crate::model::DistroKind;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const AEGIS_BINARIES: &[&str] = &["aegisctl", "aegis-run", "aegis-watchd", "aegis-ui"];

/// The windows of before `aegis-ui`, which are removed once it is installed.
const LEGACY_BINARIES: &[&str] = &[
    "aegis-gtk",
    "aegis-dns",
    "aegis-vpn",
    "aegis-opensnitch",
    "aegis-edr",
    "aegis-services",
    "aegis-vaults",
    "aegis-firmware",
];

const LEGACY_DESKTOPS: &[&str] = &[
    "aegis-gtk.desktop",
    "aegis-ui.desktop",
    "aegis-dns.desktop",
    "aegis-vpn.desktop",
    "aegis-opensnitch.desktop",
    "aegis-edr.desktop",
    "aegis-services.desktop",
    "aegis-vaults.desktop",
    "aegis-firmware.desktop",
];

struct DesktopAppSpec {
    bin: &'static str,
    desktop_file: &'static str,
    name: &'static str,
    generic_name: &'static str,
    comment: &'static str,
    icon: &'static str,
    keywords: &'static str,
    wm_class: &'static str,
}

/// The translations of the interface; those of the rest are inside each program.
const UI_CATALOG: &str = "LC_MESSAGES/aegis-ui.mo";

const DESKTOP_APPS: &[DesktopAppSpec] = &[DesktopAppSpec {
    bin: "aegis-ui",
    // The identifier of the window: the desktop finds its icon and its name by it.
    desktop_file: "io.aegis.ControlCenter.desktop",
    name: mark("Security"),
    generic_name: mark("Security Center"),
    comment: mark(
        "See how protected this computer is and manage its DNS, VPN, firewall, alerts, vaults and services",
    ),
    icon: icons::OK,
    keywords: mark("security;firewall;dns;vpn;vault;edr;aegis;defender;"),
    wm_class: "io.aegis.ControlCenter",
}];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstallProfile {
    /// Zero-root user-space installation (binaries, desktop launchers, watchd, Dolphin menus, privacy).
    User,
    /// `User` + kernel `sysctl` hardening + NetworkManager Wi-Fi MAC randomization.
    Recommended,
    /// `Recommended` + full multi-distro hardening bootstrap (`AegisProvisioner::bootstrap`).
    Full,
}

impl InstallProfile {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "user" | "minimal" | "usuario" => Some(Self::User),
            "recommended" | "default" | "recomendado" => Some(Self::Recommended),
            "full" | "complete" | "completo" => Some(Self::Full),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::User => tr("user (without root: apps, watchdog, Dolphin and privacy)"),
            Self::Recommended => tr("recommended (user + sysctl hardening + MAC randomization)"),
            Self::Full => tr("full (recommended + full bootstrap of the distribution)"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallOptions {
    pub profile: InstallProfile,
    /// Directory containing compiled release binaries (e.g. `target/release`).
    pub from_dir: Option<PathBuf>,
    /// Target binary directory (defaults to `~/.local/bin`).
    pub bin_dir: Option<PathBuf>,
    /// Optional repo scripts directory to pick up helper wrappers like `r-quick-share-bwrap`.
    pub scripts_dir: Option<PathBuf>,
    /// Default clipboard auto-clear timeout in seconds (`Some(30)` by default if unset in privacy.toml).
    pub clipboard_secs: Option<u64>,
    /// Default Bluetooth idle auto-off in minutes (`Some(10)` by default if unset in privacy.toml).
    pub bluetooth_auto_off_mins: Option<u64>,
    /// Skip KDE Dolphin ServiceMenus installation.
    pub skip_dolphin_menus: bool,
    /// Skip OS package installation during `full` bootstrap.
    pub skip_packages: bool,
    /// Use `pkexec` instead of `sudo` for privileged steps.
    pub prefer_pkexec: bool,
    /// Preview all planned operations without modifying disk or services.
    pub dry_run: bool,
}

impl Default for InstallOptions {
    fn default() -> Self {
        Self {
            profile: InstallProfile::Recommended,
            from_dir: None,
            bin_dir: None,
            scripts_dir: None,
            clipboard_secs: Some(30),
            bluetooth_auto_off_mins: Some(10),
            skip_dolphin_menus: false,
            skip_packages: false,
            prefer_pkexec: false,
            dry_run: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UninstallOptions {
    pub bin_dir: Option<PathBuf>,
    /// Also remove `~/.config/aegis/` privacy/EDR config files (never deletes encrypted vaults or oo7 keyrings!).
    pub purge_config: bool,
    /// Also remove system-level hardening files (`/etc/sysctl.d/99-aegis-hardening.conf`, MAC randomization).
    pub with_system: bool,
    pub prefer_pkexec: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallStepResult {
    pub id: String,
    pub title: String,
    pub success: bool,
    pub changed: bool,
    pub skipped: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallReport {
    pub distro: DistroKind,
    pub os_pretty: String,
    pub profile: InstallProfile,
    pub dry_run: bool,
    pub bin_dir: String,
    pub success: bool,
    pub steps: Vec<InstallStepResult>,
}

/// Real-time progress events emitted during `install_aegis_with_progress` and `uninstall_aegis_with_progress`.
#[derive(Debug, Clone)]
pub enum InstallEvent {
    StepStart {
        index: usize,
        total: usize,
        title: String,
    },
    Verbose(String),
    StepDone {
        index: usize,
        total: usize,
        result: InstallStepResult,
    },
}
