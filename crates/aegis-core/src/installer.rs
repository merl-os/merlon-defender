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

pub use install::{install_aegis, install_aegis_with_env, install_aegis_with_progress};
pub use uninstall::{uninstall_aegis, uninstall_aegis_with_env, uninstall_aegis_with_progress};

use crate::model::DistroKind;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const AEGIS_BINARIES: &[&str] = &[
    "aegisctl",
    "aegis-run",
    "aegis-watchd",
    "aegis-ui",
    "aegis-dns",
    "aegis-vpn",
    "aegis-opensnitch",
    "aegis-edr",
    "aegis-services",
    "aegis-vaults",
    "aegis-firmware",
];

struct DesktopAppSpec {
    bin: &'static str,
    desktop_file: &'static str,
    name: &'static str,
    generic_name: &'static str,
    comment: &'static str,
    icon: &'static str,
    keywords: &'static str,
}

const DESKTOP_APPS: &[DesktopAppSpec] = &[
    DesktopAppSpec {
        bin: "aegis-ui",
        desktop_file: "aegis-ui.desktop",
        name: "Aegis Security Center",
        generic_name: "Centro de Seguridad",
        comment: "Panel modular de monitorización y control de seguridad para Linux",
        icon: "security-high",
        keywords: "security;firewall;dns;vpn;vault;edr;aegis;defender;",
    },
    DesktopAppSpec {
        bin: "aegis-dns",
        desktop_file: "aegis-dns.desktop",
        name: "Aegis DNS & Blocky",
        generic_name: "DNS Cifrado y Filtrado",
        comment: "Configura Blocky DNS, DoH/DoT, proveedores seguros y listas HaGeZi",
        icon: "network-server",
        keywords: "dns;blocky;doh;dot;adblock;hagezi;aegis;",
    },
    DesktopAppSpec {
        bin: "aegis-vpn",
        desktop_file: "aegis-vpn.desktop",
        name: "Aegis VPN & Split-Tunnel",
        generic_name: "VPN Global y Exclusiones",
        comment: "Gestiona Cloudflare WARP / WireGuard y exclusiones por app o IP",
        icon: "network-vpn",
        keywords: "vpn;warp;wireguard;split-tunnel;vpnbypass;aegis;",
    },
    DesktopAppSpec {
        bin: "aegis-opensnitch",
        desktop_file: "aegis-opensnitch.desktop",
        name: "Aegis OpenSnitch Firewall",
        generic_name: "Cortafuegos de Aplicaciones",
        comment: "Configura el cortafuegos saliente OpenSnitch, acción por defecto y reglas",
        icon: "preferences-system-firewall",
        keywords: "firewall;opensnitch;ebpf;nftables;security;aegis;",
    },
    DesktopAppSpec {
        bin: "aegis-edr",
        desktop_file: "aegis-edr.desktop",
        name: "Aegis EDR & Threat Monitor",
        generic_name: "Monitor EDR por Capas",
        comment: "Monitoriza amenazas en vivo, reglas heurísticas, auditd y Cilium Tetragon eBPF",
        icon: "security-low",
        keywords: "edr;threats;tetragon;auditd;ebpf;security;aegis;",
    },
    DesktopAppSpec {
        bin: "aegis-vaults",
        desktop_file: "aegis-vaults.desktop",
        name: "Aegis Vaults",
        generic_name: "Bóvedas Cifradas de Apps",
        comment: "Gestiona bóvedas gocryptfs por aplicación Flatpak y la cartera maestra oo7",
        icon: "folder-locked",
        keywords: "vault;gocryptfs;flatpak;oo7;encryption;aegis;",
    },
    DesktopAppSpec {
        bin: "aegis-services",
        desktop_file: "aegis-services.desktop",
        name: "Aegis Services & Daemons",
        generic_name: "Visor de Servicios systemd",
        comment: "Inspecciona y controla daemons de sistema y usuario estilo services.msc",
        icon: "preferences-system-services",
        keywords: "services;systemd;daemons;boot;aegis;",
    },
    DesktopAppSpec {
        bin: "aegis-firmware",
        desktop_file: "aegis-firmware.desktop",
        name: "Aegis Firmware & BIOS",
        generic_name: "Seguridad de Hardware y UEFI",
        comment: "Inspecciona Secure Boot, kernel lockdown, fwupd HSI y atributos de firmware",
        icon: "computer",
        keywords: "bios;uefi;firmware;fwupd;secureboot;tpm;aegis;",
    },
    DesktopAppSpec {
        bin: "aegis-gtk",
        desktop_file: "aegis-gtk.desktop",
        name: "Aegis Security Center (GTK4)",
        generic_name: "Centro de Seguridad GTK4 / Libadwaita",
        comment: "Panel nativo GTK4 + Libadwaita con soporte automático de tema claro/oscuro",
        icon: "security-high",
        keywords: "security;gtk;libadwaita;firewall;dns;vpn;vault;edr;aegis;",
    },
];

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
            Self::User => "user (sin root: apps, watchdog, Dolphin y privacidad)",
            Self::Recommended => "recommended (user + hardening sysctl + MAC randomization)",
            Self::Full => "full (recommended + bootstrap completo de la distribución)",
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UninstallOptions {
    pub bin_dir: Option<PathBuf>,
    /// Also remove `~/.config/aegis/` privacy/EDR config files (never deletes encrypted vaults or oo7 keyrings!).
    pub purge_config: bool,
    /// Also remove system-level hardening files (`/etc/sysctl.d/99-aegis-hardening.conf`, MAC randomization).
    pub with_system: bool,
    pub prefer_pkexec: bool,
    pub dry_run: bool,
}

impl Default for UninstallOptions {
    fn default() -> Self {
        Self {
            bin_dir: None,
            purge_config: false,
            with_system: false,
            prefer_pkexec: false,
            dry_run: false,
        }
    }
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
