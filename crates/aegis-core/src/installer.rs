//! Declarative, idempotent Aegis installer & uninstaller for end-user Linux distributions.
//!
//! Supports three installation profiles:
//! - `user`: zero-root install (binaries, desktop launchers, `aegis-watchd` user unit,
//!   KDE Dolphin ServiceMenus, and privacy defaults).
//! - `recommended`: `user` + managed kernel `sysctl` hardening + NetworkManager Wi-Fi MAC randomization
//!   (batched into a single `sudo`/`pkexec` prompt).
//! - `full`: `recommended` + full multi-distro `AegisProvisioner::bootstrap` (Blocky DoH/DoT,
//!   Chrony NTS, Cloudflare WARP split-tunnel, inbound firewall, OpenSnitch, auto-updates, browser/Flatpak isolation).

use crate::config::AegisConfig;
use crate::desktop_menus;
use crate::env::{RealEnv, SystemEnv};
use crate::hardening;
use crate::model::DistroKind;
use crate::platform::detect_platform_with_env;
use crate::privacy::{self, PrivacyConfig};
use crate::provisioner::{AegisProvisioner, ProvisionOptions};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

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

/// Atomically installs a binary (`copy -> chmod 0755 -> rename`) so overwriting a running binary
/// never fails with `ETXTBSY` ("Text file busy").
fn atomic_install_file(src: &Path, dest: &Path, mode: u32) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create_dir_all {}", parent.display()))?;
    }
    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("aegis-bin");
    let tmp = dest.with_file_name(format!(".{file_name}.aegis-install.{}", std::process::id()));
    fs::copy(src, &tmp)
        .with_context(|| format!("copy {} -> {}", src.display(), tmp.display()))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod {mode:o} {}", tmp.display()))?;
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("rename {} -> {}", tmp.display(), dest.display()));
    }
    Ok(())
}

fn render_watchd_unit(bin_dir: &Path) -> String {
    let watchd_bin = bin_dir.join("aegis-watchd");
    format!(
        "[Unit]\n\
         Description=Aegis Distro Watchdog (updates, NVIDIA Flatpak sync, EDR/FIM, vault monitor, and privacy hygiene)\n\
         After=graphical-session.target plasma-workspace.target\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart={}\n\
         Restart=always\n\
         RestartSec=10\n\n\
         [Install]\n\
         WantedBy=default.target\n",
        watchd_bin.display()
    )
}

fn render_desktop_entry(spec: &DesktopAppSpec, bin_dir: &Path) -> String {
    let exec_path = bin_dir.join(spec.bin);
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name={}\n\
         GenericName={}\n\
         Comment={}\n\
         Exec={}\n\
         Icon={}\n\
         Terminal=false\n\
         Categories=System;Security;Settings;\n\
         Keywords={}\n\
         StartupWMClass={}\n",
        spec.name,
        spec.generic_name,
        spec.comment,
        exec_path.display(),
        spec.icon,
        spec.keywords,
        spec.bin
    )
}

fn install_binaries_step(
    opts: &InstallOptions,
    bin_dir: &Path,
    env: &dyn SystemEnv,
    on_event: &mut dyn FnMut(InstallEvent),
) -> Result<InstallStepResult> {
    let Some(ref from_dir) = opts.from_dir else {
        on_event(InstallEvent::Verbose(format!(
            "Sin --from-dir; se omite la copia de binarios a {}",
            bin_dir.display()
        )));
        return Ok(InstallStepResult {
            id: "binaries".into(),
            title: "Instalar binarios de Aegis".into(),
            success: true,
            changed: false,
            skipped: true,
            detail: format!(
                "Sin `--from-dir`; se asumirá que los binarios ya están en {}",
                bin_dir.display()
            ),
        });
    };

    let mut installed = Vec::new();
    let mut missing = Vec::new();

    for &bin in AEGIS_BINARIES {
        let src = from_dir.join(bin);
        if !src.is_file() {
            on_event(InstallEvent::Verbose(format!(
                "Omitiendo binario opcional no encontrado: {}",
                src.display()
            )));
            missing.push(bin);
            continue;
        }
        let dest_logical = bin_dir.join(bin);
        let dest_real = env.resolve_path(&dest_logical);

        let same_file = match (src.canonicalize(), dest_real.canonicalize()) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
        if same_file {
            on_event(InstallEvent::Verbose(format!(
                "Sin cambios (mismo archivo): {}",
                dest_logical.display()
            )));
        } else if opts.dry_run {
            on_event(InstallEvent::Verbose(format!(
                "[plan] copiar atómicamente {} -> {} (modo 0755)",
                src.display(),
                dest_logical.display()
            )));
        } else {
            on_event(InstallEvent::Verbose(format!(
                "Instalando {} -> {} (0755)",
                src.display(),
                dest_logical.display()
            )));
            atomic_install_file(&src, &dest_real, 0o755)?;
        }
        installed.push(bin);
    }

    // Optional native GTK4/Libadwaita UI binary if compiled in crates/aegis-gtk/target/release
    if let Some(repo_root) = from_dir.parent().and_then(|p| p.parent()) {
        let gtk_src = repo_root.join("crates/aegis-gtk/target/release/aegis-gtk");
        if gtk_src.is_file() {
            let dest_logical = bin_dir.join("aegis-gtk");
            let dest_real = env.resolve_path(&dest_logical);
            if opts.dry_run {
                on_event(InstallEvent::Verbose(format!(
                    "[plan] copiar atómicamente {} -> {} (modo 0755)",
                    gtk_src.display(),
                    dest_logical.display()
                )));
            } else {
                on_event(InstallEvent::Verbose(format!(
                    "Instalando {} -> {} (0755)",
                    gtk_src.display(),
                    dest_logical.display()
                )));
                atomic_install_file(&gtk_src, &dest_real, 0o755)?;
            }
            installed.push("aegis-gtk");
        }
    }

    // Optional OSTree-ready RQuickShare bwrap wrapper if user already has RQuickShare or /usr/bin/r-quick-share
    let scripts_dir = opts.scripts_dir.clone().or_else(|| {
        from_dir
            .parent()
            .and_then(|p| p.parent())
            .map(|repo| repo.join("scripts"))
    });
    if let Some(sdir) = scripts_dir {
        let wrapper_src = sdir.join("r-quick-share-bwrap");
        let rqs_present = env.path_exists(Path::new("/usr/bin/r-quick-share"))
            || env.path_exists(&env.home_dir().join(".local/share/rquickshare"))
            || env.path_exists(&bin_dir.join("r-quick-share"));
        if wrapper_src.is_file() && rqs_present {
            let dest_logical = bin_dir.join("r-quick-share");
            let dest_real = env.resolve_path(&dest_logical);
            if opts.dry_run {
                on_event(InstallEvent::Verbose(format!(
                    "[plan] instalar wrapper RQuickShare (bwrap+OSTree) {} -> {} (0755)",
                    wrapper_src.display(),
                    dest_logical.display()
                )));
            } else {
                on_event(InstallEvent::Verbose(format!(
                    "Instalando wrapper RQuickShare (bwrap+OSTree) -> {}",
                    dest_logical.display()
                )));
                atomic_install_file(&wrapper_src, &dest_real, 0o755)?;
            }
            installed.push("r-quick-share (bwrap+OSTree)");
        }
    }

    if installed.is_empty() {
        return Ok(InstallStepResult {
            id: "binaries".into(),
            title: "Instalar binarios de Aegis".into(),
            success: false,
            changed: false,
            skipped: false,
            detail: format!(
                "No se encontraron binarios compilados en {}. Compila primero con `./scripts/dev-container.sh release` o `cargo build --release`.",
                from_dir.display()
            ),
        });
    }

    let detail = if missing.is_empty() {
        format!(
            "{} {} binarios en {}",
            if opts.dry_run { "Se instalarían" } else { "Instalados" },
            installed.len(),
            bin_dir.display()
        )
    } else {
        format!(
            "{} {} binarios en {} (opcionales no presentes: {})",
            if opts.dry_run { "Se instalarían" } else { "Instalados" },
            installed.len(),
            bin_dir.display(),
            missing.join(", ")
        )
    };

    Ok(InstallStepResult {
        id: "binaries".into(),
        title: "Instalar binarios de Aegis".into(),
        success: true,
        changed: !opts.dry_run,
        skipped: false,
        detail,
    })
}

fn install_desktop_launchers_step(
    opts: &InstallOptions,
    bin_dir: &Path,
    env: &dyn SystemEnv,
    on_event: &mut dyn FnMut(InstallEvent),
) -> Result<InstallStepResult> {
    let apps_dir = env.home_dir().join(".local/share/applications");
    let mut count = 0usize;

    for spec in DESKTOP_APPS {
        let bin_exists = env.path_exists(&bin_dir.join(spec.bin))
            || opts
                .from_dir
                .as_ref()
                .map(|d| d.join(spec.bin).is_file())
                .unwrap_or(false);
        if !bin_exists {
            on_event(InstallEvent::Verbose(format!(
                "Omitiendo lanzador {} (binario `{}` no instalado)",
                spec.desktop_file, spec.bin
            )));
            continue;
        }
        let target = apps_dir.join(spec.desktop_file);
        if opts.dry_run {
            on_event(InstallEvent::Verbose(format!(
                "[plan] escribir lanzador {} (Exec={})",
                target.display(),
                bin_dir.join(spec.bin).display()
            )));
        } else {
            on_event(InstallEvent::Verbose(format!(
                "Escribiendo lanzador {}",
                target.display()
            )));
            let content = render_desktop_entry(spec, bin_dir);
            env.write_file(&target, &content, 0o644)?;
        }
        count += 1;
    }

    if !opts.dry_run && !env.is_container_mode() && env.command_exists("update-desktop-database") {
        let dir_s = env.resolve_path(&apps_dir);
        on_event(InstallEvent::Verbose(format!(
            "$ update-desktop-database {}",
            dir_s.display()
        )));
        let _ = env.run_cmd("update-desktop-database", &[&dir_s.to_string_lossy()]);
    }

    Ok(InstallStepResult {
        id: "desktop-launchers".into(),
        title: "Instalar lanzadores del menú de aplicaciones".into(),
        success: true,
        changed: !opts.dry_run && count > 0,
        skipped: count == 0,
        detail: format!(
            "{} {count} lanzadores `.desktop` en {}",
            if opts.dry_run { "Se instalarían" } else { "Instalados" },
            apps_dir.display()
        ),
    })
}

fn install_watchd_service_step(
    opts: &InstallOptions,
    bin_dir: &Path,
    env: &dyn SystemEnv,
    on_event: &mut dyn FnMut(InstallEvent),
) -> Result<InstallStepResult> {
    let unit_path = env
        .home_dir()
        .join(".config/systemd/user/aegis-watchd.service");
    let content = render_watchd_unit(bin_dir);

    if opts.dry_run {
        on_event(InstallEvent::Verbose(format!(
            "[plan] escribir {} (ExecStart={})",
            unit_path.display(),
            bin_dir.join("aegis-watchd").display()
        )));
        on_event(InstallEvent::Verbose(
            "[plan] $ systemctl --user daemon-reload && systemctl --user enable --now aegis-watchd.service".into(),
        ));
        return Ok(InstallStepResult {
            id: "watchd-service".into(),
            title: "Configurar servicio de usuario aegis-watchd".into(),
            success: true,
            changed: false,
            skipped: false,
            detail: format!(
                "Se escribiría {} y se activaría con `systemctl --user enable --now aegis-watchd.service`",
                unit_path.display()
            ),
        });
    }

    on_event(InstallEvent::Verbose(format!(
        "Escribiendo unidad systemd {}",
        unit_path.display()
    )));
    env.write_file(&unit_path, &content, 0o644)?;

    let mut note = format!("Unidad escrita en {}", unit_path.display());
    if !env.is_container_mode() && env.command_exists("systemctl") {
        on_event(InstallEvent::Verbose("$ systemctl --user daemon-reload".into()));
        let _ = env.run_cmd("systemctl", &["--user", "daemon-reload"]);
        on_event(InstallEvent::Verbose(
            "$ systemctl --user enable --now aegis-watchd.service".into(),
        ));
        let en = env.run_cmd(
            "systemctl",
            &["--user", "enable", "--now", "aegis-watchd.service"],
        );
        on_event(InstallEvent::Verbose(
            "$ systemctl --user restart aegis-watchd.service".into(),
        ));
        let rs = env.run_cmd("systemctl", &["--user", "restart", "aegis-watchd.service"]);
        match (en, rs) {
            (Ok(e), Ok(r)) if e.success && r.success => {
                note.push_str(" y servicio activado/reiniciado en vivo.");
            }
            _ => {
                note.push_str(" (unidad lista; activa con `systemctl --user enable --now aegis-watchd.service` en tu sesión gráfica).");
            }
        }
    } else {
        note.push_str(" (modo contenedor/offline).");
    }

    // Retire legacy standalone KDE Vault Monitor widget and Python vault-autolockd daemon
    // (now natively integrated inside aegis-watchd + aegis-ui / aegis-gtk).
    let legacy_unit = env
        .home_dir()
        .join(".config/systemd/user/vault-autolockd.service");
    let legacy_plasmoid = env
        .home_dir()
        .join(".local/share/plasma/plasmoids/org.alberto.vaultmonitor");
    if env.path_exists(&legacy_unit) {
        if !env.is_container_mode() && env.command_exists("systemctl") {
            let _ = env.run_cmd(
                "systemctl",
                &["--user", "disable", "--now", "vault-autolockd.service"],
            );
        }
        let _ = env.remove_path(&legacy_unit);
        on_event(InstallEvent::Verbose(
            "Retirado servicio legacy vault-autolockd.service (integrado ahora en aegis-watchd)."
                .into(),
        ));
    }
    if env.path_exists(&legacy_plasmoid) {
        let _ = env.remove_path(&legacy_plasmoid);
        on_event(InstallEvent::Verbose(
            "Retirado widget KDE externo org.alberto.vaultmonitor (integrado ahora en aegis-ui y el icono de bandeja)."
                .into(),
        ));
        note.push_str(" Widget legacy de bóvedas retirado.");
    }

    Ok(InstallStepResult {
        id: "watchd-service".into(),
        title: "Configurar servicio de usuario aegis-watchd".into(),
        success: true,
        changed: true,
        skipped: false,
        detail: note,
    })
}

fn install_dolphin_menus_step(
    opts: &InstallOptions,
    env: &dyn SystemEnv,
    on_event: &mut dyn FnMut(InstallEvent),
) -> Result<InstallStepResult> {
    if opts.skip_dolphin_menus {
        return Ok(InstallStepResult {
            id: "dolphin-menus".into(),
            title: "Menús contextuales KDE Dolphin".into(),
            success: true,
            changed: false,
            skipped: true,
            detail: "Omitido por `--skip-dolphin-menus`.".into(),
        });
    }
    let dir = desktop_menus::servicemenus_dir(&env.home_dir());
    if opts.dry_run {
        for &f in desktop_menus::MENU_FILES {
            on_event(InstallEvent::Verbose(format!(
                "[plan] escribir ServiceMenu {}",
                dir.join(f).display()
            )));
        }
        return Ok(InstallStepResult {
            id: "dolphin-menus".into(),
            title: "Menús contextuales KDE Dolphin".into(),
            success: true,
            changed: false,
            skipped: false,
            detail: format!(
                "Se instalarían {} ServiceMenus KIO6 en {}",
                desktop_menus::MENU_FILES.len(),
                dir.display()
            ),
        });
    }

    for &f in desktop_menus::MENU_FILES {
        on_event(InstallEvent::Verbose(format!(
            "Instalando ServiceMenu {}",
            dir.join(f).display()
        )));
    }
    let st = desktop_menus::install_dolphin_menus_with_env(env)?;
    if !env.is_container_mode() && env.command_exists("kbuildsycoca6") {
        on_event(InstallEvent::Verbose(
            "Caché KIO6 refrescada con `kbuildsycoca6 --noincremental`.".into(),
        ));
    }
    Ok(InstallStepResult {
        id: "dolphin-menus".into(),
        title: "Menús contextuales KDE Dolphin".into(),
        success: st.all_installed,
        changed: true,
        skipped: false,
        detail: format!(
            "Instalados {} menús contextuales en {}",
            st.entries.len(),
            st.directory
        ),
    })
}

fn configure_privacy_step(
    opts: &InstallOptions,
    env: &dyn SystemEnv,
    on_event: &mut dyn FnMut(InstallEvent),
) -> Result<InstallStepResult> {
    let path = privacy::privacy_config_path_with_env(env);
    let already_exists = env.path_exists(&path);
    let mut cfg = if already_exists {
        privacy::load_privacy_config_with_env(env)
    } else {
        PrivacyConfig::default()
    };

    let mut updated = false;
    if let Some(secs) = opts.clipboard_secs {
        if !already_exists || cfg.clipboard_autoclear_secs == 0 {
            cfg.clipboard_autoclear_secs = secs;
            updated = true;
        }
    }
    if let Some(mins) = opts.bluetooth_auto_off_mins {
        if !already_exists || cfg.bluetooth_auto_off_mins == 0 {
            cfg.bluetooth_auto_off_mins = mins;
            updated = true;
        }
    }

    if !updated && already_exists {
        on_event(InstallEvent::Verbose(format!(
            "Conservando configuración existente en {} (clipboard={}s, bt_auto_off={}m)",
            path.display(),
            cfg.clipboard_autoclear_secs,
            cfg.bluetooth_auto_off_mins
        )));
        return Ok(InstallStepResult {
            id: "privacy-defaults".into(),
            title: "Privacidad (portapapeles y Bluetooth)".into(),
            success: true,
            changed: false,
            skipped: false,
            detail: format!(
                "Se respeta tu configuración existente en {} (portapapeles={}s, Bluetooth auto-off={}m).",
                path.display(),
                cfg.clipboard_autoclear_secs,
                cfg.bluetooth_auto_off_mins
            ),
        });
    }

    on_event(InstallEvent::Verbose(format!(
        "{} {} -> clipboard_autoclear_secs={}, bluetooth_auto_off_mins={}",
        if opts.dry_run { "[plan] escribir" } else { "Escribiendo" },
        path.display(),
        cfg.clipboard_autoclear_secs,
        cfg.bluetooth_auto_off_mins
    )));
    if !opts.dry_run {
        privacy::save_privacy_config_with_env(&cfg, env)?;
    }

    Ok(InstallStepResult {
        id: "privacy-defaults".into(),
        title: "Privacidad (portapapeles y Bluetooth)".into(),
        success: true,
        changed: !opts.dry_run,
        skipped: false,
        detail: format!(
            "{} {} (auto-limpieza portapapeles={}s, Bluetooth auto-off={}m).",
            if opts.dry_run { "Se configuraría" } else { "Configurado" },
            path.display(),
            cfg.clipboard_autoclear_secs,
            cfg.bluetooth_auto_off_mins
        ),
    })
}

/// Applies both managed kernel `sysctl` hardening and NetworkManager Wi-Fi MAC randomization
/// in a single privileged invocation (1 sudo/Polkit prompt total!).
fn apply_system_hardening_step(
    opts: &InstallOptions,
    env: &dyn SystemEnv,
    on_event: &mut dyn FnMut(InstallEvent),
) -> Result<InstallStepResult> {
    if opts.dry_run {
        for spec in hardening::MANAGED_SYSCTLS {
            on_event(InstallEvent::Verbose(format!(
                "[plan] sysctl {} = {}",
                spec.key, spec.recommended
            )));
        }
        on_event(InstallEvent::Verbose(format!(
            "[plan] escribir {} (wifi.scan-rand-mac-address=yes, wifi.cloned-mac-address=stable, ethernet=preserve)",
            hardening::NM_MAC_RAND_PATH
        )));
        return Ok(InstallStepResult {
            id: "system-hardening".into(),
            title: "Hardening sysctl del kernel + MAC randomization Wi-Fi".into(),
            success: true,
            changed: false,
            skipped: false,
            detail: format!(
                "Se escribirían {} y {} y se recargarían sysctl + NetworkManager (1 sola elevación).",
                hardening::HARDENING_SYSCTL_PATH,
                hardening::NM_MAC_RAND_PATH
            ),
        });
    }

    if env.is_container_mode() {
        let s1 = hardening::apply_sysctl_hardening_with_env(opts.prefer_pkexec, env)?;
        let s2 = hardening::set_mac_randomization_with_env(true, opts.prefer_pkexec, env)?;
        return Ok(InstallStepResult {
            id: "system-hardening".into(),
            title: "Hardening sysctl del kernel + MAC randomization Wi-Fi".into(),
            success: s1.success && s2.success,
            changed: true,
            skipped: false,
            detail: format!("{} {}", s1.message, s2.message),
        });
    }

    let elev = if opts.prefer_pkexec { "pkexec" } else { "sudo" };
    on_event(InstallEvent::Verbose(format!(
        "$ {elev} escribiendo {} y {} + sysctl --load + nmcli general reload",
        hardening::HARDENING_SYSCTL_PATH,
        hardening::NM_MAC_RAND_PATH
    )));

    let sysctl_conf = hardening::render_hardening_sysctl_conf();
    let mac_conf = hardening::render_mac_randomization_conf();
    let script = format!(
        "set -euo pipefail\n\
         install -d -m 0755 /etc/sysctl.d /etc/NetworkManager/conf.d\n\
         cat <<'AEGIS_EOF' > {sysctl_path}\n\
         {sysctl_conf}\
         AEGIS_EOF\n\
         chmod 0644 {sysctl_path}\n\
         sysctl --load {sysctl_path}\n\
         cat <<'AEGIS_EOF' > {mac_path}\n\
         {mac_conf}\
         AEGIS_EOF\n\
         chmod 0644 {mac_path}\n\
         nmcli general reload || systemctl reload NetworkManager || true\n",
        sysctl_path = hardening::HARDENING_SYSCTL_PATH,
        mac_path = hardening::NM_MAC_RAND_PATH,
    );

    let out = env.run_privileged("bash", &["-c", &script], opts.prefer_pkexec)?;
    for line in out.stdout.lines().filter(|l| !l.trim().is_empty()) {
        on_event(InstallEvent::Verbose(format!("  {line}")));
    }
    Ok(InstallStepResult {
        id: "system-hardening".into(),
        title: "Hardening sysctl del kernel + MAC randomization Wi-Fi".into(),
        success: out.success,
        changed: out.success,
        skipped: false,
        detail: if out.success {
            format!(
                "Aplicados {} y {} en una sola elevación.",
                hardening::HARDENING_SYSCTL_PATH,
                hardening::NM_MAC_RAND_PATH
            )
        } else {
            format!(
                "Error aplicando hardening de sistema: {}",
                out.stderr.trim().lines().next().unwrap_or("cancelado o sin permisos")
            )
        },
    })
}

fn full_distro_bootstrap_step(
    opts: &InstallOptions,
    bin_dir: &Path,
    env: &dyn SystemEnv,
    on_event: &mut dyn FnMut(InstallEvent),
) -> Result<InstallStepResult> {
    let mut prov_opts = ProvisionOptions::default();
    prov_opts.dry_run = opts.dry_run;
    prov_opts.container_mode = env.is_container_mode();
    prov_opts.skip_packages = opts.skip_packages;

    // On a real host running as non-root, elevate `aegisctl bootstrap --user <user> --json`
    // so /etc/* writes (Blocky, Chrony, WARP, firewalld, OpenSnitch) succeed with root privileges.
    if !opts.dry_run && !env.is_container_mode() && env.uid() != 0 {
        let aegisctl_bin = {
            let candidate = bin_dir.join("aegisctl");
            if candidate.is_file() {
                candidate
            } else {
                std::env::current_exe().unwrap_or_else(|_| PathBuf::from("aegisctl"))
            }
        };
        let aegisctl_str = aegisctl_bin.to_string_lossy().to_string();
        let mut args: Vec<&str> = vec![
            "bootstrap",
            "--user",
            &prov_opts.target_user,
            "--json",
        ];
        if opts.skip_packages {
            args.push("--skip-packages");
        }
        let elev = if opts.prefer_pkexec { "pkexec" } else { "sudo" };
        on_event(InstallEvent::Verbose(format!(
            "$ {elev} {aegisctl_str} {}",
            args.join(" ")
        )));

        let out = env.run_privileged(&aegisctl_str, &args, opts.prefer_pkexec)?;
        if !out.success {
            let err_line = out
                .stderr
                .trim()
                .lines()
                .last()
                .or_else(|| out.stdout.trim().lines().last())
                .unwrap_or("fallo ejecutando aegisctl bootstrap como root");
            return Ok(InstallStepResult {
                id: "distro-bootstrap".into(),
                title: "Aprovisionamiento completo de distro".into(),
                success: false,
                changed: false,
                skipped: false,
                detail: format!("Error ejecutando bootstrap elevado: {err_line}"),
            });
        }

        if let Ok(report) = serde_json::from_str::<crate::provisioner::ProvisionReport>(&out.stdout) {
            for st in &report.steps_executed {
                let note = st
                    .note
                    .as_deref()
                    .map(|n| format!(" — {n}"))
                    .unwrap_or_default();
                on_event(InstallEvent::Verbose(format!(
                    "bootstrap [{}] {}: {}{}",
                    st.module, st.id, st.description, note
                )));
            }
            let changed_count = report.steps_executed.iter().filter(|s| s.changed).count();
            return Ok(InstallStepResult {
                id: "distro-bootstrap".into(),
                title: format!(
                    "Aprovisionamiento completo de distro ({})",
                    report.distro.label()
                ),
                success: true,
                changed: changed_count > 0,
                skipped: false,
                detail: format!(
                    "Completados {} pasos de AegisProvisioner como root ({changed_count} con cambios).",
                    report.steps_executed.len()
                ),
            });
        }

        return Ok(InstallStepResult {
            id: "distro-bootstrap".into(),
            title: "Aprovisionamiento completo de distro".into(),
            success: true,
            changed: true,
            skipped: false,
            detail: "Aprovisionamiento completo ejecutado correctamente como root.".into(),
        });
    }

    let cfg = AegisConfig::load_with_env(env);
    let report = AegisProvisioner::bootstrap(&cfg, env, &prov_opts)?;
    for st in &report.steps_executed {
        let note = st
            .note
            .as_deref()
            .map(|n| format!(" — {n}"))
            .unwrap_or_default();
        on_event(InstallEvent::Verbose(format!(
            "bootstrap [{}] {}: {}{}",
            st.module, st.id, st.description, note
        )));
    }
    let changed_count = report.steps_executed.iter().filter(|s| s.changed).count();
    Ok(InstallStepResult {
        id: "distro-bootstrap".into(),
        title: format!("Aprovisionamiento completo de distro ({})", report.distro.label()),
        success: true,
        changed: changed_count > 0,
        skipped: false,
        detail: format!(
            "Completados {} pasos de AegisProvisioner ({changed_count} con cambios){}.",
            report.steps_executed.len(),
            if opts.dry_run { " [dry-run]" } else { "" }
        ),
    })
}

pub fn install_aegis(opts: &InstallOptions) -> Result<InstallReport> {
    install_aegis_with_env(opts, &RealEnv)
}

pub fn install_aegis_with_env(
    opts: &InstallOptions,
    env: &dyn SystemEnv,
) -> Result<InstallReport> {
    install_aegis_with_progress(opts, env, &mut |_| {})
}

pub fn install_aegis_with_progress(
    opts: &InstallOptions,
    env: &dyn SystemEnv,
    on_event: &mut dyn FnMut(InstallEvent),
) -> Result<InstallReport> {
    let platform = detect_platform_with_env(env);
    let bin_dir = opts
        .bin_dir
        .clone()
        .unwrap_or_else(|| env.home_dir().join(".local/bin"));

    let total = match opts.profile {
        InstallProfile::User => 5,
        InstallProfile::Recommended => 6,
        InstallProfile::Full => 7,
    };

    let mut steps = Vec::with_capacity(total);
    let mut idx = 0usize;

    macro_rules! run_step {
        ($title:expr, $expr:expr) => {{
            idx += 1;
            on_event(InstallEvent::StepStart {
                index: idx,
                total,
                title: $title.to_string(),
            });
            let res = $expr?;
            on_event(InstallEvent::StepDone {
                index: idx,
                total,
                result: res.clone(),
            });
            steps.push(res);
        }};
    }

    run_step!(
        "Instalar binarios de Aegis",
        install_binaries_step(opts, &bin_dir, env, on_event)
    );
    run_step!(
        "Instalar lanzadores del menú de aplicaciones",
        install_desktop_launchers_step(opts, &bin_dir, env, on_event)
    );
    run_step!(
        "Configurar servicio de usuario aegis-watchd",
        install_watchd_service_step(opts, &bin_dir, env, on_event)
    );
    run_step!(
        "Menús contextuales KDE Dolphin",
        install_dolphin_menus_step(opts, env, on_event)
    );
    run_step!(
        "Privacidad (portapapeles y Bluetooth)",
        configure_privacy_step(opts, env, on_event)
    );

    if matches!(
        opts.profile,
        InstallProfile::Recommended | InstallProfile::Full
    ) {
        let elev_hint = if opts.dry_run {
            "Hardening sysctl del kernel + MAC randomization Wi-Fi"
        } else if opts.prefer_pkexec {
            "Hardening sysctl del kernel + MAC randomization Wi-Fi (puede solicitar Polkit)"
        } else {
            "Hardening sysctl del kernel + MAC randomization Wi-Fi (puede solicitar contraseña sudo)"
        };
        run_step!(
            elev_hint,
            apply_system_hardening_step(opts, env, on_event)
        );
    }

    if opts.profile == InstallProfile::Full {
        run_step!(
            format!(
                "Aprovisionamiento completo de distro ({})",
                platform.distro_kind.label()
            ),
            full_distro_bootstrap_step(opts, &bin_dir, env, on_event)
        );
    }

    let success = steps.iter().all(|s| s.success);
    Ok(InstallReport {
        distro: platform.distro_kind,
        os_pretty: platform.os_pretty,
        profile: opts.profile,
        dry_run: opts.dry_run,
        bin_dir: bin_dir.to_string_lossy().to_string(),
        success,
        steps,
    })
}

pub fn uninstall_aegis(opts: &UninstallOptions) -> Result<InstallReport> {
    uninstall_aegis_with_env(opts, &RealEnv)
}

pub fn uninstall_aegis_with_env(
    opts: &UninstallOptions,
    env: &dyn SystemEnv,
) -> Result<InstallReport> {
    uninstall_aegis_with_progress(opts, env, &mut |_| {})
}

pub fn uninstall_aegis_with_progress(
    opts: &UninstallOptions,
    env: &dyn SystemEnv,
    on_event: &mut dyn FnMut(InstallEvent),
) -> Result<InstallReport> {
    let platform = detect_platform_with_env(env);
    let bin_dir = opts
        .bin_dir
        .clone()
        .unwrap_or_else(|| env.home_dir().join(".local/bin"));
    let total = 4 + usize::from(opts.purge_config) + usize::from(opts.with_system);
    let mut steps = Vec::with_capacity(total);
    let mut idx = 0usize;

    // 1. Stop & remove aegis-watchd user unit
    idx += 1;
    on_event(InstallEvent::StepStart {
        index: idx,
        total,
        title: "Desactivar y retirar aegis-watchd.service".into(),
    });
    let unit_path = env
        .home_dir()
        .join(".config/systemd/user/aegis-watchd.service");
    if !opts.dry_run {
        if !env.is_container_mode() && env.command_exists("systemctl") {
            on_event(InstallEvent::Verbose(
                "$ systemctl --user disable --now aegis-watchd.service".into(),
            ));
            let _ = env.run_cmd(
                "systemctl",
                &["--user", "disable", "--now", "aegis-watchd.service"],
            );
        }
        on_event(InstallEvent::Verbose(format!(
            "Eliminando {}",
            unit_path.display()
        )));
        let _ = env.remove_path(&unit_path);
        if !env.is_container_mode() && env.command_exists("systemctl") {
            let _ = env.run_cmd("systemctl", &["--user", "daemon-reload"]);
        }
    }
    let res1 = InstallStepResult {
        id: "remove-watchd".into(),
        title: "Desactivar y retirar aegis-watchd.service".into(),
        success: true,
        changed: !opts.dry_run,
        skipped: false,
        detail: format!("Unidad {}", unit_path.display()),
    };
    on_event(InstallEvent::StepDone {
        index: idx,
        total,
        result: res1.clone(),
    });
    steps.push(res1);

    // 2. Remove Dolphin context menus
    idx += 1;
    on_event(InstallEvent::StepStart {
        index: idx,
        total,
        title: "Retirar menús contextuales KDE Dolphin".into(),
    });
    let removed_menus = if opts.dry_run {
        desktop_menus::MENU_FILES.len()
    } else {
        desktop_menus::uninstall_dolphin_menus_with_env(env)?
    };
    let res2 = InstallStepResult {
        id: "remove-dolphin-menus".into(),
        title: "Retirar menús contextuales KDE Dolphin".into(),
        success: true,
        changed: !opts.dry_run && removed_menus > 0,
        skipped: false,
        detail: format!(
            "{} {removed_menus} ServiceMenus.",
            if opts.dry_run { "Se retirarían" } else { "Retirados" }
        ),
    };
    on_event(InstallEvent::StepDone {
        index: idx,
        total,
        result: res2.clone(),
    });
    steps.push(res2);

    // 3. Remove desktop launchers
    idx += 1;
    on_event(InstallEvent::StepStart {
        index: idx,
        total,
        title: "Retirar lanzadores de aplicaciones".into(),
    });
    let apps_dir = env.home_dir().join(".local/share/applications");
    let mut removed_apps = 0usize;
    for spec in DESKTOP_APPS {
        let p = apps_dir.join(spec.desktop_file);
        if env.path_exists(&p) {
            on_event(InstallEvent::Verbose(format!(
                "{} {}",
                if opts.dry_run { "[plan] eliminar" } else { "Eliminando" },
                p.display()
            )));
            if !opts.dry_run {
                let _ = env.remove_path(&p);
            }
            removed_apps += 1;
        }
    }
    let res3 = InstallStepResult {
        id: "remove-launchers".into(),
        title: "Retirar lanzadores de aplicaciones".into(),
        success: true,
        changed: !opts.dry_run && removed_apps > 0,
        skipped: false,
        detail: format!(
            "{} {removed_apps} lanzadores `.desktop`.",
            if opts.dry_run { "Se retirarían" } else { "Retirados" }
        ),
    };
    on_event(InstallEvent::StepDone {
        index: idx,
        total,
        result: res3.clone(),
    });
    steps.push(res3);

    // 4. Remove Aegis binaries
    idx += 1;
    on_event(InstallEvent::StepStart {
        index: idx,
        total,
        title: "Retirar binarios de Aegis".into(),
    });
    let mut removed_bins = 0usize;
    for &bin in AEGIS_BINARIES {
        let p = bin_dir.join(bin);
        if env.path_exists(&p) {
            on_event(InstallEvent::Verbose(format!(
                "{} {}",
                if opts.dry_run { "[plan] eliminar" } else { "Eliminando" },
                p.display()
            )));
            if !opts.dry_run {
                let _ = env.remove_path(&p);
            }
            removed_bins += 1;
        }
    }
    let res4 = InstallStepResult {
        id: "remove-binaries".into(),
        title: "Retirar binarios de Aegis".into(),
        success: true,
        changed: !opts.dry_run && removed_bins > 0,
        skipped: false,
        detail: format!(
            "{} {removed_bins} binarios de {}.",
            if opts.dry_run { "Se retirarían" } else { "Retirados" },
            bin_dir.display()
        ),
    };
    on_event(InstallEvent::StepDone {
        index: idx,
        total,
        result: res4.clone(),
    });
    steps.push(res4);

    // 5. Optional config purge (NEVER touches ~/.local/share/aegis/keyrings or ~/Vaults!)
    if opts.purge_config {
        idx += 1;
        on_event(InstallEvent::StepStart {
            index: idx,
            total,
            title: "Limpiar ~/.config/aegis (conserva bóvedas y cartera oo7)".into(),
        });
        let cfg_dir = env.home_dir().join(".config/aegis");
        on_event(InstallEvent::Verbose(format!(
            "{} {}",
            if opts.dry_run { "[plan] eliminar" } else { "Eliminando" },
            cfg_dir.display()
        )));
        if !opts.dry_run {
            let _ = env.remove_path(&cfg_dir);
        }
        let res5 = InstallStepResult {
            id: "purge-config".into(),
            title: "Limpiar ~/.config/aegis (conserva bóvedas y cartera oo7)".into(),
            success: true,
            changed: !opts.dry_run,
            skipped: false,
            detail: format!("Directorio {}", cfg_dir.display()),
        };
        on_event(InstallEvent::StepDone {
            index: idx,
            total,
            result: res5.clone(),
        });
        steps.push(res5);
    }

    // 6. Optional system hardening removal
    if opts.with_system {
        idx += 1;
        on_event(InstallEvent::StepStart {
            index: idx,
            total,
            title: "Retirar hardening sysctl y MAC randomization".into(),
        });
        let res6 = if opts.dry_run {
            InstallStepResult {
                id: "remove-system-hardening".into(),
                title: "Retirar hardening sysctl y MAC randomization".into(),
                success: true,
                changed: false,
                skipped: false,
                detail: format!(
                    "Se retirarían {} y {}",
                    hardening::HARDENING_SYSCTL_PATH,
                    hardening::NM_MAC_RAND_PATH
                ),
            }
        } else if env.is_container_mode() {
            let _ = env.remove_path(Path::new(hardening::HARDENING_SYSCTL_PATH));
            let _ = env.remove_path(Path::new(hardening::NM_MAC_RAND_PATH));
            InstallStepResult {
                id: "remove-system-hardening".into(),
                title: "Retirar hardening sysctl y MAC randomization".into(),
                success: true,
                changed: true,
                skipped: false,
                detail: "Retirados en modo contenedor.".into(),
            }
        } else {
            let script = format!(
                "set -euo pipefail\n\
                 rm -f {} {}\n\
                 sysctl --system >/dev/null 2>&1 || true\n\
                 nmcli general reload || systemctl reload NetworkManager || true\n",
                hardening::HARDENING_SYSCTL_PATH,
                hardening::NM_MAC_RAND_PATH
            );
            let out = env.run_privileged("bash", &["-c", &script], opts.prefer_pkexec)?;
            InstallStepResult {
                id: "remove-system-hardening".into(),
                title: "Retirar hardening sysctl y MAC randomization".into(),
                success: out.success,
                changed: out.success,
                skipped: false,
                detail: if out.success {
                    "Retirados sysctl y MAC randomization de Aegis.".into()
                } else {
                    format!("Error retirando config de sistema: {}", out.stderr.trim())
                },
            }
        };
        on_event(InstallEvent::StepDone {
            index: idx,
            total,
            result: res6.clone(),
        });
        steps.push(res6);
    }

    let success = steps.iter().all(|s| s.success);
    Ok(InstallReport {
        distro: platform.distro_kind,
        os_pretty: platform.os_pretty,
        profile: InstallProfile::User,
        dry_run: opts.dry_run,
        bin_dir: bin_dir.to_string_lossy().to_string(),
        success,
        steps,
    })
}
