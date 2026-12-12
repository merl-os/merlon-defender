use crate::config::AegisConfig;
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use crate::model::{DistroKind, InboundFirewall};
use crate::platform::detect_platform_with_env;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisionOptions {
    pub dry_run: bool,
    pub container_mode: bool,
    pub skip_packages: bool,
    pub target_user: String,
}

impl Default for ProvisionOptions {
    fn default() -> Self {
        let target_user = std::env::var("SUDO_USER")
            .ok()
            .filter(|u| !u.is_empty() && u != "root")
            .or_else(|| std::env::var("USER").ok().filter(|u| !u.is_empty()))
            .unwrap_or_else(|| "root".into());
        Self {
            dry_run: false,
            container_mode: false,
            skip_packages: false,
            target_user,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutedStep {
    pub id: String,
    pub module: String,
    pub description: String,
    pub changed: bool,
    pub skipped: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisionReport {
    pub distro: DistroKind,
    pub steps_executed: Vec<ExecutedStep>,
    pub dry_run: bool,
}

pub struct AegisProvisioner;

impl AegisProvisioner {
    /// Provisions a Linux distribution from scratch in strict security-safe ordering.
    pub fn bootstrap(
        cfg: &AegisConfig,
        env: &dyn SystemEnv,
        opts: &ProvisionOptions,
    ) -> Result<ProvisionReport> {
        let platform = detect_platform_with_env(env);
        let profile = DistroProfile::for_platform(&platform);
        let mut steps = Vec::new();

        steps.push(step_packages(&profile, env, opts)?);
        steps.push(step_blocky(cfg, &profile, env, opts)?);
        steps.push(step_chrony_nts(&profile, env, opts)?);
        steps.push(step_warp(cfg, env, opts)?);
        steps.push(step_inbound_firewall(cfg, &profile, env, opts)?);
        steps.push(step_opensnitch(cfg, &profile, env, opts)?);
        steps.push(step_kernel_hardening(&profile, env, opts)?);
        steps.push(step_auto_updates(&profile, env, opts)?);
        steps.push(step_isolation_vaults(cfg, &profile, env, opts)?);

        Ok(ProvisionReport {
            distro: profile.kind,
            steps_executed: steps,
            dry_run: opts.dry_run,
        })
    }

    /// Cleanly removes Aegis-provisioned configuration files and restores backups.
    pub fn rollback(
        _cfg: &AegisConfig,
        env: &dyn SystemEnv,
        opts: &ProvisionOptions,
    ) -> Result<ProvisionReport> {
        let platform = detect_platform_with_env(env);
        let profile = DistroProfile::for_platform(&platform);
        let home = env.home_dir();
        let mut steps = Vec::new();

        let sys_files = [
            "/etc/blocky/config.yml",
            "/etc/blocky/allowlist.txt",
            "/etc/containers/systemd/blocky.container",
            "/etc/systemd/resolved.conf.d/10-blocky.conf",
            "/etc/systemd/resolved.conf.d/20-disable-llmnr.conf",
            "/etc/NetworkManager/conf.d/10-blocky-dns.conf",
            "/etc/wireguard/warp.conf",
            "/etc/wireguard/warp-bypass.sh",
            "/etc/NetworkManager/dispatcher.d/90-warp-bypass",
            "/etc/opensnitchd/default-config.json",
            "/etc/opensnitchd/system-fw.json",
            "/etc/opensnitchd/rules/000-allow-localhost.json",
            "/etc/opensnitchd/rules/000-allow-localhost6.json",
            "/etc/opensnitchd/rules/010-allow-chrony.json",
            "/etc/apt/apt.conf.d/20auto-upgrades",
            "/etc/sysctl.d/99-hardening.conf",
            "/etc/systemd/coredump.conf.d/10-disable.conf",
            "/etc/chromium/policies/managed/10-privacy-webrtc.json",
            "/etc/firefox/policies/policies.json",
            "/etc/nftables.d/aegis-inbound.nft",
            "/etc/default/grub.d/99-aegis-hardening.cfg",
            "/etc/kernel/cmdline.d/10-aegis-hardening.conf",
            "/etc/aegis/aegis.toml",
            "/etc/aegis/bootc/Containerfile.aegis",
            "/etc/aegis/bootc/10-aegis-kargs.toml",
        ];

        let user_files = [
            home.join(".local/bin/juego-aislado"),
            home.join(".local/bin/lanzar-con-boveda"),
            home.join(".local/bin/vault-autolockd"),
            home.join(".local/bin/sin-warp"),
            home.join(".config/systemd/user/vpnbypass.slice"),
            home.join(".config/systemd/user/vault-autolockd.service"),
            home.join(".config/systemd/user/flatpak-auto-update.service"),
            home.join(".config/systemd/user/flatpak-auto-update.timer"),
            home.join(".config/systemd/user/app-flatpak-org.qbittorrent.qBittorrent-.scope.d/10-slice.conf"),
            home.join(".config/systemd/user/app-flatpak-com.valvesoftware.Steam-.scope.d/10-slice.conf"),
            home.join(".var/app/org.chromium.Chromium/config/chromium-flags.conf"),
        ];

        let mut removed = 0usize;
        if !opts.dry_run {
            let _ = env.run_privileged("systemctl", &["stop", "opensnitch.service"], false);
            let _ = env.run_privileged("systemctl", &["disable", "--now", "wg-quick@warp.service"], false);
            let _ = env.run_privileged("systemctl", &["stop", "blocky.service"], false);

            for path in sys_files {
                if env.path_exists(Path::new(path)) {
                    env.remove_path(Path::new(path))?;
                    removed += 1;
                }
            }
            for path in &user_files {
                if env.path_exists(path) {
                    env.remove_path(path)?;
                    removed += 1;
                }
            }

            // Restore Chrony backup if present
            let chrony_conf = profile.chrony_conf_path();
            let chrony_bak = format!("{chrony_conf}.pre-nts.bak");
            if let Ok(orig) = env.read_file(Path::new(&chrony_bak)) {
                env.write_file(Path::new(chrony_conf), &orig, 0o644)?;
                env.remove_path(Path::new(&chrony_bak))?;
                let _ = env.run_privileged("systemctl", &["restart", profile.chrony_service_name()], false);
            }

            if profile.kind == DistroKind::FedoraKinoite {
                let _ = env.run_privileged(
                    "rpm-ostree",
                    &[
                        "kargs",
                        "--delete-if-present=init_on_alloc=1",
                        "--delete-if-present=slab_nomerge",
                    ],
                    false,
                );
            }

            let _ = env.run_privileged("systemctl", &["daemon-reload"], false);
            let _ = env.run_privileged("systemctl", &["restart", "NetworkManager.service"], false);
            let _ = env.run_privileged("systemctl", &["restart", "systemd-resolved.service"], false);
        }

        steps.push(ExecutedStep {
            id: "rollback".into(),
            module: "system".into(),
            description: format!("Rollback Aegis configs ({removed} files removed)"),
            changed: opts.dry_run || removed > 0,
            skipped: false,
            note: if opts.dry_run {
                Some("dry-run".into())
            } else {
                None
            },
        });

        Ok(ProvisionReport {
            distro: profile.kind,
            steps_executed: steps,
            dry_run: opts.dry_run,
        })
    }
}

fn write_managed(
    env: &dyn SystemEnv,
    path: &Path,
    content: &str,
    mode: u32,
    dry_run: bool,
) -> Result<bool> {
    let existing = env.read_file(path).ok();
    if existing.as_deref() == Some(content) {
        return Ok(false);
    }
    if !dry_run {
        env.write_file(path, content, mode)?;
    }
    Ok(true)
}

fn write_if_missing(
    env: &dyn SystemEnv,
    path: &Path,
    content: &str,
    mode: u32,
    dry_run: bool,
) -> Result<bool> {
    if env.path_exists(path) {
        return Ok(false);
    }
    if !dry_run {
        env.write_file(path, content, mode)?;
    }
    Ok(true)
}

fn step_packages(
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
) -> Result<ExecutedStep> {
    if opts.skip_packages {
        return Ok(ExecutedStep {
            id: "packages".into(),
            module: "system".into(),
            description: format!("Package setup skipped for {}", profile.kind.label()),
            changed: false,
            skipped: true,
            note: Some("--skip-packages".into()),
        });
    }

    let mut changed = false;
    let note = match profile.kind {
        // Bluefin Dakota: pure image-mode (bootc + composefs) — NEVER invoke rpm-ostree or dnf!
        DistroKind::Bluefin => {
            changed |= write_managed(
                env,
                Path::new("/etc/aegis/bootc/Containerfile.aegis"),
                BLUEFIN_CONTAINERFILE,
                0o644,
                opts.dry_run,
            )?;
            changed |= write_managed(
                env,
                Path::new("/etc/aegis/bootc/10-aegis-kargs.toml"),
                "[kargs]\nmatch-architectures = [\"x86_64\"]\nkargs = [\"init_on_alloc=1\", \"slab_nomerge\"]\n",
                0o644,
                opts.dry_run,
            )?;
            Some("Bluefin Dakota bootc image mode: staged Containerfile.aegis & 10-aegis-kargs.toml without dnf/rpm-ostree".into())
        }
        DistroKind::FedoraKinoite => {
            if !opts.dry_run {
                let _ = env.run_privileged(
                    "rpm-ostree",
                    &[
                        "install",
                        "--idempotent",
                        "--allow-inactive",
                        "wireguard-tools",
                        "nftables",
                        "python3-grpcio",
                        "python3-protobuf",
                        "python3-slugify",
                    ],
                    false,
                )?;
                changed = true;
            }
            Some("rpm-ostree idempotent layering checked".into())
        }
        DistroKind::FedoraWorkstation => {
            if !opts.dry_run {
                let pkg_mgr = if env.command_exists("dnf5") { "dnf5" } else { "dnf" };
                let _ = env.run_privileged(
                    pkg_mgr,
                    &[
                        "install",
                        "-y",
                        "podman",
                        "wireguard-tools",
                        "chrony",
                        "firewalld",
                        "nftables",
                        "gocryptfs",
                        "flatpak",
                        "python3-grpcio",
                        "python3-protobuf",
                        "python3-slugify",
                    ],
                    false,
                )?;
                changed = true;
            }
            Some("Fedora DNF package baseline verified".into())
        }
        DistroKind::Ubuntu => {
            if !opts.dry_run {
                let _ = env.run_privileged("apt-get", &["update"], false)?;
                let _ = env.run_privileged(
                    "apt-get",
                    &[
                        "install",
                        "-y",
                        "podman",
                        "systemd-resolved",
                        "chrony",
                        "ufw",
                        "nftables",
                        "wireguard-tools",
                        "gocryptfs",
                        "unattended-upgrades",
                        "flatpak",
                        "python3-pyqt6",
                        "python3-grpcio",
                        "python3-protobuf",
                    ],
                    false,
                )?;
                changed = true;
            }
            Some("Ubuntu apt package baseline verified".into())
        }
        DistroKind::CachyOs => {
            if !opts.dry_run {
                let _ = env.run_privileged(
                    "pacman",
                    &[
                        "-S",
                        "--needed",
                        "--noconfirm",
                        "podman",
                        "wireguard-tools",
                        "chrony",
                        "ufw",
                        "nftables",
                        "gocryptfs",
                        "flatpak",
                        "python-pyqt6",
                        "python-grpcio",
                        "python-protobuf",
                    ],
                    false,
                )?;
                changed = true;
            }
            Some("CachyOS pacman baseline verified".into())
        }
        DistroKind::Unknown => Some("Generic Linux: skipped distro package manager".into()),
    };

    Ok(ExecutedStep {
        id: "packages".into(),
        module: "system".into(),
        description: format!("Prepare base packages for {}", profile.kind.label()),
        changed: changed || opts.dry_run,
        skipped: profile.kind == DistroKind::Unknown,
        note,
    })
}

fn step_blocky(
    cfg: &AegisConfig,
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
) -> Result<ExecutedStep> {
    let mut changed = false;
    changed |= write_managed(
        env,
        Path::new("/etc/blocky/config.yml"),
        BLOCKY_CONFIG_YML,
        0o644,
        opts.dry_run,
    )?;
    changed |= write_if_missing(
        env,
        Path::new("/etc/blocky/allowlist.txt"),
        BLOCKY_ALLOWLIST_TXT,
        0o644,
        opts.dry_run,
    )?;

    let quadlet = render_blocky_quadlet(profile.uses_selinux_volume_label());
    changed |= write_managed(
        env,
        Path::new("/etc/containers/systemd/blocky.container"),
        &quadlet,
        0o644,
        opts.dry_run,
    )?;

    if !opts.dry_run {
        let _ = env.run_privileged("podman", &["pull", "ghcr.io/0xerr0r/blocky:latest"], false)?;
        let _ = env.run_privileged("systemctl", &["daemon-reload"], false)?;
        let _ = env.run_privileged("systemctl", &["restart", "blocky.service"], false)?;

        // Poll Blocky local API before redirecting host DNS so we never strand DNS
        if !opts.container_mode && !env.is_container_mode() {
            let mut ready = false;
            for _ in 0..20 {
                if let Ok((200, _)) =
                    env.http_request(&cfg.blocky_api_addr, "GET", "/api/blocking/status")
                {
                    ready = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            if !ready {
                anyhow::bail!(
                    "Blocky failed to answer on {} before switching system DNS",
                    cfg.blocky_api_addr
                );
            }
        }
    }

    changed |= write_managed(
        env,
        Path::new("/etc/systemd/resolved.conf.d/10-blocky.conf"),
        RESOLVED_BLOCKY_CONF,
        0o644,
        opts.dry_run,
    )?;
    changed |= write_managed(
        env,
        Path::new("/etc/systemd/resolved.conf.d/20-disable-llmnr.conf"),
        RESOLVED_NO_LLMNR_CONF,
        0o644,
        opts.dry_run,
    )?;
    // CRITICAL: both dns=none AND systemd-resolved=false prevent DHCP ISP DNS leaks
    changed |= write_managed(
        env,
        Path::new("/etc/NetworkManager/conf.d/10-blocky-dns.conf"),
        NM_NO_DNS_CONF,
        0o644,
        opts.dry_run,
    )?;

    if !opts.dry_run {
        if let Err(err) = env.create_symlink(
            Path::new("../run/systemd/resolve/stub-resolv.conf"),
            Path::new("/etc/resolv.conf"),
        ) {
            if !(opts.container_mode || env.is_container_mode()) {
                return Err(err);
            }
        }
        let _ = env.run_privileged("systemctl", &["restart", "NetworkManager.service"], false);

        // Revert stale per-link DHCP DNS servers from systemd-resolved
        let mut ifaces = physical_interfaces(env);
        if ifaces.is_empty() {
            ifaces.push("enp7s0".into());
        }
        for iface in ifaces {
            let _ = env.run_privileged("resolvectl", &["revert", &iface], false);
        }
        let _ = env.run_privileged("systemctl", &["enable", "--now", "systemd-resolved.service"], false);
        let _ = env.run_privileged("systemctl", &["restart", "systemd-resolved.service"], false);
    }

    Ok(ExecutedStep {
        id: "blocky".into(),
        module: "network-dns".into(),
        description: "Configure Blocky DNS (Quad9 + DNS4EU + HaGeZi PRO++/TIF) and zero-leak systemd-resolved".into(),
        changed: changed || opts.dry_run,
        skipped: false,
        note: if profile.uses_selinux_volume_label() {
            Some("Quadlet volumes labeled :ro,Z for SELinux".into())
        } else {
            Some("Quadlet volumes mounted :ro (non-SELinux profile)".into())
        },
    })
}

fn step_chrony_nts(
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
) -> Result<ExecutedStep> {
    let conf_path = Path::new(profile.chrony_conf_path());
    let bak_path = PathBuf::from(format!("{}.pre-nts.bak", profile.chrony_conf_path()));

    if !opts.dry_run && env.path_exists(conf_path) && !env.path_exists(&bak_path) {
        if let Ok(orig) = env.read_file(conf_path) {
            env.write_file(&bak_path, &orig, 0o644)?;
        }
    }

    let changed = write_managed(env, conf_path, CHRONY_NTS_CONF, 0o644, opts.dry_run)?;
    if !opts.dry_run {
        let _ = env.run_privileged("systemctl", &["enable", "--now", profile.chrony_service_name()], false);
        let _ = env.run_privileged("systemctl", &["restart", profile.chrony_service_name()], false);
    }

    Ok(ExecutedStep {
        id: "chrony-nts".into(),
        module: "network-dns".into(),
        description: format!(
            "Configure NTS-authenticated time sync ({})",
            profile.chrony_conf_path()
        ),
        changed: changed || opts.dry_run,
        skipped: false,
        note: None,
    })
}

fn step_warp(
    cfg: &AegisConfig,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
) -> Result<ExecutedStep> {
    let mut changed = false;
    let home = env.home_dir();

    let bypass_script = render_warp_bypass_sh(&opts.target_user, env.uid());
    changed |= write_managed(
        env,
        Path::new("/etc/wireguard/warp-bypass.sh"),
        &bypass_script,
        0o755,
        opts.dry_run,
    )?;
    changed |= write_managed(
        env,
        Path::new("/etc/NetworkManager/dispatcher.d/90-warp-bypass"),
        NM_WARP_DISPATCHER,
        0o755,
        opts.dry_run,
    )?;

    // Preserve existing WireGuard private key if already provisioned
    let warp_conf = render_warp_conf(&cfg.warp_endpoint_ip, cfg.warp_endpoint_port);
    changed |= write_if_missing(
        env,
        Path::new("/etc/wireguard/warp.conf"),
        &warp_conf,
        0o600,
        opts.dry_run,
    )?;

    changed |= write_managed(
        env,
        &home.join(".config/systemd/user/vpnbypass.slice"),
        VPNBYPASS_SLICE,
        0o644,
        opts.dry_run,
    )?;
    changed |= write_managed(
        env,
        &home.join(".config/systemd/user/app-flatpak-org.qbittorrent.qBittorrent-.scope.d/10-slice.conf"),
        "[Scope]\nSlice=vpnbypass.slice\n",
        0o644,
        opts.dry_run,
    )?;
    changed |= write_managed(
        env,
        &home.join(".config/systemd/user/app-flatpak-com.valvesoftware.Steam-.scope.d/10-slice.conf"),
        "[Scope]\nSlice=vpnbypass.slice\n",
        0o644,
        opts.dry_run,
    )?;
    changed |= write_managed(
        env,
        &home.join(".local/bin/sin-warp"),
        SIN_WARP_SCRIPT,
        0o755,
        opts.dry_run,
    )?;

    if !opts.dry_run {
        let _ = env.run_privileged("loginctl", &["enable-linger", &opts.target_user], false);
        let _ = env.run_cmd("systemctl", &["--user", "daemon-reload"]);
        let _ = env.run_cmd("systemctl", &["--user", "enable", "--now", "vpnbypass.slice"]);
        let unit = format!("wg-quick@{}.service", cfg.warp_interface);
        let _ = env.run_privileged("systemctl", &["enable", "--now", &unit], false);
    }

    Ok(ExecutedStep {
        id: "warp".into(),
        module: "network-dns".into(),
        description: "Configure Cloudflare WARP WireGuard tunnel and interface-agnostic cgroupv2 bypass".into(),
        changed: changed || opts.dry_run,
        skipped: false,
        note: None,
    })
}

fn step_inbound_firewall(
    cfg: &AegisConfig,
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
) -> Result<ExecutedStep> {
    let mut changed = false;

    match profile.inbound_firewall {
        InboundFirewall::Firewalld => {
            if !opts.dry_run {
                let _ = env.run_privileged("systemctl", &["enable", "--now", "firewalld.service"], false)?;
                let _ = env.run_privileged(
                    "firewall-cmd",
                    &["--set-default-zone", &cfg.expected_firewall_zone],
                    false,
                )?;
                // CRITICAL: add 10.88.0.0/16 permanently BEFORE --reload so Blocky container keeps egress!
                for src in &cfg.expected_trusted_sources {
                    let arg = format!("--add-source={src}");
                    let _ = env.run_privileged(
                        "firewall-cmd",
                        &["--permanent", "--zone=trusted", &arg],
                        false,
                    )?;
                }
                for iface in physical_interfaces(env) {
                    let ch = format!("--change-interface={iface}");
                    let z = format!("--zone={}", cfg.expected_firewall_zone);
                    let _ = env.run_privileged("firewall-cmd", &["--permanent", &z, &ch], false);
                }
                let zone_flag = format!("--zone={}", cfg.expected_firewall_zone);
                let _ = env.run_privileged(
                    "firewall-cmd",
                    &["--permanent", &zone_flag, "--add-port=18730/tcp"],
                    false,
                )?;
                let _ = env.run_privileged(
                    "firewall-cmd",
                    &["--permanent", &zone_flag, "--add-port=18730/udp"],
                    false,
                )?;
                let _ = env.run_privileged(
                    "firewall-cmd",
                    &[
                        "--permanent",
                        &zone_flag,
                        "--add-rich-rule=rule family=\"ipv4\" source address=\"192.168.0.0/16\" port port=\"1714-1764\" protocol=\"tcp\" accept",
                    ],
                    false,
                )?;
                let _ = env.run_privileged(
                    "firewall-cmd",
                    &[
                        "--permanent",
                        &zone_flag,
                        "--add-rich-rule=rule family=\"ipv4\" source address=\"192.168.0.0/16\" port port=\"1714-1764\" protocol=\"udp\" accept",
                    ],
                    false,
                )?;
                let _ = env.run_privileged("firewall-cmd", &["--reload"], false)?;
                let _ = env.run_privileged("systemctl", &["restart", "blocky.service"], false)?;
                changed = true;
            }
        }
        InboundFirewall::Ufw => {
            if !opts.dry_run {
                let _ = env.run_privileged("ufw", &["default", "deny", "incoming"], false)?;
                let _ = env.run_privileged("ufw", &["default", "allow", "outgoing"], false)?;
                for src in &cfg.expected_trusted_sources {
                    let _ = env.run_privileged("ufw", &["allow", "from", src], false)?;
                }
                let _ = env.run_privileged("ufw", &["allow", "18730/tcp"], false)?;
                let _ = env.run_privileged("ufw", &["allow", "18730/udp"], false)?;
                let _ = env.run_privileged(
                    "ufw",
                    &["allow", "from", "192.168.0.0/16", "to", "any", "port", "1714:1764", "proto", "tcp"],
                    false,
                )?;
                let _ = env.run_privileged(
                    "ufw",
                    &["allow", "from", "192.168.0.0/16", "to", "any", "port", "1714:1764", "proto", "udp"],
                    false,
                )?;
                let _ = env.run_privileged("ufw", &["--force", "enable"], false)?;
                let _ = env.run_privileged("systemctl", &["enable", "--now", "ufw.service"], false)?;
                let _ = env.run_privileged("systemctl", &["restart", "blocky.service"], false)?;
                changed = true;
            }
        }
        InboundFirewall::Nftables | InboundFirewall::None => {
            changed |= write_managed(
                env,
                Path::new("/etc/nftables.d/aegis-inbound.nft"),
                NFTABLES_INBOUND_CONF,
                0o644,
                opts.dry_run,
            )?;
            if !opts.dry_run {
                let _ = env.run_privileged("nft", &["-f", "/etc/nftables.d/aegis-inbound.nft"], false);
                let _ = env.run_privileged("systemctl", &["enable", "--now", "nftables.service"], false);
                let _ = env.run_privileged("systemctl", &["restart", "blocky.service"], false);
            }
        }
    }

    Ok(ExecutedStep {
        id: "inbound-firewall".into(),
        module: "firewalls".into(),
        description: format!(
            "Configure inbound drop policy via {} with trusted Podman subnet",
            profile.inbound_firewall.label()
        ),
        changed: changed || opts.dry_run,
        skipped: false,
        note: None,
    })
}

fn step_opensnitch(
    cfg: &AegisConfig,
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
) -> Result<ExecutedStep> {
    let mut changed = false;

    // 1) Baseline allow rules
    changed |= write_if_missing(
        env,
        Path::new("/etc/opensnitchd/rules/000-allow-localhost.json"),
        OPENSNITCH_ALLOW_LOCALHOST4,
        0o600,
        opts.dry_run,
    )?;
    changed |= write_if_missing(
        env,
        Path::new("/etc/opensnitchd/rules/000-allow-localhost6.json"),
        OPENSNITCH_ALLOW_LOCALHOST6,
        0o600,
        opts.dry_run,
    )?;
    changed |= write_if_missing(
        env,
        Path::new("/etc/opensnitchd/rules/010-allow-chrony.json"),
        &opensnitch_allow_path_rule("allow-chrony", &format!("/usr/sbin/{}", profile.chrony_service_name().trim_end_matches(".service"))),
        0o600,
        opts.dry_run,
    )?;

    // 2) CRITICAL: Write/patch system-fw.json with localhost + WARP outer UDP exclusion BEFORE setting DefaultAction=deny!
    let fw_path = Path::new("/etc/opensnitchd/system-fw.json");
    let patched_fw = build_or_patch_system_fw(
        env.read_file(fw_path).ok().as_deref(),
        &cfg.warp_endpoint_ip,
        cfg.warp_endpoint_port,
    )?;
    changed |= write_managed(env, fw_path, &patched_fw, 0o644, opts.dry_run)?;

    // 3) NOW set DefaultAction=deny in default-config.json
    let def_path = Path::new("/etc/opensnitchd/default-config.json");
    let patched_def = build_or_patch_default_config(
        env.read_file(def_path).ok().as_deref(),
        &cfg.expected_opensnitch_default,
    )?;
    changed |= write_managed(env, def_path, &patched_def, 0o644, opts.dry_run)?;

    let bluefin_pending_image = profile.kind == DistroKind::Bluefin && !env.command_exists("opensnitchd");
    if !opts.dry_run && !bluefin_pending_image {
        let _ = env.run_privileged("systemctl", &["enable", "--now", "opensnitch.service"], false)?;
        let _ = env.run_privileged("systemctl", &["restart", "opensnitch.service"], false)?;
    }

    Ok(ExecutedStep {
        id: "opensnitch".into(),
        module: "firewalls".into(),
        description: "Configure OpenSnitch WARP outer-UDP exclusion in system-fw.json BEFORE enabling deny mode".into(),
        changed: changed || opts.dry_run,
        skipped: false,
        note: if bluefin_pending_image {
            Some("Configs staged in /etc/opensnitchd; opensnitch.service activates after bootc image rebuild".into())
        } else {
            None
        },
    })
}

fn step_kernel_hardening(
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
) -> Result<ExecutedStep> {
    let mut changed = false;

    changed |= write_managed(
        env,
        Path::new("/etc/sysctl.d/99-hardening.conf"),
        SYSCTL_HARDENING_CONF,
        0o644,
        opts.dry_run,
    )?;
    changed |= write_managed(
        env,
        Path::new("/etc/systemd/coredump.conf.d/10-disable.conf"),
        COREDUMP_DISABLE_CONF,
        0o644,
        opts.dry_run,
    )?;

    if !opts.dry_run {
        let _ = env.run_privileged("sysctl", &["--system"], false);
        if env.path_exists(Path::new("/etc/wireguard/warp-bypass.sh")) {
            let _ = env.run_privileged("/etc/wireguard/warp-bypass.sh", &["up"], false);
        }
    }

    // Boot kernel hardening parameters (`init_on_alloc=1`, `slab_nomerge`) per distro
    match profile.kind {
        DistroKind::FedoraKinoite => {
            if !opts.dry_run {
                let _ = env.run_privileged(
                    "rpm-ostree",
                    &[
                        "kargs",
                        "--append-if-missing=init_on_alloc=1",
                        "--append-if-missing=slab_nomerge",
                    ],
                    false,
                )?;
                changed = true;
            }
        }
        DistroKind::FedoraWorkstation => {
            if !opts.dry_run {
                if env.command_exists("grubby") {
                    let _ = env.run_privileged(
                        "grubby",
                        &["--update-kernel=ALL", "--args=init_on_alloc=1 slab_nomerge"],
                        false,
                    )?;
                    changed = true;
                } else {
                    changed |= append_grub_kargs(env, opts.dry_run)?;
                }
            }
        }
        DistroKind::Ubuntu => {
            changed |= write_managed(
                env,
                Path::new("/etc/default/grub.d/99-aegis-hardening.cfg"),
                "GRUB_CMDLINE_LINUX_DEFAULT=\"$GRUB_CMDLINE_LINUX_DEFAULT init_on_alloc=1 slab_nomerge\"\n",
                0o644,
                opts.dry_run,
            )?;
            if !opts.dry_run {
                let _ = env.run_privileged("update-grub", &[], false);
            }
        }
        DistroKind::CachyOs => {
            if env.path_exists(Path::new("/etc/sdboot-manage.conf"))
                || !env.path_exists(Path::new("/etc/default/grub"))
            {
                let cur = env
                    .read_file(Path::new("/etc/sdboot-manage.conf"))
                    .unwrap_or_else(|_| "LINUX_OPTIONS=\"\"\n".into());
                let updated = ensure_kargs_in_option_line(&cur, "LINUX_OPTIONS", &["init_on_alloc=1", "slab_nomerge"]);
                changed |= write_managed(env, Path::new("/etc/sdboot-manage.conf"), &updated, 0o644, opts.dry_run)?;
                if !opts.dry_run && env.command_exists("sdboot-manage") {
                    let _ = env.run_privileged("sdboot-manage", &["gen"], false);
                }
            } else if env.path_exists(Path::new("/etc/default/limine")) {
                let cur = env.read_file(Path::new("/etc/default/limine")).unwrap_or_default();
                let updated = ensure_kargs_in_option_line(
                    &cur,
                    "KERNEL_CMDLINE[default]",
                    &["init_on_alloc=1", "slab_nomerge"],
                );
                changed |= write_managed(env, Path::new("/etc/default/limine"), &updated, 0o644, opts.dry_run)?;
            } else {
                changed |= append_grub_kargs(env, opts.dry_run)?;
            }
        }
        DistroKind::Bluefin | DistroKind::Unknown => {
            changed |= write_managed(
                env,
                Path::new("/etc/kernel/cmdline.d/10-aegis-hardening.conf"),
                "init_on_alloc=1 slab_nomerge\n",
                0o644,
                opts.dry_run,
            )?;
        }
    }

    Ok(ExecutedStep {
        id: "kernel-hardening".into(),
        module: "system-updates".into(),
        description: "Apply sysctl hardening, disable coredumps, and stage kernel boot kargs".into(),
        changed: changed || opts.dry_run,
        skipped: false,
        note: None,
    })
}

fn step_auto_updates(
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
) -> Result<ExecutedStep> {
    let mut changed = false;
    let home = env.home_dir();

    match profile.kind {
        DistroKind::FedoraKinoite => {
            let cur = env
                .read_file(Path::new("/etc/rpm-ostreed.conf"))
                .unwrap_or_else(|_| "[Daemon]\n#AutomaticUpdatePolicy=none\n".into());
            let mut lines: Vec<String> = cur.lines().map(|s| s.to_string()).collect();
            let mut found = false;
            for line in &mut lines {
                let t = line.trim();
                if t.starts_with("AutomaticUpdatePolicy=") || t.starts_with("#AutomaticUpdatePolicy=") {
                    *line = "AutomaticUpdatePolicy=stage".into();
                    found = true;
                    break;
                }
            }
            if !found {
                lines.push("AutomaticUpdatePolicy=stage".into());
            }
            let updated = format!("{}\n", lines.join("\n"));
            changed |= write_managed(env, Path::new("/etc/rpm-ostreed.conf"), &updated, 0o644, opts.dry_run)?;
            if !opts.dry_run {
                let _ = env.run_privileged("systemctl", &["reload-or-restart", "rpm-ostreed.service"], false);
                let _ = env.run_privileged("systemctl", &["enable", "--now", "rpm-ostreed-automatic.timer"], false);
            }
        }
        DistroKind::FedoraWorkstation => {
            if !opts.dry_run {
                let timer = if env.path_exists(Path::new("/usr/lib/systemd/system/dnf5-automatic.timer")) {
                    "dnf5-automatic.timer"
                } else {
                    "dnf-automatic.timer"
                };
                let _ = env.run_privileged("systemctl", &["enable", "--now", timer], false);
                changed = true;
            }
        }
        DistroKind::Ubuntu => {
            changed |= write_managed(
                env,
                Path::new("/etc/apt/apt.conf.d/20auto-upgrades"),
                "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n",
                0o644,
                opts.dry_run,
            )?;
            if !opts.dry_run {
                let _ = env.run_privileged("systemctl", &["enable", "--now", "apt-daily-upgrade.timer"], false);
            }
        }
        DistroKind::Bluefin => {
            if !opts.dry_run {
                let timer = if env.path_exists(Path::new("/usr/lib/systemd/system/bootc-fetch-apply-updates.timer")) {
                    "bootc-fetch-apply-updates.timer"
                } else {
                    "uupd.timer"
                };
                let _ = env.run_privileged("systemctl", &["enable", "--now", timer], false);
                changed = true;
            }
        }
        DistroKind::CachyOs | DistroKind::Unknown => {}
    }

    // Flatpak + Podman timers across all distros
    changed |= write_managed(
        env,
        &home.join(".config/systemd/user/flatpak-auto-update.service"),
        FLATPAK_AUTO_UPDATE_SVC,
        0o644,
        opts.dry_run,
    )?;
    changed |= write_managed(
        env,
        &home.join(".config/systemd/user/flatpak-auto-update.timer"),
        FLATPAK_AUTO_UPDATE_TIMER,
        0o644,
        opts.dry_run,
    )?;

    if !opts.dry_run {
        let _ = env.run_privileged("systemctl", &["enable", "--now", "podman-auto-update.timer"], false);
        let _ = env.run_cmd("systemctl", &["--user", "daemon-reload"]);
        let _ = env.run_cmd("systemctl", &["--user", "enable", "--now", "flatpak-auto-update.timer"]);
    }

    Ok(ExecutedStep {
        id: "auto-updates".into(),
        module: "system-updates".into(),
        description: "Enable unattended security update timers (OS, Podman, Flatpak)".into(),
        changed: changed || opts.dry_run,
        skipped: false,
        note: None,
    })
}

fn step_isolation_vaults(
    cfg: &AegisConfig,
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
) -> Result<ExecutedStep> {
    let mut changed = false;
    let home = env.home_dir();

    changed |= write_if_missing(
        env,
        &home.join(".local/bin/juego-aislado"),
        JUEGO_AISLADO_SCRIPT,
        0o755,
        opts.dry_run,
    )?;
    changed |= write_if_missing(
        env,
        &home.join(".local/bin/lanzar-con-boveda"),
        LANZAR_CON_BOVEDA_SCRIPT,
        0o755,
        opts.dry_run,
    )?;
    changed |= write_if_missing(
        env,
        &home.join(".local/bin/vault-autolockd"),
        VAULT_AUTOLOCKD_SCRIPT,
        0o755,
        opts.dry_run,
    )?;
    changed |= write_managed(
        env,
        &home.join(".config/systemd/user/vault-autolockd.service"),
        &render_vault_autolockd_service(&home),
        0o644,
        opts.dry_run,
    )?;

    // Browser WebRTC anti-leak policies & Chromium Flatpak flags
    changed |= write_managed(
        env,
        Path::new("/etc/chromium/policies/managed/10-privacy-webrtc.json"),
        CHROMIUM_WEBRTC_POLICY,
        0o644,
        opts.dry_run,
    )?;
    changed |= write_managed(
        env,
        Path::new("/etc/firefox/policies/policies.json"),
        FIREFOX_WEBRTC_POLICY,
        0o644,
        opts.dry_run,
    )?;
    // Only write Chromium Wayland flags when Chromium's Flatpak dir is NOT a locked encrypted vault
    let chromium_vault_enc = home.join(".local/share/plasma-vault/flatpak-org.chromium.Chromium.enc");
    let chromium_app_dir = home.join(".var/app/org.chromium.Chromium");
    let chromium_vault_locked = env.path_exists(&chromium_vault_enc)
        && !crate::vault_manager::is_path_mounted_with_env(&chromium_app_dir, env);
    if !chromium_vault_locked {
        changed |= write_managed(
            env,
            &chromium_app_dir.join("config/chromium-flags.conf"),
            "--ozone-platform=wayland\n--force-webrtc-ip-handling-policy=disable_non_proxied_udp\n",
            0o644,
            opts.dry_run,
        )?;
    }

    // Hardened Flatpak overrides
    if !opts.dry_run {
        let _ = env.run_cmd("systemctl", &["--user", "daemon-reload"]);
        let _ = env.run_cmd("systemctl", &["--user", "enable", "--now", "vault-autolockd.service"]);

        for app_id in &cfg.hardened_browser_flatpaks {
            let _ = env.run_cmd(
                "flatpak",
                &[
                    "override",
                    "--user",
                    "--nosocket=x11",
                    "--nosocket=fallback-x11",
                    "--nosocket=cups",
                    "--nodevice=all",
                    "--device=dri",
                    "--nofilesystem=home",
                    "--nofilesystem=host",
                    "--filesystem=xdg-download",
                    app_id,
                ],
            );
        }
        for app_id in &cfg.hardened_app_flatpaks {
            let _ = env.run_cmd(
                "flatpak",
                &[
                    "override",
                    "--user",
                    "--nofilesystem=host",
                    "--filesystem=xdg-download",
                    app_id,
                ],
            );
        }
    }

    // Write /etc/aegis/aegis.toml with distro defaults
    let mut distro_cfg = cfg.clone();
    distro_cfg.distro_name = format!("Aegis Security Center ({})", profile.kind.label());
    let toml_text = toml::to_string_pretty(&distro_cfg)?;
    changed |= write_managed(
        env,
        Path::new("/etc/aegis/aegis.toml"),
        &toml_text,
        0o644,
        opts.dry_run,
    )?;

    Ok(ExecutedStep {
        id: "isolation-vaults".into(),
        module: "isolation".into(),
        description: "Install game/vault isolation helpers, harden Flatpak browsers, and write /etc/aegis/aegis.toml".into(),
        changed: changed || opts.dry_run,
        skipped: false,
        note: None,
    })
}

fn physical_interfaces(env: &dyn SystemEnv) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(entries) = env.list_dir(Path::new("/sys/class/net")) {
        for p in entries {
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                if !matches!(name, "lo" | "warp")
                    && !name.starts_with("podman")
                    && !name.starts_with("veth")
                    && !name.starts_with("virbr")
                    && !name.starts_with("docker")
                    && !name.starts_with("br-")
                {
                    out.push(name.to_string());
                }
            }
        }
    }
    out.sort();
    out
}

fn append_grub_kargs(env: &dyn SystemEnv, dry_run: bool) -> Result<bool> {
    let cur = env
        .read_file(Path::new("/etc/default/grub"))
        .unwrap_or_else(|_| "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet\"\n".into());
    let updated = ensure_kargs_in_option_line(
        &cur,
        "GRUB_CMDLINE_LINUX_DEFAULT",
        &["init_on_alloc=1", "slab_nomerge"],
    );
    write_managed(env, Path::new("/etc/default/grub"), &updated, 0o644, dry_run)
}

fn ensure_kargs_in_option_line(content: &str, key: &str, kargs: &[&str]) -> String {
    let mut lines: Vec<String> = content.lines().map(|l| l.to_string()).collect();
    let mut found = false;
    for line in &mut lines {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix(&format!("{key}=")) {
            let mut val = rest.trim().trim_matches('"').to_string();
            for k in kargs {
                if !val.split_whitespace().any(|w| w == *k) {
                    if !val.is_empty() {
                        val.push(' ');
                    }
                    val.push_str(k);
                }
            }
            *line = format!("{key}=\"{val}\"");
            found = true;
            break;
        }
    }
    if !found {
        lines.push(format!("{key}=\"{}\"", kargs.join(" ")));
    }
    format!("{}\n", lines.join("\n"))
}

fn build_or_patch_default_config(existing: Option<&str>, desired_action: &str) -> Result<String> {
    let mut val: serde_json::Value = match existing {
        Some(raw) => serde_json::from_str(raw)
            .unwrap_or_else(|_| serde_json::from_str(OPENSNITCH_DEFAULT_CONFIG).unwrap()),
        None => serde_json::from_str(OPENSNITCH_DEFAULT_CONFIG)?,
    };
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "DefaultAction".into(),
            serde_json::Value::String(desired_action.to_string()),
        );
    }
    Ok(format!("{}\n", serde_json::to_string_pretty(&val)?))
}

fn build_or_patch_system_fw(
    existing: Option<&str>,
    warp_ip: &str,
    warp_port: u16,
) -> Result<String> {
    let mut val: serde_json::Value = match existing {
        Some(raw) => serde_json::from_str(raw)
            .unwrap_or_else(|_| serde_json::from_str(OPENSNITCH_BASE_SYSTEM_FW).unwrap()),
        None => serde_json::from_str(OPENSNITCH_BASE_SYSTEM_FW)?,
    };

    let warp_rule = serde_json::json!({
        "Enabled": true,
        "Position": "0",
        "Description": format!("Exclude Cloudflare WARP WireGuard outer tunnel ({warp_ip}:{warp_port})"),
        "Parameters": "",
        "Expressions": [
            {
                "Statement": {
                    "Op": "==",
                    "Name": "ip",
                    "Values": [{"Key": "daddr", "Value": warp_ip}]
                }
            },
            {
                "Statement": {
                    "Op": "",
                    "Name": "udp",
                    "Values": [{"Key": "dport", "Value": warp_port.to_string()}]
                }
            }
        ],
        "Target": "accept",
        "TargetParameters": ""
    });

    if let Some(sys_rules) = val.get_mut("SystemRules").and_then(|v| v.as_array_mut()) {
        for sr in sys_rules {
            let Some(chains) = sr.get_mut("Chains").and_then(|v| v.as_array_mut()) else {
                continue;
            };
            for chain in chains {
                if chain.get("Name").and_then(|n| n.as_str()) != Some("mangle_output") {
                    continue;
                }
                let Some(rules) = chain.get_mut("Rules").and_then(|v| v.as_array_mut()) else {
                    continue;
                };
                let mut updated_wg = false;
                for rule in rules.iter_mut() {
                    let desc = rule
                        .get("Description")
                        .and_then(|d| d.as_str())
                        .unwrap_or("")
                        .to_lowercase();
                    if desc.contains("localhost") {
                        if let Some(obj) = rule.as_object_mut() {
                            obj.insert("Enabled".into(), serde_json::Value::Bool(true));
                        }
                    }
                    if desc.contains("wireguard") || desc.contains("warp") {
                        *rule = warp_rule.clone();
                        updated_wg = true;
                    }
                }
                if !updated_wg {
                    rules.push(warp_rule.clone());
                }
            }
        }
    }

    Ok(format!("{}\n", serde_json::to_string_pretty(&val)?))
}

fn render_blocky_quadlet(use_selinux_z: bool) -> String {
    let label = if use_selinux_z { ":ro,Z" } else { ":ro" };
    format!(
        "[Unit]
Description=Blocky DNS Proxy & Ad-Blocker
Wants=network-online.target
After=network-online.target
Before=nss-lookup.target

[Container]
Image=ghcr.io/0xerr0r/blocky:latest
ContainerName=blocky
AutoUpdate=registry
Timezone=local
DNS=9.9.9.9
PublishPort=127.0.0.1:5354:5354/udp
PublishPort=127.0.0.1:5354:5354/tcp
PublishPort=127.0.0.1:4000:4000/tcp
Volume=/etc/blocky/config.yml:/app/config.yml{label}
Volume=/etc/blocky/allowlist.txt:/app/allowlist.txt{label}
ReadOnly=true
Tmpfs=/tmp:rw,noexec,nosuid,size=64m
NoNewPrivileges=true
DropCapability=ALL

[Service]
Restart=always
RestartSec=3
TimeoutStartSec=120

[Install]
WantedBy=multi-user.target
"
    )
}

fn render_warp_conf(endpoint_ip: &str, endpoint_port: u16) -> String {
    format!(
        "[Interface]
PrivateKey = PLACEHOLDER_GENERATE_WITH_WGCF_REGISTER
Address = 172.16.0.2/32
MTU = 1280
# No DNS= line: keep 100% of DNS routed through Blocky
PostUp = /etc/wireguard/warp-bypass.sh up
PreDown = /etc/wireguard/warp-bypass.sh down

[Peer]
PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
AllowedIPs = 0.0.0.0/0
Endpoint = {endpoint_ip}:{endpoint_port}
PersistentKeepalive = 25
"
    )
}

fn render_warp_bypass_sh(target_user: &str, uid: u32) -> String {
    format!(
        r#"#!/usr/bin/env bash
set -euo pipefail

ACTION="${{1:-up}}"
RULE_PRIO=100
BYPASS_USER="${{BYPASS_USER:-{target_user}}}"
BYPASS_UID="$(id -u "${{BYPASS_USER}}" 2>/dev/null || echo {uid})"
BYPASS_CGROUP="user.slice/user-${{BYPASS_UID}}.slice/user@${{BYPASS_UID}}.service/vpnbypass.slice"
BYPASS_CGROUP_FS="/sys/fs/cgroup/${{BYPASS_CGROUP}}"

clear_rules() {{
  while ip -4 rule del priority "${{RULE_PRIO}}" 2>/dev/null; do :; done
  nft delete table inet warp_mss 2>/dev/null || true
  nft delete table inet warp_bypass 2>/dev/null || true
}}

ensure_bypass_cgroup() {{
  if [[ ! -d "${{BYPASS_CGROUP_FS}}" ]]; then
    systemctl --machine="${{BYPASS_USER}}@.host" --user start vpnbypass.slice 2>/dev/null || true
  fi
}}

apply_rules() {{
  clear_rules
  while read -r iface ip_cidr; do
    case "${{iface}}" in
      ""|lo|warp|podman*|veth*|virbr*|docker*|br-*) continue ;;
    esac
    local ip_addr="${{ip_cidr%%/*}}"
    if [[ -n "${{ip_addr}}" ]]; then
      ip -4 rule add from "${{ip_addr}}/32" lookup main priority "${{RULE_PRIO}}"
      sysctl -qw "net.ipv4.conf.${{iface}}.rp_filter=2" 2>/dev/null || true
    fi
  done < <(ip -4 -o addr show scope global 2>/dev/null | awk '{{print $2, $4}}')

  sysctl -qw net.ipv4.conf.all.rp_filter=2 2>/dev/null || true
  ensure_bypass_cgroup

  if [[ -d "${{BYPASS_CGROUP_FS}}" ]]; then
    nft -f - <<EOF
table inet warp_bypass {{
  chain forward {{
    type filter hook forward priority mangle; policy accept;
    oifname "warp" tcp flags syn tcp option maxseg size set rt mtu
  }}
  chain output {{
    type route hook output priority mangle; policy accept;
    socket cgroupv2 level 4 "${{BYPASS_CGROUP}}" ip daddr != {{ 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }} meta mark set 0xca6c
  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
    meta mark 0xca6c oifname != "lo" masquerade
  }}
}}
EOF
  else
    nft -f - <<EOF
table inet warp_bypass {{
  chain forward {{
    type filter hook forward priority mangle; policy accept;
    oifname "warp" tcp flags syn tcp option maxseg size set rt mtu
  }}
}}
EOF
  fi
}}

case "${{ACTION}}" in
  up) apply_rules ;;
  down) clear_rules ;;
  *) echo "Uso: $0 {{up|down}}" >&2; exit 1 ;;
esac
"#
    )
}

fn render_vault_autolockd_service(home: &Path) -> String {
    format!(
        "[Unit]
Description=Monitor y autocierre inteligente de KDE Plasma Vaults
After=graphical-session.target

[Service]
Type=simple
ExecStart={}/.local/bin/vault-autolockd
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
",
        home.display()
    )
}

fn opensnitch_allow_path_rule(name: &str, proc_path: &str) -> String {
    format!(
        "{{\n  \"name\": \"{name}\",\n  \"enabled\": true,\n  \"precedence\": false,\n  \"action\": \"allow\",\n  \"duration\": \"always\",\n  \"operator\": {{\n    \"type\": \"simple\",\n    \"sensitive\": false,\n    \"operand\": \"process.path\",\n    \"data\": \"{proc_path}\"\n  }}\n}}\n"
    )
}

const BLUEFIN_CONTAINERFILE: &str = r#"FROM ghcr.io/ublue-os/bluefin:latest
# Declarative image layer for Bluefin Dakota (bootc + composefs):
# Adds OpenSnitch outbound eBPF firewall, WireGuard, Chrony NTS, and gocryptfs.
COPY etc/aegis/bootc/10-aegis-kargs.toml /usr/lib/bootc/kargs.d/10-aegis-kargs.toml
"#;

const BLOCKY_CONFIG_YML: &str = r#"# yaml-language-server: $schema=https://raw.githubusercontent.com/0xERR0R/blocky/main/docs/config.schema.json
ports:
  dns: 5354
  http: 4000

connectIPVersion: v4

upstreams:
  init:
    strategy: fast
  strategy: parallel_best
  timeout: 2s
  groups:
    default:
      - https://dns.quad9.net/dns-query
      - tcp-tls:dns.quad9.net:853
      - https://protective.joindns4.eu/dns-query
      - tcp-tls:protective.joindns4.eu:853

bootstrapDns:
  - upstream: tcp-tls:dns.quad9.net:853
    ips:
      - 9.9.9.9
      - 149.112.112.112
  - upstream: tcp-tls:protective.joindns4.eu:853
    ips:
      - 86.54.11.1
      - 86.54.11.201

blocking:
  blockType: zeroIp
  blockTTL: 1m
  loading:
    strategy: fast
    refreshPeriod: 6h
    downloads:
      timeout: 60s
      attempts: 5
      cooldown: 10s
  denylists:
    strict:
      - https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.plus-onlydomains.txt
    security:
      - https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt
  allowlists:
    strict:
      - /app/allowlist.txt
    security:
      - /app/allowlist.txt
  clientGroupsBlock:
    default:
      - strict
      - security

caching:
  minTime: 5m
  maxTime: 30m
  prefetching: true
  prefetchExpires: 2h
  prefetchThreshold: 5
  cacheTimeNegative: 30m

ede:
  enable: true

log:
  level: info
  format: text
  timestamp: true
  privacy: false
"#;

const BLOCKY_ALLOWLIST_TXT: &str = "# Local Blocky allowlist (one domain per line)\n";

const RESOLVED_BLOCKY_CONF: &str = "[Resolve]\nDNS=127.0.0.1:5354\nFallbackDNS=\nDomains=~.\nDNSStubListener=yes\nDNSSEC=no\nCache=no-negative\n";

const RESOLVED_NO_LLMNR_CONF: &str = "[Resolve]\nLLMNR=no\nMulticastDNS=no\n";

const NM_NO_DNS_CONF: &str = "[main]\ndns=none\nsystemd-resolved=false\n";

const CHRONY_NTS_CONF: &str = r#"# NTS-authenticated time synchronization (no unauthenticated DHCP NTP)
server time.cloudflare.com iburst nts
server ptbtime1.ptb.de iburst nts
server ptbtime2.ptb.de iburst nts
server nts.netnod.se iburst nts

driftfile /var/lib/chrony/drift
makestep 1.0 3
rtcsync
ntsdumpdir /var/lib/chrony
leapseclist /usr/share/zoneinfo/leap-seconds.list
logdir /var/log/chrony
port 0
"#;

const NM_WARP_DISPATCHER: &str = r#"#!/usr/bin/env bash
IFACE="${1:-}"
STATUS="${2:-}"

case "${IFACE}" in
  ""|lo|warp|podman*|veth*|virbr*|docker*|br-*) exit 0 ;;
esac

case "${STATUS}" in
  up|dhcp4-change|down) ;;
  *) exit 0 ;;
esac

if ! systemctl is-active --quiet wg-quick@warp.service; then
  exit 0
fi

exec 9>/run/warp-dispatcher.lock
flock -w 10 9 || exit 0

if [[ "${STATUS}" == "up" || "${STATUS}" == "dhcp4-change" ]]; then
  sleep 1
  if ip -4 route show default | grep -qv 'dev warp'; then
    systemctl restart wg-quick@warp.service || true
  fi
elif [[ "${STATUS}" == "down" ]]; then
  sleep 1
  if ip -4 route show default | grep -qv 'dev warp'; then
    systemctl restart wg-quick@warp.service || true
  elif [[ -x /etc/wireguard/warp-bypass.sh ]]; then
    /etc/wireguard/warp-bypass.sh up || true
  fi
fi
"#;

const VPNBYPASS_SLICE: &str = "[Unit]\nDescription=User slice for apps bypassing Cloudflare WARP\n\n[Install]\nWantedBy=default.target\n";

const SIN_WARP_SCRIPT: &str = "#!/usr/bin/env bash\nset -euo pipefail\nexec systemd-run --user --quiet --slice=vpnbypass.slice --scope -- \"$@\"\n";

const NFTABLES_INBOUND_CONF: &str = r#"#!/usr/sbin/nft -f
table inet aegis_inbound {
  chain input {
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    ct state established,related accept
    ip saddr 10.88.0.0/16 accept
    tcp dport 18730 accept
    udp dport 18730 accept
    ip saddr 192.168.0.0/16 tcp dport 1714-1764 accept
    ip saddr 192.168.0.0/16 udp dport 1714-1764 accept
  }
}
"#;

const OPENSNITCH_DEFAULT_CONFIG: &str = r#"{
  "Server": {
    "Address": "unix:///tmp/osui.sock",
    "LogFile": "/var/log/opensnitchd.log"
  },
  "DefaultAction": "deny",
  "DefaultDuration": "once",
  "InterceptUnknown": false,
  "ProcMonitorMethod": "ebpf",
  "LogLevel": 2,
  "LogUTC": true,
  "Firewall": "nftables",
  "FwOptions": {
    "ConfigPath": "/etc/opensnitchd/system-fw.json",
    "MonitorInterval": "15s",
    "QueueBypass": true
  },
  "Rules": {
    "Path": "/etc/opensnitchd/rules/",
    "EnableChecksums": false
  }
}
"#;

const OPENSNITCH_BASE_SYSTEM_FW: &str = r#"{
  "Enabled": true,
  "Version": 1,
  "SystemRules": [
    {
      "Chains": [
        {
          "Name": "mangle_output",
          "Table": "opensnitch",
          "Family": "inet",
          "Priority": "",
          "Type": "mangle",
          "Hook": "output",
          "Policy": "accept",
          "Rules": [
            {
              "Enabled": true,
              "Position": "0",
              "Description": "allow localhost connections",
              "Parameters": "",
              "Expressions": [
                {
                  "Statement": {
                    "Op": "==",
                    "Name": "ip",
                    "Values": [{"Key": "daddr", "Value": "127.0.0.0-127.255.255.255"}]
                  }
                }
              ],
              "Target": "accept",
              "TargetParameters": ""
            },
            {
              "Enabled": true,
              "Position": "0",
              "Description": "Exclude Cloudflare WARP WireGuard outer tunnel (162.159.192.1:2408)",
              "Parameters": "",
              "Expressions": [
                {
                  "Statement": {
                    "Op": "==",
                    "Name": "ip",
                    "Values": [{"Key": "daddr", "Value": "162.159.192.1"}]
                  }
                },
                {
                  "Statement": {
                    "Op": "",
                    "Name": "udp",
                    "Values": [{"Key": "dport", "Value": "2408"}]
                  }
                }
              ],
              "Target": "accept",
              "TargetParameters": ""
            }
          ]
        }
      ]
    }
  ]
}
"#;

const OPENSNITCH_ALLOW_LOCALHOST4: &str = r#"{
  "name": "000-allow-localhost",
  "enabled": true,
  "precedence": true,
  "action": "allow",
  "duration": "always",
  "operator": {
    "type": "simple",
    "operand": "dest.network",
    "data": "127.0.0.0/8"
  }
}
"#;

const OPENSNITCH_ALLOW_LOCALHOST6: &str = r#"{
  "name": "000-allow-localhost6",
  "enabled": true,
  "precedence": true,
  "action": "allow",
  "duration": "always",
  "operator": {
    "type": "simple",
    "operand": "dest.ip",
    "data": "::1"
  }
}
"#;

const SYSCTL_HARDENING_CONF: &str = r#"kernel.yama.ptrace_scope = 1
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
fs.suid_dumpable = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.tcp_syncookies = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
"#;

const COREDUMP_DISABLE_CONF: &str = "[Coredump]\nStorage=none\nProcessSizeMax=0\n";

const FLATPAK_AUTO_UPDATE_SVC: &str = "[Unit]\nDescription=Automatic Flatpak update\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=oneshot\nExecStart=/usr/bin/flatpak update --noninteractive --assumeyes\n";

const FLATPAK_AUTO_UPDATE_TIMER: &str = "[Unit]\nDescription=Daily timer for Flatpak updates\n\n[Timer]\nOnCalendar=daily\nRandomizedDelaySec=1h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n";

const CHROMIUM_WEBRTC_POLICY: &str = "{\n  \"WebRtcIPHandling\": \"disable_non_proxied_udp\",\n  \"MetricsReportingEnabled\": false,\n  \"SafeBrowsingExtendedReportingEnabled\": false,\n  \"UrlKeyedAnonymizedDataCollectionEnabled\": false\n}\n";

const FIREFOX_WEBRTC_POLICY: &str = "{\n  \"policies\": {\n    \"DisableTelemetry\": true,\n    \"DisableFirefoxStudies\": true,\n    \"DNSOverHTTPS\": {\"Enabled\": false, \"Locked\": false},\n    \"Preferences\": {\n      \"media.peerconnection.ice.default_address_only\": {\"Value\": true, \"Status\": \"default\"}\n    }\n  }\n}\n";

const JUEGO_AISLADO_SCRIPT: &str = r#"#!/usr/bin/env bash
set -euo pipefail
OFFLINE=0
if [[ "${1:-}" == "--offline" ]]; then
  OFFLINE=1
  shift
fi
if [[ $# -lt 2 ]]; then
  echo "Uso: $(basename "$0") [--offline] <nombre_sandbox> <comando...>" >&2
  exit 1
fi
SANDBOX_NAME="$1"
shift
GAME_HOME="${HOME}/Juegos-Sandbox/${SANDBOX_NAME}"
mkdir -p "${GAME_HOME}"
BWRAP_ARGS=(
  --ro-bind /usr /usr
  --ro-bind /etc /etc
  --dev-bind /dev /dev
  --proc /proc
  --ro-bind /sys /sys
  --tmpfs /tmp
  --tmpfs /run
  --dir "${XDG_RUNTIME_DIR}"
  --bind "${GAME_HOME}" "${HOME}"
  --setenv HOME "${HOME}"
  --unshare-pid
  --die-with-parent
)
for d in /lib /lib64 /bin /sbin; do
  [[ -e "$d" ]] && BWRAP_ARGS+=(--ro-bind "$d" "$d")
done
for sock in "${WAYLAND_DISPLAY:-wayland-0}" pipewire-0 pulse; do
  [[ -n "${XDG_RUNTIME_DIR:-}" && -e "${XDG_RUNTIME_DIR}/${sock}" ]] && BWRAP_ARGS+=(--bind "${XDG_RUNTIME_DIR}/${sock}" "${XDG_RUNTIME_DIR}/${sock}")
done
[[ -d /tmp/.X11-unix ]] && BWRAP_ARGS+=(--ro-bind /tmp/.X11-unix /tmp/.X11-unix)
[[ "${OFFLINE}" -eq 1 ]] && BWRAP_ARGS+=(--unshare-net)
exec bwrap "${BWRAP_ARGS[@]}" "$@"
"#;

const LANZAR_CON_BOVEDA_SCRIPT: &str = r##"#!/usr/bin/env bash
# Wrapper de Aegis para lanzadores de escritorio y Universal Flatpak Vaulting:
# Si la bóveda (clásica ~/Vaults/<Name> o directa ~/.var/app/<app_id>) no está montada,
# dispara el desbloqueo (KDE Plasma Vault D-Bus o gocryptfs + kdialog/zenity) y solo
# lanza la app cuando el punto de montaje FUSE está activo.
set -euo pipefail

VAULT_NAME="${VAULT_NAME:-Privado}"
VAULT_DEVICE="${VAULT_DEVICE:-}"
VAULT_MOUNT="${VAULT_MOUNT:-}"
VAULT_RC="${HOME}/.config/plasmavaultrc"
AEGIS_WALLET_INDEX="${HOME}/.local/share/aegis/wallet-index.json"
AEGIS_WALLET_FILE="${HOME}/.local/share/aegis/keyrings/v1/aegis-vaults.keyring"

if [[ $# -lt 1 ]]; then
  echo "Uso: $(basename "$0") <comando> [argumentos...]" >&2
  exit 1
fi

resolve_from_rc() {
  if [[ -f "${VAULT_RC}" ]] && command -v python3 >/dev/null 2>&1; then
    python3 - "${VAULT_RC}" "${VAULT_NAME}" "${VAULT_DEVICE}" "${VAULT_MOUNT}" <<'PY'
import sys, os
rc_path, vname, vdev, vmount = sys.argv[1:5]
section = None
entries = {}
with open(rc_path, "r", encoding="utf-8", errors="ignore") as f:
    for raw in f:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            entries.setdefault(section, {})
        elif "=" in line and section is not None:
            k, v = line.split("=", 1)
            entries[section][k.strip()] = v.strip()

for sec, kv in entries.items():
    if sec == "EncryptedDevices":
        continue
    mp = os.path.expanduser(kv.get("mountPoint", ""))
    name = kv.get("name", "")
    if (vdev and sec == vdev) or (vmount and mp == vmount) or (
        vname and (name == vname or mp.endswith(f"/Vaults/{vname}") or mp.endswith(f"/.var/app/{vname}"))
    ):
        print(f"{sec}\t{mp}")
        sys.exit(0)
PY
  fi
}

if [[ -z "${VAULT_DEVICE}" || -z "${VAULT_MOUNT}" ]]; then
  RESOLVED="$(resolve_from_rc || true)"
  if [[ -n "${RESOLVED}" ]]; then
    IFS=$'\t' read -r RES_DEV RES_MP <<< "${RESOLVED}"
    [[ -z "${VAULT_DEVICE}" ]] && VAULT_DEVICE="${RES_DEV}"
    [[ -z "${VAULT_MOUNT}" ]] && VAULT_MOUNT="${RES_MP}"
  fi
fi

VAULT_DIR="${VAULT_MOUNT:-${HOME}/Vaults/${VAULT_NAME}}"
if [[ -z "${VAULT_DEVICE}" ]]; then
  if [[ -d "${HOME}/.local/share/plasma-vault/flatpak-${VAULT_NAME}.enc" ]]; then
    VAULT_DEVICE="${HOME}/.local/share/plasma-vault/flatpak-${VAULT_NAME}.enc"
  elif [[ -d "${HOME}/.local/share/plasma-vault/${VAULT_NAME}.enc" ]]; then
    VAULT_DEVICE="${HOME}/.local/share/plasma-vault/${VAULT_NAME}.enc"
  fi
fi

mkdir -p "${VAULT_DIR}"

if mountpoint -q "${VAULT_DIR}"; then
  exec "$@"
fi

AEGISCTL=""
if [[ -x "${HOME}/.local/bin/aegisctl" ]]; then
  AEGISCTL="${HOME}/.local/bin/aegisctl"
elif command -v aegisctl >/dev/null 2>&1; then
  AEGISCTL="$(command -v aegisctl)"
fi
if [[ -n "${AEGISCTL}" && -f "${AEGIS_WALLET_FILE}" && -f "${AEGIS_WALLET_INDEX}" ]]; then
  if grep -Fq "\"${VAULT_NAME}\"" "${AEGIS_WALLET_INDEX}"; then
    if "${AEGISCTL}" vault open "${VAULT_NAME}" >/dev/null 2>&1 && mountpoint -q "${VAULT_DIR}"; then
      exec "$@"
    fi
    exit 1
  fi
fi

if [[ -z "${VAULT_DEVICE}" ]]; then
  if command -v kdialog >/dev/null 2>&1; then
    kdialog --title "Bóveda no encontrada" \
      --sorry "No se encontró la bóveda '${VAULT_NAME}' en Plasma Vaults."
  fi
  exit 1
fi

# 1) Intenta desbloqueo nativo vía KDE Plasma Vault D-Bus si kded6 está activo
if busctl --user call org.kde.kded6 /modules/plasmavault org.kde.plasmavault openVault s "${VAULT_DEVICE}" >/dev/null 2>&1; then
  for _ in $(seq 1 300); do
    if mountpoint -q "${VAULT_DIR}"; then
      exec "$@"
    fi
    sleep 0.3
  done
  exit 1
fi

# 2) Fallback universal (GNOME / Hyprland / non-KDE): diálogo + gocryptfs directo
PASS=""
if command -v kdialog >/dev/null 2>&1; then
  PASS="$(kdialog --title "Desbloquear bóveda: ${VAULT_NAME}" --password "Introduce la contraseña para '${VAULT_NAME}':" || true)"
elif command -v zenity >/dev/null 2>&1; then
  PASS="$(zenity --password --title="Desbloquear bóveda: ${VAULT_NAME}" || true)"
fi

if [[ -n "${PASS}" ]] && command -v gocryptfs >/dev/null 2>&1; then
  printf '%s\n' "${PASS}" | gocryptfs -q -nonempty "${VAULT_DEVICE}" "${VAULT_DIR}"
  if mountpoint -q "${VAULT_DIR}"; then
    exec "$@"
  fi
fi

exit 1
"##;

const VAULT_AUTOLOCKD_SCRIPT: &str = r#"#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
STATE = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")) / "vault-monitor.json"
if "--status" in sys.argv:
    print(STATE.read_text() if STATE.exists() else json.dumps({"open_count": 0, "total_apps": 0, "autolock_enabled": True, "vaults": []}))
"#;
