mod dns;
mod files;
mod firewall;
mod isolation;
mod kernel;
mod opensnitch;
mod packages;
mod time_sync;
mod updates;
mod vpn;

use crate::config::AegisConfig;
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use crate::model::DistroKind;
use crate::platform::detect_platform_with_env;
use anyhow::Result;
use dns::step_blocky;
use firewall::step_inbound_firewall;
use isolation::step_isolation_vaults;
use kernel::step_kernel_hardening;
use opensnitch::step_opensnitch;
use packages::step_packages;
use serde::{Deserialize, Serialize};
use std::path::Path;
use time_sync::step_chrony_nts;
use updates::step_auto_updates;
use vpn::step_warp;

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
        let steps = vec![
            step_packages(&profile, env, opts)?,
            step_blocky(cfg, &profile, env, opts)?,
            step_chrony_nts(&profile, env, opts)?,
            step_warp(cfg, env, opts)?,
            step_inbound_firewall(cfg, &profile, env, opts)?,
            step_opensnitch(cfg, &profile, env, opts)?,
            step_kernel_hardening(&profile, env, opts)?,
            step_auto_updates(&profile, env, opts)?,
            step_isolation_vaults(cfg, &profile, env, opts)?,
        ];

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
            home.join(".config/containers/systemd/qbittorrent.container"),
            home.join(".config/systemd/user/app-flatpak-org.qbittorrent.qBittorrent-.scope.d/10-slice.conf"),
            home.join(".config/systemd/user/app-flatpak-com.valvesoftware.Steam-.scope.d/10-slice.conf"),
            home.join(".var/app/org.chromium.Chromium/config/chromium-flags.conf"),
        ];

        let mut removed = 0usize;
        if !opts.dry_run {
            let _ = env.run_privileged("systemctl", &["stop", "opensnitch.service"], false);
            let _ = env.run_privileged(
                "systemctl",
                &["disable", "--now", "wg-quick@warp.service"],
                false,
            );
            let _ = env.run_privileged("systemctl", &["stop", "blocky.service"], false);
            let _ = env.run_cmd("systemctl", &["--user", "stop", "qbittorrent.service"]);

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
                let _ = env.run_privileged(
                    "systemctl",
                    &["restart", profile.chrony_service_name()],
                    false,
                );
            }

            if matches!(
                profile.kind,
                DistroKind::FedoraKinoite | DistroKind::BluefinClassic
            ) {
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
            let _ =
                env.run_privileged("systemctl", &["restart", "systemd-resolved.service"], false);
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
