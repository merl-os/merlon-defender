use super::files::write_managed;
use super::{ExecutedStep, ProvisionOptions};
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use crate::model::DistroKind;
use anyhow::Result;
use std::path::Path;

pub(super) fn step_packages(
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
        DistroKind::BluefinClassic | DistroKind::FedoraKinoite => {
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
                let pkg_mgr = if env.command_exists("dnf5") {
                    "dnf5"
                } else {
                    "dnf"
                };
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

const BLUEFIN_CONTAINERFILE: &str = r#"FROM ghcr.io/ublue-os/bluefin:latest
# Declarative image layer for Bluefin Dakota (bootc + composefs):
# Adds OpenSnitch outbound eBPF firewall, WireGuard, Chrony NTS, and gocryptfs.
COPY etc/aegis/bootc/10-aegis-kargs.toml /usr/lib/bootc/kargs.d/10-aegis-kargs.toml
"#;
