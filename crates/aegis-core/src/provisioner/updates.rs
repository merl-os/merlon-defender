use super::files::write_managed;
use super::{ExecutedStep, ProvisionOptions};
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use crate::model::DistroKind;
use anyhow::Result;
use std::path::Path;

pub(super) fn step_auto_updates(
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
    phase: super::Phase,
) -> Result<ExecutedStep> {
    let mut changed = false;
    if phase.system() {
        match profile.kind {
            DistroKind::FedoraKinoite => {
                let cur = env
                    .read_file(Path::new("/etc/rpm-ostreed.conf"))
                    .unwrap_or_else(|_| "[Daemon]\n#AutomaticUpdatePolicy=none\n".into());
                let mut lines: Vec<String> = cur.lines().map(|s| s.to_string()).collect();
                let mut found = false;
                for line in &mut lines {
                    let t = line.trim();
                    if t.starts_with("AutomaticUpdatePolicy=")
                        || t.starts_with("#AutomaticUpdatePolicy=")
                    {
                        *line = "AutomaticUpdatePolicy=stage".into();
                        found = true;
                        break;
                    }
                }
                if !found {
                    lines.push("AutomaticUpdatePolicy=stage".into());
                }
                let updated = format!("{}\n", lines.join("\n"));
                changed |= write_managed(
                    env,
                    Path::new("/etc/rpm-ostreed.conf"),
                    &updated,
                    0o644,
                    opts.dry_run,
                )?;
                if !opts.dry_run {
                    let _ = env.run_privileged(
                        "systemctl",
                        &["reload-or-restart", "rpm-ostreed.service"],
                        false,
                    );
                    let _ = env.run_privileged(
                        "systemctl",
                        &["enable", "--now", "rpm-ostreed-automatic.timer"],
                        false,
                    );
                }
            }
            DistroKind::FedoraWorkstation => {
                if !opts.dry_run {
                    let timer = if env
                        .path_exists(Path::new("/usr/lib/systemd/system/dnf5-automatic.timer"))
                    {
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
                    let _ = env.run_privileged(
                        "systemctl",
                        &["enable", "--now", "apt-daily-upgrade.timer"],
                        false,
                    );
                }
            }
            DistroKind::BluefinClassic | DistroKind::Bluefin => {
                if !opts.dry_run {
                    let timer = if env.path_exists(Path::new(
                        "/usr/lib/systemd/system/bootc-fetch-apply-updates.timer",
                    )) {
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

        if !opts.dry_run {
            let _ = env.run_privileged(
                "systemctl",
                &["enable", "--now", "podman-auto-update.timer"],
                false,
            );
        }
    }
    if phase.user() {
        let home = env.home_dir();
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
            let _ = env.run_cmd("systemctl", &["--user", "daemon-reload"]);
            let _ = env.run_cmd(
                "systemctl",
                &["--user", "enable", "--now", "flatpak-auto-update.timer"],
            );
        }
    }
    Ok(ExecutedStep {
        id: "auto-updates".into(),
        module: "system-updates".into(),
        description: match phase {
            super::Phase::User => "Activar las actualizaciones de Flatpak",
            super::Phase::System => "Configurar las actualizaciones del sistema y Podman",
            super::Phase::Both => "Configurar las actualizaciones del sistema, Podman y Flatpak",
        }
        .into(),
        changed: changed || opts.dry_run,
        skipped: false,
        note: None,
    })
}

const FLATPAK_AUTO_UPDATE_SVC: &str = "[Unit]\nDescription=Automatic Flatpak update\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=oneshot\nExecStart=/usr/bin/flatpak update --noninteractive --assumeyes\n";

const FLATPAK_AUTO_UPDATE_TIMER: &str = "[Unit]\nDescription=Daily timer for Flatpak updates\n\n[Timer]\nOnCalendar=daily\nRandomizedDelaySec=1h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n";
