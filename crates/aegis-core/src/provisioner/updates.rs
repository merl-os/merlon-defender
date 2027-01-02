use super::files::write_managed;
use super::{Commands, ExecutedStep, ProvisionOptions};
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use crate::l10n::tr;
use crate::model::DistroKind;
use anyhow::Result;
use std::path::Path;

pub(crate) fn step_auto_updates(
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
    phase: super::Phase,
) -> Result<ExecutedStep> {
    let mut changed = false;
    let mut commands = Commands::new(env);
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
                    commands.run("systemctl", &["reload-or-restart", "rpm-ostreed.service"]);
                    commands.run(
                        "systemctl",
                        &["enable", "--now", "rpm-ostreed-automatic.timer"],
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
                    commands.run("systemctl", &["enable", "--now", timer]);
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
                    commands.run("systemctl", &["enable", "--now", "apt-daily-upgrade.timer"]);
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
                    commands.run("systemctl", &["enable", "--now", timer]);
                    changed = true;
                }
            }
            DistroKind::CachyOs | DistroKind::Unknown => {}
        }
    }
    if phase.user() {
        let home = env.home_dir();
        if !env.path_exists(Path::new("/usr/lib/systemd/user/flatpak-auto-update.timer")) {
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
        }

        if !opts.dry_run {
            commands.run("systemctl", &["--user", "daemon-reload"]);
            commands.run(
                "systemctl",
                &["--user", "enable", "--now", "flatpak-auto-update.timer"],
            );
        }
    }
    Ok(ExecutedStep {
        id: "auto-updates".into(),
        module: "system-updates".into(),
        description: match phase {
            super::Phase::User => tr("Turn on Flatpak updates"),
            super::Phase::System => tr("Set up system updates"),
            super::Phase::Both => tr("Set up system and Flatpak updates"),
        }
        .into(),
        changed: changed || opts.dry_run,
        skipped: false,
        note: None,
        failures: commands.failures,
    })
}

pub(crate) const FLATPAK_AUTO_UPDATE_SVC: &str = "[Unit]\nDescription=Automatic Flatpak update\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=oneshot\nExecStart=/usr/bin/flatpak update --noninteractive --assumeyes\n";

pub(crate) const FLATPAK_AUTO_UPDATE_TIMER: &str = "[Unit]\nDescription=Daily timer for Flatpak updates\n\n[Timer]\nOnCalendar=daily\nRandomizedDelaySec=1h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n";
