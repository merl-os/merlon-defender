use super::{InstallEvent, InstallOptions, InstallStepResult};
use crate::env::SystemEnv;
use crate::{l10n::tr, trf};
use anyhow::Result;
use std::path::Path;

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

pub(super) fn install_watchd_service_step(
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
        on_event(InstallEvent::Verbose(trf!(
            "[plan] write {path} (ExecStart={bin})",
            path = unit_path.display(),
            bin = bin_dir.join("aegis-watchd").display()
        )));
        on_event(InstallEvent::Verbose(
            "[plan] $ systemctl --user daemon-reload && systemctl --user enable --now aegis-watchd.service".into(),
        ));
        return Ok(InstallStepResult {
            id: "watchd-service".into(),
            title: tr("Set up the aegis-watchd user service").into(),
            success: true,
            changed: false,
            skipped: false,
            detail: trf!(
                "{path} would be written and turned on with `systemctl --user enable --now aegis-watchd.service`",
                path = unit_path.display()
            ),
        });
    }

    on_event(InstallEvent::Verbose(trf!(
        "Writing the systemd unit {path}",
        path = unit_path.display()
    )));
    // Written again it would look like a change to the integrity check of the watchdog.
    if env.read_file(&unit_path).ok().as_deref() != Some(content.as_str()) {
        env.write_file(&unit_path, &content, 0o644)?;
    }

    let install_flatpak_timer = env.is_container_mode() || env.command_exists("flatpak");
    if install_flatpak_timer {
        let user_dir = env.home_dir().join(".config/systemd/user");
        for (name, body) in [
            (
                "flatpak-auto-update.service",
                crate::provisioner::updates::FLATPAK_AUTO_UPDATE_SVC,
            ),
            (
                "flatpak-auto-update.timer",
                crate::provisioner::updates::FLATPAK_AUTO_UPDATE_TIMER,
            ),
        ] {
            let path = user_dir.join(name);
            if env.read_file(&path).ok().as_deref() != Some(body) {
                env.write_file(&path, body, 0o644)?;
            }
        }
    }

    let mut note = trf!("Unit written to {path}", path = unit_path.display());
    if !env.is_container_mode() && env.command_exists("systemctl") {
        on_event(InstallEvent::Verbose(
            "$ systemctl --user daemon-reload".into(),
        ));
        let _ = env.run_cmd("systemctl", &["--user", "daemon-reload"]);
        on_event(InstallEvent::Verbose(
            "$ systemctl --user enable --now aegis-watchd.service".into(),
        ));
        let en = env.run_cmd(
            "systemctl",
            &["--user", "enable", "--now", "aegis-watchd.service"],
        );
        if install_flatpak_timer {
            let _ = env.run_cmd(
                "systemctl",
                &["--user", "enable", "--now", "flatpak-auto-update.timer"],
            );
        }
        on_event(InstallEvent::Verbose(
            "$ systemctl --user restart aegis-watchd.service".into(),
        ));
        let rs = env.run_cmd("systemctl", &["--user", "restart", "aegis-watchd.service"]);
        match (en, rs) {
            (Ok(e), Ok(r)) if e.success && r.success => {
                note.push_str(tr(" and service turned on/restarted live."));
            }
            _ => {
                note.push_str(tr(" (unit ready; turn it on with `systemctl --user enable --now aegis-watchd.service` in your graphical session)."));
            }
        }
    } else {
        note.push_str(tr(" (container/offline mode)."));
    }

    // Retire legacy standalone KDE Vault Monitor widget and Python vault-autolockd daemon
    // (now natively integrated inside aegis-watchd and aegis-ui).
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
            tr("Legacy service vault-autolockd.service removed (now part of aegis-watchd).").into(),
        ));
    }
    if env.path_exists(&legacy_plasmoid) {
        let _ = env.remove_path(&legacy_plasmoid);
        on_event(InstallEvent::Verbose(
            tr("External KDE widget org.alberto.vaultmonitor removed (now part of the application and the tray icon).")
                .into(),
        ));
        note.push_str(tr(" Legacy vault widget removed."));
    }

    Ok(InstallStepResult {
        id: "watchd-service".into(),
        title: tr("Set up the aegis-watchd user service").into(),
        success: true,
        changed: true,
        skipped: false,
        detail: note,
    })
}
