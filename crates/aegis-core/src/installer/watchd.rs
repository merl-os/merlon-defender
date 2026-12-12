use super::{InstallEvent, InstallOptions, InstallStepResult};
use crate::env::SystemEnv;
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
