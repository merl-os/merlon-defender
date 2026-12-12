use super::{
    AEGIS_BINARIES, DESKTOP_APPS, InstallEvent, InstallProfile, InstallReport, InstallStepResult,
    UninstallOptions,
};
use crate::desktop_menus;
use crate::env::{RealEnv, SystemEnv};
use crate::hardening;
use crate::platform::detect_platform_with_env;
use anyhow::Result;
use std::path::Path;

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
            if opts.dry_run {
                "Se retirarían"
            } else {
                "Retirados"
            }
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
                if opts.dry_run {
                    "[plan] eliminar"
                } else {
                    "Eliminando"
                },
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
            if opts.dry_run {
                "Se retirarían"
            } else {
                "Retirados"
            }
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
                if opts.dry_run {
                    "[plan] eliminar"
                } else {
                    "Eliminando"
                },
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
            if opts.dry_run {
                "Se retirarían"
            } else {
                "Retirados"
            },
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
            if opts.dry_run {
                "[plan] eliminar"
            } else {
                "Eliminando"
            },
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
