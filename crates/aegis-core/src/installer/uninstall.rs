use super::{
    AEGIS_BINARIES, DESKTOP_APPS, InstallEvent, InstallProfile, InstallReport, InstallStepResult,
    UI_CATALOG, UninstallOptions,
};
use crate::coredumps;
use crate::desktop_menus;
use crate::env::{RealEnv, SystemEnv};
use crate::hardening;
use crate::icons;
use crate::platform::detect_platform_with_env;
use crate::{
    l10n::{languages, tr},
    trf, trn,
};
use anyhow::Result;
use std::path::Path;

fn removing(opts: &UninstallOptions, path: &Path) -> String {
    let path = path.display();
    if opts.dry_run {
        trf!("[plan] delete {path}", path)
    } else {
        trf!("Deleting {path}", path)
    }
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
        title: tr("Turn off and remove aegis-watchd.service").into(),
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
        on_event(InstallEvent::Verbose(removing(opts, &unit_path)));
        let _ = env.remove_path(&unit_path);
        if !env.is_container_mode() && env.command_exists("systemctl") {
            let _ = env.run_cmd("systemctl", &["--user", "daemon-reload"]);
        }
    }
    let res1 = InstallStepResult {
        id: "remove-watchd".into(),
        title: tr("Turn off and remove aegis-watchd.service").into(),
        success: true,
        changed: !opts.dry_run,
        skipped: false,
        detail: trf!("Unit {path}", path = unit_path.display()),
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
        title: tr("Remove the KDE Dolphin context menus").into(),
    });
    let removed_menus = if opts.dry_run {
        desktop_menus::MENU_FILES.len()
    } else {
        desktop_menus::uninstall_dolphin_menus_with_env(env)?
    };
    let res2 = InstallStepResult {
        id: "remove-dolphin-menus".into(),
        title: tr("Remove the KDE Dolphin context menus").into(),
        success: true,
        changed: !opts.dry_run && removed_menus > 0,
        skipped: false,
        detail: if opts.dry_run {
            trn!(
                removed_menus,
                "1 ServiceMenu would be removed.",
                "{n} ServiceMenus would be removed."
            )
        } else {
            trn!(
                removed_menus,
                "1 ServiceMenu removed.",
                "{n} ServiceMenus removed."
            )
        },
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
        title: tr("Remove the application launchers").into(),
    });
    let apps_dir = env.home_dir().join(".local/share/applications");
    let mut removed_apps = 0usize;
    for spec in DESKTOP_APPS {
        let p = apps_dir.join(spec.desktop_file);
        if env.path_exists(&p) {
            on_event(InstallEvent::Verbose(removing(opts, &p)));
            if !opts.dry_run {
                let _ = env.remove_path(&p);
            }
            removed_apps += 1;
        }
    }
    if !opts.dry_run {
        for (path, _) in icons::user_files(env) {
            let _ = env.remove_path(&path);
        }
        let locale = env.home_dir().join(".local/share/locale");
        for code in languages() {
            let _ = env.remove_path(&locale.join(code).join(UI_CATALOG));
        }
    }
    let res3 = InstallStepResult {
        id: "remove-launchers".into(),
        title: tr("Remove the application launchers").into(),
        success: true,
        changed: !opts.dry_run && removed_apps > 0,
        skipped: false,
        detail: if opts.dry_run {
            trn!(
                removed_apps,
                "1 `.desktop` launcher would be removed.",
                "{n} `.desktop` launchers would be removed."
            )
        } else {
            trn!(
                removed_apps,
                "1 `.desktop` launcher removed.",
                "{n} `.desktop` launchers removed."
            )
        },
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
        title: tr("Remove the Aegis binaries").into(),
    });
    let mut removed_bins = 0usize;
    for &bin in AEGIS_BINARIES {
        let p = bin_dir.join(bin);
        if env.path_exists(&p) {
            on_event(InstallEvent::Verbose(removing(opts, &p)));
            if !opts.dry_run {
                let _ = env.remove_path(&p);
            }
            removed_bins += 1;
        }
    }
    let res4 = InstallStepResult {
        id: "remove-binaries".into(),
        title: tr("Remove the Aegis binaries").into(),
        success: true,
        changed: !opts.dry_run && removed_bins > 0,
        skipped: false,
        detail: if opts.dry_run {
            trn!(
                removed_bins,
                "1 binary would be removed from {path}.",
                "{n} binaries would be removed from {path}.",
                path = bin_dir.display()
            )
        } else {
            trn!(
                removed_bins,
                "1 binary removed from {path}.",
                "{n} binaries removed from {path}.",
                path = bin_dir.display()
            )
        },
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
            title: tr("Clean ~/.config/aegis (keeps the vaults and the oo7 wallet)").into(),
        });
        let cfg_dir = env.home_dir().join(".config/aegis");
        on_event(InstallEvent::Verbose(removing(opts, &cfg_dir)));
        if !opts.dry_run {
            let _ = env.remove_path(&cfg_dir);
        }
        let res5 = InstallStepResult {
            id: "purge-config".into(),
            title: tr("Clean ~/.config/aegis (keeps the vaults and the oo7 wallet)").into(),
            success: true,
            changed: !opts.dry_run,
            skipped: false,
            detail: trf!("Directory {path}", path = cfg_dir.display()),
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
            title: tr("Remove the sysctl hardening and MAC randomization").into(),
        });
        let res6 = if opts.dry_run {
            InstallStepResult {
                id: "remove-system-hardening".into(),
                title: tr("Remove the sysctl hardening and MAC randomization").into(),
                success: true,
                changed: false,
                skipped: false,
                detail: trf!(
                    "{first} and {second} would be removed",
                    first = hardening::HARDENING_SYSCTL_PATH,
                    second = hardening::NM_MAC_RAND_PATH
                ),
            }
        } else if env.is_container_mode() {
            for path in [
                hardening::HARDENING_SYSCTL_PATH,
                hardening::NM_MAC_RAND_PATH,
                coredumps::CONF_PATH,
                coredumps::SYSCTL_PATH,
            ] {
                let _ = env.remove_path(Path::new(path));
            }
            InstallStepResult {
                id: "remove-system-hardening".into(),
                title: tr("Remove the sysctl hardening and MAC randomization").into(),
                success: true,
                changed: true,
                skipped: false,
                detail: tr("Removed in container mode.").into(),
            }
        } else {
            let out = crate::system::Request::Unharden.submit(opts.prefer_pkexec, env)?;
            InstallStepResult {
                id: "remove-system-hardening".into(),
                title: tr("Remove the sysctl hardening and MAC randomization").into(),
                success: out.success,
                changed: out.success,
                skipped: false,
                detail: if out.success {
                    tr("The sysctl and MAC randomization settings were removed.").into()
                } else {
                    trf!(
                        "The system configuration could not be removed: {error}",
                        error = out.stderr.trim()
                    )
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
