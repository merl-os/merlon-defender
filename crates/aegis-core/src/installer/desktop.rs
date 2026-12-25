use super::{
    DESKTOP_APPS, DesktopAppSpec, InstallEvent, InstallOptions, InstallStepResult, LEGACY_DESKTOPS,
};
use crate::desktop_menus;
use crate::env::SystemEnv;
use crate::icons;
use crate::{
    l10n::{desktop_key, tr},
    trf, trn,
};
use anyhow::Result;
use std::path::Path;

fn render_desktop_entry(spec: &DesktopAppSpec, bin_dir: &Path) -> String {
    let exec_path = bin_dir.join(spec.bin);
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         {}\n\
         {}\n\
         {}\n\
         Exec={}\n\
         Icon={}\n\
         Terminal=false\n\
         Categories=System;Security;Settings;\n\
         {}\n\
         StartupWMClass={}\n",
        desktop_key("Name", spec.name),
        desktop_key("GenericName", spec.generic_name),
        desktop_key("Comment", spec.comment),
        exec_path.display(),
        spec.icon,
        desktop_key("Keywords", spec.keywords),
        spec.wm_class
    )
}

pub(super) fn install_desktop_launchers_step(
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
            on_event(InstallEvent::Verbose(trf!(
                "Skipping launcher {file} (binary `{bin}` not installed)",
                file = spec.desktop_file,
                bin = spec.bin
            )));
            continue;
        }
        let target = apps_dir.join(spec.desktop_file);
        if opts.dry_run {
            on_event(InstallEvent::Verbose(trf!(
                "[plan] write the launcher {path} (Exec={bin})",
                path = target.display(),
                bin = bin_dir.join(spec.bin).display()
            )));
        } else {
            on_event(InstallEvent::Verbose(trf!(
                "Writing the launcher {path}",
                path = target.display()
            )));
            let content = render_desktop_entry(spec, bin_dir);
            env.write_file(&target, &content, 0o644)?;
        }
        count += 1;
    }

    // Retire legacy desktop launchers so KDE app menu stays clean
    if count > 0 && !opts.dry_run {
        for (path, svg) in icons::user_files(env) {
            env.write_file(&path, svg, 0o644)?;
        }
    }

    for &legacy_dt in LEGACY_DESKTOPS {
        let p = apps_dir.join(legacy_dt);
        if env.path_exists(&p) {
            on_event(InstallEvent::Verbose(if opts.dry_run {
                trf!(
                    "[plan] remove the obsolete launcher {path}",
                    path = p.display()
                )
            } else {
                trf!("Removing the obsolete launcher {path}", path = p.display())
            }));
            if !opts.dry_run {
                let _ = env.remove_path(&p);
            }
        }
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
        title: tr("Install the launchers of the application menu").into(),
        success: true,
        changed: !opts.dry_run && count > 0,
        skipped: count == 0,
        detail: if opts.dry_run {
            trn!(
                count,
                "1 `.desktop` launcher would be installed in {path}",
                "{n} `.desktop` launchers would be installed in {path}",
                path = apps_dir.display()
            )
        } else {
            trn!(
                count,
                "1 `.desktop` launcher installed in {path}",
                "{n} `.desktop` launchers installed in {path}",
                path = apps_dir.display()
            )
        },
    })
}

pub(super) fn install_dolphin_menus_step(
    opts: &InstallOptions,
    env: &dyn SystemEnv,
    on_event: &mut dyn FnMut(InstallEvent),
) -> Result<InstallStepResult> {
    if opts.skip_dolphin_menus {
        return Ok(InstallStepResult {
            id: "dolphin-menus".into(),
            title: tr("KDE Dolphin context menus").into(),
            success: true,
            changed: false,
            skipped: true,
            detail: tr("Skipped by `--skip-dolphin-menus`.").into(),
        });
    }
    let dir = desktop_menus::servicemenus_dir(&env.home_dir());
    if opts.dry_run {
        for &f in desktop_menus::MENU_FILES {
            on_event(InstallEvent::Verbose(trf!(
                "[plan] write the ServiceMenu {path}",
                path = dir.join(f).display()
            )));
        }
        return Ok(InstallStepResult {
            id: "dolphin-menus".into(),
            title: tr("KDE Dolphin context menus").into(),
            success: true,
            changed: false,
            skipped: false,
            detail: trf!(
                "{n} KIO6 ServiceMenus would be installed in {path}",
                n = desktop_menus::MENU_FILES.len(),
                path = dir.display()
            ),
        });
    }

    for &f in desktop_menus::MENU_FILES {
        on_event(InstallEvent::Verbose(trf!(
            "Installing the ServiceMenu {path}",
            path = dir.join(f).display()
        )));
    }
    let st = desktop_menus::install_dolphin_menus_with_env(env)?;
    if !env.is_container_mode() && env.command_exists("kbuildsycoca6") {
        on_event(InstallEvent::Verbose(
            tr("KIO6 cache refreshed with `kbuildsycoca6 --noincremental`.").into(),
        ));
    }
    Ok(InstallStepResult {
        id: "dolphin-menus".into(),
        title: tr("KDE Dolphin context menus").into(),
        success: st.all_installed,
        changed: true,
        skipped: false,
        detail: trf!(
            "{n} context menus installed in {path}",
            n = st.entries.len(),
            path = st.directory
        ),
    })
}
