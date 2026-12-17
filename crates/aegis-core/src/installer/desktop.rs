use super::{
    DESKTOP_APPS, DesktopAppSpec, InstallEvent, InstallOptions, InstallStepResult,
    LEGACY_GPUI_DESKTOPS,
};
use crate::desktop_menus;
use crate::env::SystemEnv;
use anyhow::Result;
use std::path::Path;

fn render_desktop_entry(spec: &DesktopAppSpec, bin_dir: &Path) -> String {
    let exec_path = bin_dir.join(spec.bin);
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name={}\n\
         GenericName={}\n\
         Comment={}\n\
         Exec={}\n\
         Icon={}\n\
         Terminal=false\n\
         Categories=System;Security;Settings;\n\
         Keywords={}\n\
         StartupWMClass={}\n",
        spec.name,
        spec.generic_name,
        spec.comment,
        exec_path.display(),
        spec.icon,
        spec.keywords,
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
            on_event(InstallEvent::Verbose(format!(
                "Omitiendo lanzador {} (binario `{}` no instalado)",
                spec.desktop_file, spec.bin
            )));
            continue;
        }
        let target = apps_dir.join(spec.desktop_file);
        if opts.dry_run {
            on_event(InstallEvent::Verbose(format!(
                "[plan] escribir lanzador {} (Exec={})",
                target.display(),
                bin_dir.join(spec.bin).display()
            )));
        } else {
            on_event(InstallEvent::Verbose(format!(
                "Escribiendo lanzador {}",
                target.display()
            )));
            let content = render_desktop_entry(spec, bin_dir);
            env.write_file(&target, &content, 0o644)?;
        }
        count += 1;
    }

    // Retire legacy GPUI desktop launchers so KDE app menu stays clean
    for &legacy_dt in LEGACY_GPUI_DESKTOPS {
        let p = apps_dir.join(legacy_dt);
        if env.path_exists(&p) {
            on_event(InstallEvent::Verbose(format!(
                "{} lanzador GPUI obsoleto {}",
                if opts.dry_run {
                    "[plan] retirar"
                } else {
                    "Retirando"
                },
                p.display()
            )));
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
        title: "Instalar lanzadores del menú de aplicaciones".into(),
        success: true,
        changed: !opts.dry_run && count > 0,
        skipped: count == 0,
        detail: format!(
            "{} {count} lanzadores `.desktop` en {}",
            if opts.dry_run {
                "Se instalarían"
            } else {
                "Instalados"
            },
            apps_dir.display()
        ),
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
            title: "Menús contextuales KDE Dolphin".into(),
            success: true,
            changed: false,
            skipped: true,
            detail: "Omitido por `--skip-dolphin-menus`.".into(),
        });
    }
    let dir = desktop_menus::servicemenus_dir(&env.home_dir());
    if opts.dry_run {
        for &f in desktop_menus::MENU_FILES {
            on_event(InstallEvent::Verbose(format!(
                "[plan] escribir ServiceMenu {}",
                dir.join(f).display()
            )));
        }
        return Ok(InstallStepResult {
            id: "dolphin-menus".into(),
            title: "Menús contextuales KDE Dolphin".into(),
            success: true,
            changed: false,
            skipped: false,
            detail: format!(
                "Se instalarían {} ServiceMenus KIO6 en {}",
                desktop_menus::MENU_FILES.len(),
                dir.display()
            ),
        });
    }

    for &f in desktop_menus::MENU_FILES {
        on_event(InstallEvent::Verbose(format!(
            "Instalando ServiceMenu {}",
            dir.join(f).display()
        )));
    }
    let st = desktop_menus::install_dolphin_menus_with_env(env)?;
    if !env.is_container_mode() && env.command_exists("kbuildsycoca6") {
        on_event(InstallEvent::Verbose(
            "Caché KIO6 refrescada con `kbuildsycoca6 --noincremental`.".into(),
        ));
    }
    Ok(InstallStepResult {
        id: "dolphin-menus".into(),
        title: "Menús contextuales KDE Dolphin".into(),
        success: st.all_installed,
        changed: true,
        skipped: false,
        detail: format!(
            "Instalados {} menús contextuales en {}",
            st.entries.len(),
            st.directory
        ),
    })
}
