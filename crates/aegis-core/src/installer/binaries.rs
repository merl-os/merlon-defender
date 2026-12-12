use super::{AEGIS_BINARIES, InstallEvent, InstallOptions, InstallStepResult};
use crate::env::SystemEnv;
use anyhow::{Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Atomically installs a binary (`copy -> chmod 0755 -> rename`) so overwriting a running binary
/// never fails with `ETXTBSY` ("Text file busy").
fn atomic_install_file(src: &Path, dest: &Path, mode: u32) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create_dir_all {}", parent.display()))?;
    }
    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("aegis-bin");
    let tmp = dest.with_file_name(format!(".{file_name}.aegis-install.{}", std::process::id()));
    fs::copy(src, &tmp).with_context(|| format!("copy {} -> {}", src.display(), tmp.display()))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod {mode:o} {}", tmp.display()))?;
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("rename {} -> {}", tmp.display(), dest.display()));
    }
    Ok(())
}

pub(super) fn install_binaries_step(
    opts: &InstallOptions,
    bin_dir: &Path,
    env: &dyn SystemEnv,
    on_event: &mut dyn FnMut(InstallEvent),
) -> Result<InstallStepResult> {
    let Some(ref from_dir) = opts.from_dir else {
        on_event(InstallEvent::Verbose(format!(
            "Sin --from-dir; se omite la copia de binarios a {}",
            bin_dir.display()
        )));
        return Ok(InstallStepResult {
            id: "binaries".into(),
            title: "Instalar binarios de Aegis".into(),
            success: true,
            changed: false,
            skipped: true,
            detail: format!(
                "Sin `--from-dir`; se asumirá que los binarios ya están en {}",
                bin_dir.display()
            ),
        });
    };

    let mut installed = Vec::new();
    let mut missing = Vec::new();

    for &bin in AEGIS_BINARIES {
        let src = from_dir.join(bin);
        if !src.is_file() {
            on_event(InstallEvent::Verbose(format!(
                "Omitiendo binario opcional no encontrado: {}",
                src.display()
            )));
            missing.push(bin);
            continue;
        }
        let dest_logical = bin_dir.join(bin);
        let dest_real = env.resolve_path(&dest_logical);

        let same_file = match (src.canonicalize(), dest_real.canonicalize()) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
        if same_file {
            on_event(InstallEvent::Verbose(format!(
                "Sin cambios (mismo archivo): {}",
                dest_logical.display()
            )));
        } else if opts.dry_run {
            on_event(InstallEvent::Verbose(format!(
                "[plan] copiar atómicamente {} -> {} (modo 0755)",
                src.display(),
                dest_logical.display()
            )));
        } else {
            on_event(InstallEvent::Verbose(format!(
                "Instalando {} -> {} (0755)",
                src.display(),
                dest_logical.display()
            )));
            atomic_install_file(&src, &dest_real, 0o755)?;
        }
        installed.push(bin);
    }

    // Optional native GTK4/Libadwaita UI binary if compiled in crates/aegis-gtk/target/release
    if let Some(repo_root) = from_dir.parent().and_then(|p| p.parent()) {
        let gtk_src = repo_root.join("crates/aegis-gtk/target/release/aegis-gtk");
        if gtk_src.is_file() {
            let dest_logical = bin_dir.join("aegis-gtk");
            let dest_real = env.resolve_path(&dest_logical);
            if opts.dry_run {
                on_event(InstallEvent::Verbose(format!(
                    "[plan] copiar atómicamente {} -> {} (modo 0755)",
                    gtk_src.display(),
                    dest_logical.display()
                )));
            } else {
                on_event(InstallEvent::Verbose(format!(
                    "Instalando {} -> {} (0755)",
                    gtk_src.display(),
                    dest_logical.display()
                )));
                atomic_install_file(&gtk_src, &dest_real, 0o755)?;
            }
            installed.push("aegis-gtk");
        }
    }

    // Optional OSTree-ready RQuickShare bwrap wrapper if user already has RQuickShare or /usr/bin/r-quick-share
    let scripts_dir = opts.scripts_dir.clone().or_else(|| {
        from_dir
            .parent()
            .and_then(|p| p.parent())
            .map(|repo| repo.join("scripts"))
    });
    if let Some(sdir) = scripts_dir {
        let wrapper_src = sdir.join("r-quick-share-bwrap");
        let rqs_present = env.path_exists(Path::new("/usr/bin/r-quick-share"))
            || env.path_exists(&env.home_dir().join(".local/share/rquickshare"))
            || env.path_exists(&bin_dir.join("r-quick-share"));
        if wrapper_src.is_file() && rqs_present {
            let dest_logical = bin_dir.join("r-quick-share");
            let dest_real = env.resolve_path(&dest_logical);
            if opts.dry_run {
                on_event(InstallEvent::Verbose(format!(
                    "[plan] instalar wrapper RQuickShare (bwrap+OSTree) {} -> {} (0755)",
                    wrapper_src.display(),
                    dest_logical.display()
                )));
            } else {
                on_event(InstallEvent::Verbose(format!(
                    "Instalando wrapper RQuickShare (bwrap+OSTree) -> {}",
                    dest_logical.display()
                )));
                atomic_install_file(&wrapper_src, &dest_real, 0o755)?;
            }
            installed.push("r-quick-share (bwrap+OSTree)");
        }
    }

    if installed.is_empty() {
        return Ok(InstallStepResult {
            id: "binaries".into(),
            title: "Instalar binarios de Aegis".into(),
            success: false,
            changed: false,
            skipped: false,
            detail: format!(
                "No se encontraron binarios compilados en {}. Compila primero con `./scripts/dev-container.sh release` o `cargo build --release`.",
                from_dir.display()
            ),
        });
    }

    let detail = if missing.is_empty() {
        format!(
            "{} {} binarios en {}",
            if opts.dry_run {
                "Se instalarían"
            } else {
                "Instalados"
            },
            installed.len(),
            bin_dir.display()
        )
    } else {
        format!(
            "{} {} binarios en {} (opcionales no presentes: {})",
            if opts.dry_run {
                "Se instalarían"
            } else {
                "Instalados"
            },
            installed.len(),
            bin_dir.display(),
            missing.join(", ")
        )
    };

    Ok(InstallStepResult {
        id: "binaries".into(),
        title: "Instalar binarios de Aegis".into(),
        success: true,
        changed: !opts.dry_run,
        skipped: false,
        detail,
    })
}
