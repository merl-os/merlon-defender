use super::{
    AEGIS_BINARIES, InstallEvent, InstallOptions, InstallStepResult, LEGACY_BINARIES, UI_CATALOG,
};
use crate::env::SystemEnv;
use crate::{
    l10n::{languages, tr},
    trf, trn,
};
use anyhow::{Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Atomically installs a binary (`copy -> chmod 0755 -> rename`) so overwriting a running binary
/// never fails with `ETXTBSY` ("Text file busy").
fn atomic_install_file(src: &Path, dest: &Path, mode: u32) -> Result<()> {
    // With a new date it would look like a change to the integrity check of the watchdog.
    let same_mode =
        |meta: fs::Metadata| meta.is_file() && meta.permissions().mode() & 0o7777 == mode;
    if fs::symlink_metadata(dest).is_ok_and(same_mode) && crate::local_file::same_content(src, dest)
    {
        return Ok(());
    }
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
        on_event(InstallEvent::Verbose(trf!(
            "No --from-dir; binaries are not copied to {path}",
            path = bin_dir.display()
        )));
        return Ok(InstallStepResult {
            id: "binaries".into(),
            title: tr("Install the Aegis binaries").into(),
            success: true,
            changed: false,
            skipped: true,
            detail: trf!(
                "No `--from-dir`; the binaries are assumed to be in {path} already",
                path = bin_dir.display()
            ),
        });
    };

    let mut installed = Vec::new();
    let mut missing = Vec::new();

    for &bin in AEGIS_BINARIES {
        let src = from_dir.join(bin);
        if !src.is_file() {
            on_event(InstallEvent::Verbose(trf!(
                "Skipping optional binary not found: {path}",
                path = src.display()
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
            on_event(InstallEvent::Verbose(trf!(
                "No changes (same file): {path}",
                path = dest_logical.display()
            )));
        } else if opts.dry_run {
            on_event(InstallEvent::Verbose(trf!(
                "[plan] copy atomically {src} -> {dest} (mode 0755)",
                src = src.display(),
                dest = dest_logical.display()
            )));
        } else {
            on_event(InstallEvent::Verbose(trf!(
                "Installing {src} -> {dest} (0755)",
                src = src.display(),
                dest = dest_logical.display()
            )));
            atomic_install_file(&src, &dest_real, 0o755)?;
        }
        installed.push(bin);
    }

    let interface = installed.contains(&"aegis-ui");
    if interface && !opts.dry_run {
        for code in languages() {
            let file = Path::new("locale").join(code).join(UI_CATALOG);
            let src = from_dir.join(&file);
            if src.is_file() {
                let dest = env.home_dir().join(".local/share").join(file);
                atomic_install_file(&src, &env.resolve_path(&dest), 0o644)?;
            }
        }
    }

    // Bubblewrap game/binary sandbox helper alongside the installed binaries.
    let sandbox_path = bin_dir.join("juego-aislado");
    if !opts.dry_run
        && env.read_file(&sandbox_path).ok().as_deref()
            != Some(crate::provisioner::isolation::JUEGO_AISLADO_SCRIPT)
    {
        env.write_file(
            &sandbox_path,
            crate::provisioner::isolation::JUEGO_AISLADO_SCRIPT,
            0o755,
        )?;
    }

    // Without the new window, the old ones stay.
    for &legacy in LEGACY_BINARIES.iter().filter(|_| interface) {
        let p = bin_dir.join(legacy);
        if env.path_exists(&p) {
            on_event(InstallEvent::Verbose(if opts.dry_run {
                trf!(
                    "[plan] remove the obsolete binary {path}",
                    path = p.display()
                )
            } else {
                trf!("Removing the obsolete binary {path}", path = p.display())
            }));
            if !opts.dry_run {
                let _ = env.remove_path(&p);
            }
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
                on_event(InstallEvent::Verbose(trf!(
                    "[plan] install the RQuickShare wrapper (bwrap+OSTree) {src} -> {dest} (0755)",
                    src = wrapper_src.display(),
                    dest = dest_logical.display()
                )));
            } else {
                on_event(InstallEvent::Verbose(trf!(
                    "Installing the RQuickShare wrapper (bwrap+OSTree) -> {dest}",
                    dest = dest_logical.display()
                )));
                atomic_install_file(&wrapper_src, &dest_real, 0o755)?;
            }
            installed.push("r-quick-share (bwrap+OSTree)");
        }
    }

    if installed.is_empty() {
        return Ok(InstallStepResult {
            id: "binaries".into(),
            title: tr("Install the Aegis binaries").into(),
            success: false,
            changed: false,
            skipped: false,
            detail: trf!(
                "No compiled binaries were found in {path}. Compile first with `./scripts/dev-container.sh release` or `cargo build --release`.",
                path = from_dir.display()
            ),
        });
    }

    let path = bin_dir.display();
    let mut detail = if opts.dry_run {
        trn!(
            installed.len(),
            "1 binary would be installed in {path}",
            "{n} binaries would be installed in {path}",
            path
        )
    } else {
        trn!(
            installed.len(),
            "1 binary installed in {path}",
            "{n} binaries installed in {path}",
            path
        )
    };
    if !missing.is_empty() {
        detail.push_str(&trf!(
            " (optional ones not present: {names})",
            names = missing.join(", ")
        ));
    }

    Ok(InstallStepResult {
        id: "binaries".into(),
        title: tr("Install the Aegis binaries").into(),
        success: true,
        changed: !opts.dry_run,
        skipped: false,
        detail,
    })
}
