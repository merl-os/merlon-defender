use super::binaries::install_binaries_step;
use super::desktop::{install_desktop_launchers_step, install_dolphin_menus_step};
use super::privacy_defaults::configure_privacy_step;
use super::system::{apply_system_hardening_step, full_distro_bootstrap_step};
use super::watchd::install_watchd_service_step;
use super::{InstallEvent, InstallOptions, InstallProfile, InstallReport};
use crate::env::{RealEnv, SystemEnv};
use crate::platform::detect_platform_with_env;
use crate::{l10n::tr, trf};
use anyhow::Result;

pub fn install_aegis(opts: &InstallOptions) -> Result<InstallReport> {
    install_aegis_with_env(opts, &RealEnv)
}

pub fn install_aegis_with_env(opts: &InstallOptions, env: &dyn SystemEnv) -> Result<InstallReport> {
    install_aegis_with_progress(opts, env, &mut |_| {})
}

pub fn install_aegis_with_progress(
    opts: &InstallOptions,
    env: &dyn SystemEnv,
    on_event: &mut dyn FnMut(InstallEvent),
) -> Result<InstallReport> {
    anyhow::ensure!(
        !crate::provisioner::privileged()
            || opts.dry_run
            || env.root() != std::path::Path::new("/"),
        tr("Run the installation from your user account. Only the system phase is elevated.")
    );
    if opts.profile != InstallProfile::User
        && !opts.dry_run
        && !env.is_container_mode()
        && env.root() == std::path::Path::new("/")
    {
        crate::system::preflight(opts.prefer_pkexec)?;
    }
    let platform = detect_platform_with_env(env);
    let bin_dir = opts
        .bin_dir
        .clone()
        .unwrap_or_else(|| env.home_dir().join(".local/bin"));

    let total = match opts.profile {
        InstallProfile::User => 5,
        InstallProfile::Recommended => 6,
        InstallProfile::Full => 7,
    };

    let mut steps = Vec::with_capacity(total);
    let mut idx = 0usize;

    macro_rules! run_step {
        ($title:expr, $expr:expr) => {{
            idx += 1;
            on_event(InstallEvent::StepStart {
                index: idx,
                total,
                title: $title.to_string(),
            });
            let res = $expr?;
            on_event(InstallEvent::StepDone {
                index: idx,
                total,
                result: res.clone(),
            });
            steps.push(res);
        }};
    }

    run_step!(
        tr("Install the Aegis binaries"),
        install_binaries_step(opts, &bin_dir, env, on_event)
    );
    run_step!(
        tr("Install the launchers of the application menu"),
        install_desktop_launchers_step(opts, &bin_dir, env, on_event)
    );
    run_step!(
        tr("Set up the aegis-watchd user service"),
        install_watchd_service_step(opts, &bin_dir, env, on_event)
    );
    run_step!(
        tr("KDE Dolphin context menus"),
        install_dolphin_menus_step(opts, env, on_event)
    );
    run_step!(
        tr("Privacy (clipboard and Bluetooth)"),
        configure_privacy_step(opts, env, on_event)
    );

    if matches!(
        opts.profile,
        InstallProfile::Recommended | InstallProfile::Full
    ) {
        let elev_hint = if opts.dry_run {
            tr("Kernel sysctl hardening + Wi-Fi MAC randomization")
        } else if opts.prefer_pkexec {
            tr("Kernel sysctl hardening + Wi-Fi MAC randomization (may ask through Polkit)")
        } else {
            tr("Kernel sysctl hardening + Wi-Fi MAC randomization (may ask for the sudo password)")
        };
        run_step!(elev_hint, apply_system_hardening_step(opts, env, on_event));
    }

    if opts.profile == InstallProfile::Full {
        run_step!(
            trf!(
                "Full provisioning of the distribution ({distro})",
                distro = platform.distro_kind.label()
            ),
            full_distro_bootstrap_step(opts, env, on_event)
        );
    }

    let success = steps.iter().all(|s| s.success);
    Ok(InstallReport {
        distro: platform.distro_kind,
        os_pretty: platform.os_pretty,
        profile: opts.profile,
        dry_run: opts.dry_run,
        bin_dir: bin_dir.to_string_lossy().to_string(),
        success,
        steps,
    })
}
